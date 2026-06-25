"""
storage.py — TS Tracer Threat Intelligence Platform
Data Persistence Layer (Layer 1)

Provides ThreatDatabase: a raw-SQL, ORM-free, thread-safe SQLite interface.

Fixes applied
-------------
- Merged _initialise_schema() + setup_tables() into a single _init_schema()
  call that runs ALL DDL in one connection (was two connections at startup).
- financial_nodes: relaxed CHECK constraint from ('UPI','BANK') to any TEXT
  so future entity types don't require a schema migration; Python-level guard
  added in insert_financial_node() instead.
- Added UNIQUE(channel_id, entity_value) to financial_nodes and
  UNIQUE(channel_id, phone_number) to communication_nodes so the ingestion
  pipeline is fully idempotent — re-running on the same channel never
  produces duplicate rows.
- logging.basicConfig() removed from module level; caller owns log config.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator, Optional

import numpy as np

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Allowed entity types for financial nodes (enforced in Python, not SQL CHECK)
# ---------------------------------------------------------------------------
_VALID_ENTITY_TYPES: frozenset[str] = frozenset({"UPI", "BANK"})

# ---------------------------------------------------------------------------
# DDL — all tables, indices, and constraints in a single ordered tuple
# ---------------------------------------------------------------------------
_ALL_DDL: tuple[str, ...] = (
    # ── Table 1: channels ────────────────────────────────────────────────
    # FIX (3rd pass): added `username`. Without it, every report/graph/GUI
    # view could only show a channel's numeric ID and display name — no way
    # to actually click through to the channel on Telegram. Telethon's
    # Channel/Chat objects expose .username directly; intake.py was simply
    # discarding it. NULL for private/invite-only channels with no public
    # @handle — those fall back to a t.me/c/<id> deep link instead (only
    # resolves for accounts that are already a member).
    #
    # FIX (5th pass): added `is_basic_group`. A t.me/c/<id> deep link is only
    # ever valid for a Telethon Channel object (broadcast channel or
    # supergroup) — that addressing scheme doesn't exist for a basic Chat
    # (Telegram's old small-group type, isinstance Chat, NOT Channel). Before
    # this column existed there was no way to tell the two apart after the
    # fact, so build_telegram_link() generated a t.me/c/<id> URL for every
    # username-less entity regardless of type — guaranteed broken for any
    # basic Chat, since that ID isn't addressable that way at all. Existing
    # rows default to 0 (treated as a normal channel, i.e. no change in
    # behaviour for historical data); only re-spidering populates the real
    # value going forward. See intake.py and patterns.build_telegram_link().
    """
    CREATE TABLE IF NOT EXISTS channels (
        channel_id     TEXT      NOT NULL,
        channel_name   TEXT,
        username       TEXT,
        is_basic_group INTEGER   NOT NULL DEFAULT 0
                       CHECK (is_basic_group IN (0, 1)),
        first_seen     TIMESTAMP NOT NULL
                       DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        active_status  INTEGER   NOT NULL DEFAULT 1
                       CHECK (active_status IN (0, 1)),
        PRIMARY KEY (channel_id)
    );
    """,

    # ── Table 2: stylometry_profiles (legacy binary-blob store) ─────────
    """
    CREATE TABLE IF NOT EXISTS stylometry_profiles (
        channel_id          TEXT NOT NULL,
        punctuation_density REAL,
        caps_ratio          REAL,
        code_switch_index   REAL,
        vector_array        BLOB,
        PRIMARY KEY (channel_id),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 3: media_hashes ────────────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS media_hashes (
        hash_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id  TEXT    NOT NULL,
        phash_value TEXT    NOT NULL
                    CHECK (length(phash_value) = 16),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 4: network_topology ────────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS network_topology (
        edge_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        target_channel TEXT    NOT NULL,
        source_channel TEXT    NOT NULL,
        edge_type      TEXT    NOT NULL DEFAULT 'FORWARD',
        FOREIGN KEY (target_channel)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 5: financial_nodes ─────────────────────────────────────────
    # FIX: dropped rigid CHECK constraint; Python guard handles validation.
    # FIX: added UNIQUE(channel_id, entity_value) — idempotent re-ingestion.
    """
    CREATE TABLE IF NOT EXISTS financial_nodes (
        node_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id   TEXT    NOT NULL,
        entity_type  TEXT    NOT NULL,
        entity_value TEXT    NOT NULL,
        UNIQUE (channel_id, entity_value),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 6: communication_nodes ─────────────────────────────────────
    # FIX: added UNIQUE(channel_id, phone_number) — idempotent re-ingestion.
    """
    CREATE TABLE IF NOT EXISTS communication_nodes (
        node_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id   TEXT    NOT NULL,
        phone_number TEXT    NOT NULL,
        UNIQUE (channel_id, phone_number),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 6b: email_nodes (NEW) ───────────────────────────────────────
    # FIX (3rd pass): intake.py extracts emails (EMAIL_PATTERN.findall) and
    # logs a "[📧 EMAIL]" line for each one, but never persisted them
    # anywhere — confirmed by grepping every db.insert_* call in intake.py.
    # The GUI already shipped a dedicated "Emails" sub-tab in the Entity
    # Vault, but it could only ever show emails seen during the current live
    # session; nothing was recoverable from a previous run. Modelled on
    # communication_nodes (a separate table, not folded into financial_nodes
    # — financial_nodes' own CHECK is intentionally scoped to money-movement
    # identifiers (UPI/BANK), and an email is not a financial instrument).
    """
    CREATE TABLE IF NOT EXISTS email_nodes (
        node_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id   TEXT    NOT NULL,
        email        TEXT    NOT NULL,
        UNIQUE (channel_id, email),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 7: infrastructure_links ────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS infrastructure_links (
        link_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id  TEXT    NOT NULL,
        domain_type TEXT    NOT NULL,
        url         TEXT    NOT NULL,
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 8: interlinked_channels ────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS interlinked_channels (
        link_id           INTEGER PRIMARY KEY AUTOINCREMENT,
        source_channel    TEXT    NOT NULL,
        mentioned_channel TEXT    NOT NULL,
        FOREIGN KEY (source_channel)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 9: payload_links ───────────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS payload_links (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        channel_id TEXT    NOT NULL,
        link_url   TEXT    NOT NULL,
        provider   TEXT    NOT NULL,
        UNIQUE (channel_id, link_url),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 10: ocr_logs ───────────────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS ocr_logs (
        id             INTEGER   PRIMARY KEY AUTOINCREMENT,
        channel_id     TEXT      NOT NULL,
        extracted_text TEXT      NOT NULL,
        timestamp      TIMESTAMP NOT NULL
                       DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 10b: messages (raw text — NEW) ──────────────────────────────
    # FIX (3rd pass): intake.py extracts message.text on every scrape and
    # runs entity extraction on it, but the raw text itself was never logged
    # OR persisted anywhere — confirmed by grepping every logger.* / db.* call
    # in intake.py. Two concrete symptoms this caused:
    #   1. gui.py's Message Feed tab only listens for a "[MSG]" log tag that
    #      intake.py never emits, so the tab is permanently empty.
    #   2. migrate_stylometry.py could only recompute fingerprints for 25/29
    #      channels because only OCR text was available as raw-text input —
    #      message text (the more common case) had nothing to recompute from.
    # message_id is Telethon's per-chat message ID, captured so the GUI/
    # reports can build a direct t.me/c/<channel_id>/<message_id> deep link
    # to the exact source message, not just the channel.
    """
    CREATE TABLE IF NOT EXISTS messages (
        id          INTEGER   PRIMARY KEY AUTOINCREMENT,
        channel_id  TEXT      NOT NULL,
        message_id  INTEGER,
        text        TEXT      NOT NULL,
        timestamp   TIMESTAMP NOT NULL
                    DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE,
        UNIQUE (channel_id, message_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages (timestamp);",

    # ── Table 11: stylometry (JSON fingerprint vector) ───────────────────
    # Column is named fingerprint_vector — stylometry_report.py reads this name.
    # FIX (2nd pass): added sample_count. Previously insert_stylometry_fingerprint
    # used INSERT OR REPLACE, so every new message OVERWROTE the channel's entire
    # fingerprint with that single message's vector — the stored value was never
    # an aggregate, just whatever the last-processed message happened to look like.
    # sample_count lets upsert_stylometry_fingerprint() maintain a running mean
    # across all of a channel's messages instead, which is what the stylometry
    # report (style-cluster + threat-score analysis) actually assumes it's reading.
    """
    CREATE TABLE IF NOT EXISTS stylometry (
        channel_id         TEXT      PRIMARY KEY NOT NULL,
        fingerprint_vector TEXT      NOT NULL,
        sample_count        INTEGER   NOT NULL DEFAULT 1,
        updated_at         TIMESTAMP NOT NULL
                           DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Table 12: asset_fingerprints ─────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS asset_fingerprints (
        id          INTEGER   PRIMARY KEY AUTOINCREMENT,
        channel_id  TEXT      NOT NULL,
        file_hash   TEXT      NOT NULL,
        asset_type  TEXT      NOT NULL,
        seen_at     TIMESTAMP NOT NULL
                    DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
        UNIQUE (channel_id, file_hash),
        FOREIGN KEY (channel_id)
            REFERENCES channels (channel_id)
            ON UPDATE CASCADE ON DELETE CASCADE
    );
    """,

    # ── Indices ───────────────────────────────────────────────────────────
    "CREATE INDEX IF NOT EXISTS idx_media_channel    ON media_hashes        (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_media_phash      ON media_hashes        (phash_value);",
    "CREATE INDEX IF NOT EXISTS idx_topo_target      ON network_topology    (target_channel);",
    "CREATE INDEX IF NOT EXISTS idx_topo_source      ON network_topology    (source_channel);",
    "CREATE INDEX IF NOT EXISTS idx_fin_channel      ON financial_nodes     (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_fin_value        ON financial_nodes     (entity_value);",
    "CREATE INDEX IF NOT EXISTS idx_comm_channel     ON communication_nodes (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_comm_phone       ON communication_nodes (phone_number);",
    "CREATE INDEX IF NOT EXISTS idx_infra_channel    ON infrastructure_links (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_infra_url        ON infrastructure_links (url);",
    "CREATE INDEX IF NOT EXISTS idx_inter_source     ON interlinked_channels (source_channel);",
    "CREATE INDEX IF NOT EXISTS idx_payload_channel  ON payload_links       (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_payload_provider ON payload_links       (provider);",
    "CREATE INDEX IF NOT EXISTS idx_ocr_channel      ON ocr_logs            (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_ocr_timestamp    ON ocr_logs            (timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_asset_channel    ON asset_fingerprints  (channel_id);",
    "CREATE INDEX IF NOT EXISTS idx_asset_hash       ON asset_fingerprints  (file_hash);",
)


# ---------------------------------------------------------------------------
# ThreatDatabase
# ---------------------------------------------------------------------------
class ThreatDatabase:
    """
    ORM-free, thread-safe SQLite persistence layer for TS Tracer.

    Each public method opens its own connection, executes, commits/rolls back,
    then closes — no shared connection state between threads.  WAL journal mode
    allows concurrent readers alongside a single writer.
    """

    def __init__(self, db_path: str | Path = "threat_intel.db") -> None:
        self.db_path: Path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        logger.info("ThreatDatabase ready — %s", self.db_path.resolve())

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                    #
    # ------------------------------------------------------------------ #

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        """Yield a WAL-mode, FK-enforcing connection. Commits or rolls back."""
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA synchronous  = NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        """Create all tables and indices in one connection (idempotent)."""
        with self._connect() as conn:
            for stmt in _ALL_DDL:
                conn.execute(stmt)
            self._migrate_schema(conn)
        logger.debug("Schema initialised.")

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        """
        Additive, idempotent migrations for DBs created before a column existed.
        CREATE TABLE IF NOT EXISTS does not retrofit columns onto an existing
        table, so a pre-existing threat_intel.db from an older build of this
        app won't pick up new columns added to _ALL_DDL above. Check first;
        ALTER TABLE only if missing.
        """
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(stylometry)").fetchall()
        }
        if "sample_count" not in existing_cols:
            conn.execute(
                "ALTER TABLE stylometry ADD COLUMN sample_count INTEGER NOT NULL DEFAULT 1;"
            )
            logger.info(
                "Migration: added stylometry.sample_count "
                "(existing rows defaulted to 1 — see migrate_stylometry.py "
                "to recompute real fingerprints for pre-existing channels)."
            )

        channels_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(channels)").fetchall()
        }
        if "username" not in channels_cols:
            conn.execute("ALTER TABLE channels ADD COLUMN username TEXT;")
            logger.info(
                "Migration: added channels.username "
                "(existing rows default to NULL — re-spider to populate, "
                "or links fall back to t.me/c/<channel_id>)."
            )

        if "is_basic_group" not in channels_cols:
            conn.execute(
                "ALTER TABLE channels ADD COLUMN is_basic_group "
                "INTEGER NOT NULL DEFAULT 0;"
            )
            logger.info(
                "Migration: added channels.is_basic_group "
                "(existing rows default to 0/unknown-treated-as-channel — "
                "re-spider to populate the real value; see build_telegram_link())."
            )

    # Keep public alias for any external callers that relied on setup_tables()
    def setup_tables(self) -> None:
        """Alias for _init_schema() — idempotent, safe to call anytime."""
        self._init_schema()

    @staticmethod
    def _serialise_vector(arr: Optional[np.ndarray]) -> Optional[bytes]:
        if arr is None:
            return None
        return arr.astype(np.float32).tobytes()

    @staticmethod
    def _deserialise_vector(blob: Optional[bytes]) -> Optional[np.ndarray]:
        if blob is None:
            return None
        return np.frombuffer(blob, dtype=np.float32).copy()

    # ------------------------------------------------------------------ #
    #  Table 1 — channels                                                  #
    # ------------------------------------------------------------------ #

    def insert_channel(
        self,
        channel_id: str,
        channel_name: Optional[str] = None,
        username: Optional[str] = None,
        is_basic_group: bool = False,
        first_seen: Optional[datetime] = None,
        active_status: int = 1,
    ) -> None:
        """
        Insert a new channel, or update its name/username/type if it already
        exists (channels are revisited on every spider run, and Telegram
        channels can change their @username or display title over time —
        INSERT OR IGNORE alone would silently freeze both at whatever they
        were on first sight).

        is_basic_group: True if Telethon resolved this chat as a `Chat`
        (Telegram's old, capped-membership basic group) rather than a
        `Channel` (broadcast channel or supergroup). A basic Chat has no
        t.me/c/<id> deep-link form at all — build_telegram_link() uses this
        flag to avoid generating a link that can never resolve.
        """
        ts = (first_seen or datetime.now(tz=timezone.utc)).strftime('%Y-%m-%dT%H:%M:%SZ')
        sql = """
            INSERT INTO channels
                (channel_id, channel_name, username, is_basic_group,
                 first_seen, active_status)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (channel_id) DO UPDATE SET
                channel_name   = COALESCE(excluded.channel_name, channels.channel_name),
                username       = COALESCE(excluded.username, channels.username),
                is_basic_group = excluded.is_basic_group;
        """
        with self._connect() as conn:
            conn.execute(
                sql,
                (channel_id, channel_name, username, int(is_basic_group), ts, active_status),
            )
        logger.debug("insert_channel: %s (@%s)", channel_id, username or "—")

    def update_channel_status(self, channel_id: str, active_status: int) -> None:
        sql = "UPDATE channels SET active_status = ? WHERE channel_id = ?;"
        with self._connect() as conn:
            conn.execute(sql, (active_status, channel_id))

    def get_channel(self, channel_id: str) -> Optional[sqlite3.Row]:
        sql = "SELECT * FROM channels WHERE channel_id = ? LIMIT 1;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchone()

    def get_all_channels(self, active_only: bool = False) -> list[sqlite3.Row]:
        sql = "SELECT * FROM channels"
        if active_only:
            sql += " WHERE active_status = 1"
        sql += " ORDER BY first_seen DESC;"
        with self._connect() as conn:
            return conn.execute(sql).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 2 — stylometry_profiles (legacy)                              #
    # ------------------------------------------------------------------ #

    def upsert_stylometry(
        self,
        channel_id: str,
        punct: Optional[float] = None,
        caps: Optional[float] = None,
        csi: Optional[float] = None,
        vector: Optional[np.ndarray] = None,
    ) -> None:
        sql = """
            INSERT INTO stylometry_profiles
                (channel_id, punctuation_density, caps_ratio,
                 code_switch_index, vector_array)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (channel_id) DO UPDATE SET
                punctuation_density = excluded.punctuation_density,
                caps_ratio          = excluded.caps_ratio,
                code_switch_index   = excluded.code_switch_index,
                vector_array        = excluded.vector_array;
        """
        with self._connect() as conn:
            conn.execute(sql, (channel_id, punct, caps, csi, self._serialise_vector(vector)))
        logger.debug("upsert_stylometry: %s", channel_id)

    def get_stylometry(self, channel_id: str) -> Optional[dict]:
        sql = "SELECT * FROM stylometry_profiles WHERE channel_id = ? LIMIT 1;"
        with self._connect() as conn:
            row = conn.execute(sql, (channel_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["vector_array"] = self._deserialise_vector(result["vector_array"])
        return result

    # ------------------------------------------------------------------ #
    #  Table 3 — media_hashes                                              #
    # ------------------------------------------------------------------ #

    def insert_media_hash(self, channel_id: str, phash_value: str) -> int:
        sql = "INSERT INTO media_hashes (channel_id, phash_value) VALUES (?, ?);"
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, phash_value))
            return cur.lastrowid  # type: ignore[return-value]

    def get_media_hashes_by_channel(self, channel_id: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM media_hashes WHERE channel_id = ? ORDER BY hash_id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    def find_channels_by_phash(self, phash_value: str) -> list[sqlite3.Row]:
        sql = """
            SELECT DISTINCT c.*
            FROM media_hashes mh
            JOIN channels c USING (channel_id)
            WHERE mh.phash_value = ?;
        """
        with self._connect() as conn:
            return conn.execute(sql, (phash_value,)).fetchall()

    def bulk_insert_media_hashes(self, channel_id: str, phash_values: list[str]) -> None:
        sql = "INSERT INTO media_hashes (channel_id, phash_value) VALUES (?, ?);"
        rows = [(channel_id, h) for h in phash_values]
        with self._connect() as conn:
            conn.executemany(sql, rows)

    # ------------------------------------------------------------------ #
    #  Table 4 — network_topology                                          #
    # ------------------------------------------------------------------ #

    def insert_network_edge(
        self,
        target_channel: str,
        source_channel: str,
        edge_type: str = "FORWARD",
    ) -> int:
        sql = """
            INSERT INTO network_topology (target_channel, source_channel, edge_type)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (target_channel, source_channel, edge_type))
            return cur.lastrowid  # type: ignore[return-value]

    def get_edges_for_channel(
        self, channel_id: str, direction: str = "target"
    ) -> list[sqlite3.Row]:
        column = "target_channel" if direction == "target" else "source_channel"
        sql = f"SELECT * FROM network_topology WHERE {column} = ? ORDER BY edge_id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    def get_full_topology(self) -> list[sqlite3.Row]:
        sql = "SELECT * FROM network_topology ORDER BY edge_id;"
        with self._connect() as conn:
            return conn.execute(sql).fetchall()

    def bulk_insert_network_edges(self, edges: list[tuple[str, str, str]]) -> None:
        sql = """
            INSERT INTO network_topology (target_channel, source_channel, edge_type)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            conn.executemany(sql, edges)

    # ------------------------------------------------------------------ #
    #  Table 5 — financial_nodes                                           #
    # ------------------------------------------------------------------ #

    def insert_financial_node(
        self,
        channel_id: str,
        entity_type: str,
        entity_value: str,
    ) -> Optional[int]:
        """
        Record a UPI ID or bank account.  Uses INSERT OR IGNORE so
        re-ingesting the same message is idempotent.

        Raises ValueError for unknown entity_type values.
        """
        if entity_type not in _VALID_ENTITY_TYPES:
            raise ValueError(
                f"entity_type must be one of {sorted(_VALID_ENTITY_TYPES)}, "
                f"got {entity_type!r}"
            )
        sql = """
            INSERT OR IGNORE INTO financial_nodes (channel_id, entity_type, entity_value)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, entity_type, entity_value))
            return cur.lastrowid if cur.rowcount else None

    def get_financial_nodes_by_channel(self, channel_id: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM financial_nodes WHERE channel_id = ? ORDER BY node_id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    def find_channels_by_entity(self, entity_value: str) -> list[sqlite3.Row]:
        sql = """
            SELECT DISTINCT c.*
            FROM financial_nodes fn
            JOIN channels c USING (channel_id)
            WHERE fn.entity_value = ?;
        """
        with self._connect() as conn:
            return conn.execute(sql, (entity_value,)).fetchall()

    def get_all_financial_nodes(self) -> list[sqlite3.Row]:
        """
        All financial nodes across every channel, joined with channel_name
        and username (for t.me deep links).

        Added so the GUI can populate its Entity Vault / Live Intercept tabs
        from historical DB data on startup — previously those tabs had no
        way to show anything until a fresh live spider run produced new
        signal lines, so existing intel already sitting in threat_intel.db
        from a prior run was invisible in the UI.
        """
        sql = """
            SELECT fn.*, COALESCE(c.channel_name, fn.channel_id) AS channel_name,
                   c.username, c.first_seen
            FROM financial_nodes fn
            LEFT JOIN channels c USING (channel_id)
            ORDER BY fn.node_id;
        """
        with self._connect() as conn:
            return conn.execute(sql).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 6 — communication_nodes                                       #
    # ------------------------------------------------------------------ #

    def insert_communication_node(self, channel_id: str, phone_number: str) -> Optional[int]:
        """Insert a phone number. INSERT OR IGNORE prevents duplicates."""
        sql = """
            INSERT OR IGNORE INTO communication_nodes (channel_id, phone_number)
            VALUES (?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, phone_number))
            return cur.lastrowid if cur.rowcount else None

    def get_communication_nodes_by_channel(self, channel_id: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM communication_nodes WHERE channel_id = ? ORDER BY node_id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    def get_all_communication_nodes(self) -> list[sqlite3.Row]:
        """All phone numbers across every channel, joined with channel_name and username."""
        sql = """
            SELECT cn.*, COALESCE(c.channel_name, cn.channel_id) AS channel_name,
                   c.username, c.first_seen
            FROM communication_nodes cn
            LEFT JOIN channels c USING (channel_id)
            ORDER BY cn.node_id;
        """
        with self._connect() as conn:
            return conn.execute(sql).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 6b — email_nodes  (NEW — see _ALL_DDL docstring)              #
    # ------------------------------------------------------------------ #

    def insert_email_node(self, channel_id: str, email: str) -> Optional[int]:
        """Insert an email address. INSERT OR IGNORE prevents duplicates."""
        sql = """
            INSERT OR IGNORE INTO email_nodes (channel_id, email)
            VALUES (?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, email))
            return cur.lastrowid if cur.rowcount else None

    def get_email_nodes_by_channel(self, channel_id: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM email_nodes WHERE channel_id = ? ORDER BY node_id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    def get_all_email_nodes(self) -> list[sqlite3.Row]:
        """All email addresses across every channel, joined with channel_name and username."""
        sql = """
            SELECT en.*, COALESCE(c.channel_name, en.channel_id) AS channel_name,
                   c.username, c.first_seen
            FROM email_nodes en
            LEFT JOIN channels c USING (channel_id)
            ORDER BY en.node_id;
        """
        with self._connect() as conn:
            return conn.execute(sql).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 7 — infrastructure_links                                      #
    # ------------------------------------------------------------------ #

    def insert_infrastructure_link(self, channel_id: str, domain_type: str, url: str) -> int:
        sql = """
            INSERT INTO infrastructure_links (channel_id, domain_type, url)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, domain_type, url))
            return cur.lastrowid  # type: ignore[return-value]

    def get_infrastructure_links_by_channel(self, channel_id: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM infrastructure_links WHERE channel_id = ? ORDER BY link_id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 8 — interlinked_channels                                      #
    # ------------------------------------------------------------------ #

    def insert_interlinked_channel(self, source_channel: str, mentioned_channel: str) -> int:
        sql = """
            INSERT INTO interlinked_channels (source_channel, mentioned_channel)
            VALUES (?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (source_channel, mentioned_channel))
            return cur.lastrowid  # type: ignore[return-value]

    def get_interlinked_channels(self, source_channel: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM interlinked_channels WHERE source_channel = ? ORDER BY link_id;"
        with self._connect() as conn:
            return conn.execute(sql, (source_channel,)).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 9 — payload_links                                             #
    # ------------------------------------------------------------------ #

    def insert_payload_link(
        self,
        channel_id: str,
        link_url: str,
        provider: str,
    ) -> Optional[int]:
        """INSERT OR IGNORE — duplicate (channel_id, link_url) is a no-op."""
        sql = """
            INSERT OR IGNORE INTO payload_links (channel_id, link_url, provider)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, link_url, provider))
            row_id: Optional[int] = cur.lastrowid if cur.rowcount else None
        logger.debug(
            "insert_payload_link: channel=%s provider=%s inserted=%s",
            channel_id, provider, row_id is not None,
        )
        return row_id

    def get_payload_links_by_channel(self, channel_id: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM payload_links WHERE channel_id = ? ORDER BY id;"
        with self._connect() as conn:
            return conn.execute(sql, (channel_id,)).fetchall()

    def get_payload_links_by_provider(self, provider: str) -> list[sqlite3.Row]:
        sql = "SELECT * FROM payload_links WHERE provider = ? ORDER BY id;"
        with self._connect() as conn:
            return conn.execute(sql, (provider,)).fetchall()

    def get_all_payload_links(self) -> list[sqlite3.Row]:
        """All payload links across every channel, joined with channel_name and username."""
        sql = """
            SELECT pl.*, COALESCE(c.channel_name, pl.channel_id) AS channel_name,
                   c.username, c.first_seen
            FROM payload_links pl
            LEFT JOIN channels c USING (channel_id)
            ORDER BY pl.id;
        """
        with self._connect() as conn:
            return conn.execute(sql).fetchall()

    def bulk_insert_payload_links(self, rows: list[tuple[str, str, str]]) -> int:
        """Batch insert; returns number of rows actually inserted."""
        sql = """
            INSERT OR IGNORE INTO payload_links (channel_id, link_url, provider)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            cur = conn.executemany(sql, rows)
            return cur.rowcount

    # ------------------------------------------------------------------ #
    #  Table 10b — messages  (raw text — NEW, see _ALL_DDL docstring)      #
    # ------------------------------------------------------------------ #

    def insert_message(
        self,
        channel_id: str,
        text: str,
        message_id: Optional[int] = None,
        timestamp: Optional[datetime] = None,
    ) -> None:
        """
        Persist raw message text. UNIQUE(channel_id, message_id) makes this
        idempotent across re-runs, EXCEPT when message_id is None (Telethon
        always provides one in practice, but the column allows NULL for
        future non-Telegram sources) — NULL never collides with itself in
        SQLite's UNIQUE constraint, so those rows are not deduplicated.
        """
        ts = (timestamp or datetime.now(tz=timezone.utc)).strftime('%Y-%m-%dT%H:%M:%SZ')
        sql = """
            INSERT OR IGNORE INTO messages (channel_id, message_id, text, timestamp)
            VALUES (?, ?, ?, ?);
        """
        with self._connect() as conn:
            conn.execute(sql, (channel_id, message_id, text, ts))
        logger.debug("insert_message: channel=%s msg_id=%s", channel_id, message_id)

    def get_messages_by_channel(
        self, channel_id: str, limit: int = 200
    ) -> list[sqlite3.Row]:
        sql = """
            SELECT * FROM messages
            WHERE channel_id = ?
            ORDER BY timestamp DESC
            LIMIT ?;
        """
        with self._connect() as conn:
            return conn.execute(sql, (channel_id, limit)).fetchall()

    def get_all_messages(self, limit: int = 1000) -> list[sqlite3.Row]:
        """
        Most recent messages across every channel, joined with channel_name
        and username so callers can build a direct t.me deep link without a
        second query per row.
        """
        sql = """
            SELECT m.*, COALESCE(c.channel_name, m.channel_id) AS channel_name,
                   c.username
            FROM messages m
            LEFT JOIN channels c USING (channel_id)
            ORDER BY m.timestamp DESC
            LIMIT ?;
        """
        with self._connect() as conn:
            return conn.execute(sql, (limit,)).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 10 — ocr_logs                                                 #
    # ------------------------------------------------------------------ #

    def insert_ocr_content(
        self,
        channel_id: str,
        extracted_text: str,
        timestamp: Optional[datetime] = None,
    ) -> int:
        ts = (timestamp or datetime.now(tz=timezone.utc)).strftime('%Y-%m-%dT%H:%M:%SZ')
        sql = """
            INSERT INTO ocr_logs (channel_id, extracted_text, timestamp)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            cur = conn.execute(sql, (channel_id, extracted_text, ts))
            row_id: int = cur.lastrowid  # type: ignore[assignment]
        logger.debug("insert_ocr_content: channel=%s id=%d", channel_id, row_id)
        return row_id

    def get_ocr_logs_by_channel(
        self, channel_id: str, limit: int = 100
    ) -> list[sqlite3.Row]:
        sql = """
            SELECT * FROM ocr_logs
            WHERE channel_id = ?
            ORDER BY timestamp DESC
            LIMIT ?;
        """
        with self._connect() as conn:
            return conn.execute(sql, (channel_id, limit)).fetchall()

    def get_all_ocr_logs(self, limit: int = 500) -> list[sqlite3.Row]:
        """
        Most recent OCR log rows across every channel, joined with
        channel_name and username (for t.me deep links). Capped at
        *limit* — GUI startup-load should not try to render thousands of
        rows into a QTableWidget at once.
        """
        sql = """
            SELECT o.*, COALESCE(c.channel_name, o.channel_id) AS channel_name,
                   c.username
            FROM ocr_logs o
            LEFT JOIN channels c USING (channel_id)
            ORDER BY o.timestamp DESC
            LIMIT ?;
        """
        with self._connect() as conn:
            return conn.execute(sql, (limit,)).fetchall()

    def search_ocr_content(self, keyword: str) -> list[sqlite3.Row]:
        sql = """
            SELECT * FROM ocr_logs

            WHERE extracted_text LIKE ?
            ORDER BY timestamp DESC;
        """
        with self._connect() as conn:
            return conn.execute(sql, (f"%{keyword}%",)).fetchall()

    # ------------------------------------------------------------------ #
    #  Table 11 — stylometry (JSON fingerprint)                            #
    # ------------------------------------------------------------------ #

    def upsert_stylometry_fingerprint(
        self,
        channel_id: str,
        vector_data: str,
    ) -> None:
        """
        Merge a new message's fingerprint into the channel's running-average
        fingerprint, weighted by sample_count.

        FIX (2nd pass): the old insert_stylometry_fingerprint() used
        INSERT OR REPLACE, so each new message overwrote the channel's whole
        fingerprint with that single message's vector — never an aggregate.
        Verified against the live DB: every stored row was just whatever
        message happened to be processed last, not a behavioural profile of
        the channel. This method instead computes
            new_avg = (old_avg * old_count + new_vector) / (old_count + 1)
        per dimension, so the stored fingerprint converges toward the
        channel's actual long-run writing style as more messages arrive.

        Raises ValueError if vector_data is not a valid JSON list, or if its
        length doesn't match the existing stored vector for this channel
        (mixing dimensionalities silently would corrupt the average).
        """
        try:
            new_vec = json.loads(vector_data)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"vector_data must be valid JSON; got: {vector_data!r}"
            ) from exc
        if not isinstance(new_vec, list):
            raise ValueError(
                f"vector_data must be a JSON list, got {type(new_vec).__name__}"
            )

        updated_at = datetime.now(tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

        with self._connect() as conn:
            row = conn.execute(
                "SELECT fingerprint_vector, sample_count FROM stylometry "
                "WHERE channel_id = ? LIMIT 1;",
                (channel_id,),
            ).fetchone()

            if row is None:
                # First sample for this channel — store as-is.
                conn.execute(
                    "INSERT INTO stylometry "
                    "(channel_id, fingerprint_vector, sample_count, updated_at) "
                    "VALUES (?, ?, 1, ?);",
                    (channel_id, json.dumps(new_vec), updated_at),
                )
                logger.debug(
                    "upsert_stylometry_fingerprint: %s — first sample (n=1)",
                    channel_id,
                )
                return

            old_vec = json.loads(row["fingerprint_vector"])
            old_n   = row["sample_count"]

            if len(old_vec) != len(new_vec):
                raise ValueError(
                    f"Dimension mismatch for {channel_id}: stored vector has "
                    f"{len(old_vec)} dims, new vector has {len(new_vec)}. "
                    "Run migrate_stylometry.py to rebuild this channel's "
                    "fingerprint before continuing."
                )

            new_n = old_n + 1
            merged = [
                (old_v * old_n + new_v) / new_n
                for old_v, new_v in zip(old_vec, new_vec)
            ]
            merged_rounded = [round(float(x), 6) for x in merged]

            conn.execute(
                "UPDATE stylometry SET fingerprint_vector = ?, "
                "sample_count = ?, updated_at = ? WHERE channel_id = ?;",
                (json.dumps(merged_rounded), new_n, updated_at, channel_id),
            )
        logger.debug(
            "upsert_stylometry_fingerprint: %s — merged sample n=%d",
            channel_id, new_n,
        )

    def insert_stylometry_fingerprint(self, channel_id: str, vector_data: str) -> None:
        """
        Deprecated alias for upsert_stylometry_fingerprint().

        Kept so any external caller still using the old overwrite-style name
        continues to work, but now gets the running-average behaviour rather
        than a silent full overwrite.
        """
        self.upsert_stylometry_fingerprint(channel_id, vector_data)

    def get_stylometry_fingerprint(self, channel_id: str) -> Optional[dict]:
        """Return dict with fingerprint_vector as list[float], or None."""
        sql = "SELECT * FROM stylometry WHERE channel_id = ? LIMIT 1;"
        with self._connect() as conn:
            row = conn.execute(sql, (channel_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["fingerprint_vector"] = json.loads(result["fingerprint_vector"])
        return result

    def get_all_stylometry_fingerprints(self) -> list[dict]:
        """Return all stored fingerprints for bulk analysis."""
        sql = "SELECT * FROM stylometry ORDER BY updated_at DESC;"
        with self._connect() as conn:
            rows = conn.execute(sql).fetchall()
        results = []
        for row in rows:
            r = dict(row)
            r["fingerprint_vector"] = json.loads(r["fingerprint_vector"])
            results.append(r)
        return results

    # ------------------------------------------------------------------ #
    #  Table 12 — asset_fingerprints                                       #
    # ------------------------------------------------------------------ #

    def insert_asset_fingerprint(
        self,
        channel_id: str,
        file_hash: str,
        asset_type: str,
    ) -> None:
        """INSERT OR IGNORE — duplicate (channel_id, file_hash) is silently dropped."""
        sql = """
            INSERT OR IGNORE INTO asset_fingerprints (channel_id, file_hash, asset_type)
            VALUES (?, ?, ?);
        """
        with self._connect() as conn:
            conn.execute(sql, (channel_id, str(file_hash), asset_type))
        logger.debug("insert_asset_fingerprint: channel=%s type=%s", channel_id, asset_type)

    # ------------------------------------------------------------------ #
    #  Aggregate summary                                                   #
    # ------------------------------------------------------------------ #

    def channel_summary(self, channel_id: str) -> dict:
        """Return a full aggregate summary for a channel in one connection."""
        with self._connect() as conn:
            channel_row = conn.execute(
                "SELECT * FROM channels WHERE channel_id = ? LIMIT 1;",
                (channel_id,),
            ).fetchone()

            stylo_row = conn.execute(
                "SELECT * FROM stylometry_profiles WHERE channel_id = ? LIMIT 1;",
                (channel_id,),
            ).fetchone()

            stylo_fp_row = conn.execute(
                "SELECT * FROM stylometry WHERE channel_id = ? LIMIT 1;",
                (channel_id,),
            ).fetchone()

            hash_count: int = conn.execute(
                "SELECT COUNT(*) FROM media_hashes WHERE channel_id = ?;",
                (channel_id,),
            ).fetchone()[0]

            edges = conn.execute(
                "SELECT * FROM network_topology WHERE target_channel = ?;",
                (channel_id,),
            ).fetchall()

            fin_nodes = conn.execute(
                "SELECT * FROM financial_nodes WHERE channel_id = ?;",
                (channel_id,),
            ).fetchall()

            comm_nodes = conn.execute(
                "SELECT * FROM communication_nodes WHERE channel_id = ?;",
                (channel_id,),
            ).fetchall()

            infra_links = conn.execute(
                "SELECT * FROM infrastructure_links WHERE channel_id = ?;",
                (channel_id,),
            ).fetchall()

            inter_links = conn.execute(
                "SELECT * FROM interlinked_channels WHERE source_channel = ?;",
                (channel_id,),
            ).fetchall()

            payload_links = conn.execute(
                "SELECT * FROM payload_links WHERE channel_id = ?;",
                (channel_id,),
            ).fetchall()

            ocr_count: int = conn.execute(
                "SELECT COUNT(*) FROM ocr_logs WHERE channel_id = ?;",
                (channel_id,),
            ).fetchone()[0]

        stylo_dict: Optional[dict] = None
        if stylo_row is not None:
            stylo_dict = dict(stylo_row)
            stylo_dict["vector_array"] = self._deserialise_vector(stylo_dict["vector_array"])

        stylo_fp_dict: Optional[dict] = None
        if stylo_fp_row is not None:
            stylo_fp_dict = dict(stylo_fp_row)
            stylo_fp_dict["fingerprint_vector"] = json.loads(
                stylo_fp_dict["fingerprint_vector"]
            )

        return {
            "channel":                dict(channel_row) if channel_row else None,
            "stylometry":             stylo_dict,
            "stylometry_fingerprint": stylo_fp_dict,
            "media_hash_count":       hash_count,
            "network_edges":          [dict(e) for e in edges],
            "financial_nodes":        [dict(n) for n in fin_nodes],
            "communication_nodes":    [dict(n) for n in comm_nodes],
            "infrastructure_links":   [dict(n) for n in infra_links],
            "interlinked_channels":   [dict(n) for n in inter_links],
            "payload_links":          [dict(p) for p in payload_links],
            "ocr_log_count":          ocr_count,
        }

    def close(self) -> None:
        """No-op: connections are per-method; nothing to close."""
        logger.debug("ThreatDatabase.close() called — no persistent connection.")


# ---------------------------------------------------------------------------
# Smoke-test — python storage.py
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    db = ThreatDatabase(db_path)

    db.insert_channel("@scam_ch_001", "Fake Investment Alpha", active_status=1)
    db.insert_channel("@scam_ch_002", "Fake Investment Beta",  active_status=0)

    vec = np.random.rand(128).astype(np.float32)
    db.upsert_stylometry("@scam_ch_001", punct=0.043, caps=0.21, csi=0.67, vector=vec)
    profile = db.get_stylometry("@scam_ch_001")
    assert profile is not None and profile["vector_array"].shape == (128,)
    print("✓  stylometry round-trip OK")

    db.bulk_insert_media_hashes("@scam_ch_001", ["abcdef1234567890", "1234567890abcdef"])
    assert len(db.find_channels_by_phash("abcdef1234567890")) == 1
    print("✓  media hash cross-lookup OK")

    db.insert_network_edge("@scam_ch_001", "@scam_ch_002", "FORWARD")
    assert len(db.get_edges_for_channel("@scam_ch_001")) == 1
    print("✓  network edge insert/lookup OK")

    db.insert_financial_node("@scam_ch_001", "UPI",  "scammer@ybl")
    db.insert_financial_node("@scam_ch_001", "BANK", "9876543210/HDFC/HDFC0001234")
    # Duplicate should be silently ignored
    dup = db.insert_financial_node("@scam_ch_001", "UPI", "scammer@ybl")
    assert dup is None
    assert len(db.find_channels_by_entity("scammer@ybl")) == 1
    print("✓  financial node pivot + dedup OK")

    try:
        db.insert_financial_node("@scam_ch_001", "CRYPTO", "0xDEAD")
        assert False, "Should have raised ValueError"
    except ValueError:
        print("✓  financial node entity_type guard OK")

    db.insert_communication_node("@scam_ch_001", "+919876543210")
    dup_phone = db.insert_communication_node("@scam_ch_001", "+919876543210")
    assert dup_phone is None
    print("✓  communication node dedup OK")

    rid1 = db.insert_payload_link("@scam_ch_001", "https://mega.nz/abc", "MEGA")
    rid2 = db.insert_payload_link("@scam_ch_001", "https://drive.google.com/xyz", "DRIVE")
    dup_link = db.insert_payload_link("@scam_ch_001", "https://mega.nz/abc", "MEGA")
    assert rid1 is not None and rid2 is not None and dup_link is None
    print("✓  payload_links dedup OK")

    ocr_id = db.insert_ocr_content("@scam_ch_001", "Send ₹500 to win ₹50,000!")
    assert isinstance(ocr_id, int) and ocr_id > 0
    assert len(db.search_ocr_content("₹500")) == 1
    print("✓  ocr_logs insert/search OK")

    fp1 = json.dumps([1.0, 1.0, 1.0, 1.0, 1.0, 1.0])
    db.upsert_stylometry_fingerprint("@scam_ch_001", fp1)
    result = db.get_stylometry_fingerprint("@scam_ch_001")
    assert result is not None and len(result["fingerprint_vector"]) == 6
    assert result["sample_count"] == 1
    print("✓  stylometry fingerprint — first sample OK")

    # A second sample of all-zeros should average to 0.5 per dim, not overwrite to 0.0
    fp2 = json.dumps([0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    db.upsert_stylometry_fingerprint("@scam_ch_001", fp2)
    result2 = db.get_stylometry_fingerprint("@scam_ch_001")
    assert result2["sample_count"] == 2
    assert all(abs(v - 0.5) < 1e-9 for v in result2["fingerprint_vector"]), result2
    print("✓  stylometry fingerprint — running average OK (was: full overwrite)")

    # Mismatched dimensionality must raise, not silently corrupt the average
    try:
        db.upsert_stylometry_fingerprint("@scam_ch_001", json.dumps([0.1, 0.2]))
        assert False, "Should have raised ValueError on dimension mismatch"
    except ValueError:
        print("✓  stylometry dimension-mismatch guard OK")

    # Backward-compat alias still works
    db.insert_stylometry_fingerprint("@scam_ch_002", json.dumps([0.2] * 6))
    assert db.get_stylometry_fingerprint("@scam_ch_002") is not None
    print("✓  insert_stylometry_fingerprint alias OK")

    db.insert_asset_fingerprint("@scam_ch_001", "file_12345", "sticker")
    db.insert_asset_fingerprint("@scam_ch_001", "file_12345", "sticker")  # dedup
    print("✓  asset fingerprint dedup OK")

    summary = db.channel_summary("@scam_ch_001")
    assert summary["media_hash_count"] == 2
    assert summary["ocr_log_count"] == 1
    print("✓  channel_summary OK")

    # messages table — raw text persistence (NEW)
    db.insert_message(channel_id="@scam_ch_001", text="Hello world", message_id=1)
    db.insert_message(channel_id="@scam_ch_001", text="Hello world DUPLICATE", message_id=1)  # same msg_id -> ignored
    msgs = db.get_messages_by_channel("@scam_ch_001")
    assert len(msgs) == 1 and msgs[0]["text"] == "Hello world"
    all_msgs = db.get_all_messages()
    assert len(all_msgs) == 1
    print("✓  messages insert/dedup-by-message_id OK")

    # channel username upsert — should backfill without clobbering on re-insert
    db.insert_channel(channel_id="@scam_ch_001", channel_name="Scam Channel One")
    db.insert_channel(channel_id="@scam_ch_001", username="scamchannel1")
    ch = db.get_channel("@scam_ch_001")
    assert ch["channel_name"] == "Scam Channel One" and ch["username"] == "scamchannel1"
    db.insert_channel(channel_id="@scam_ch_001", channel_name=None, username=None)
    ch2 = db.get_channel("@scam_ch_001")
    assert ch2["channel_name"] == "Scam Channel One" and ch2["username"] == "scamchannel1"
    print("✓  channel username/name upsert (backfill without clobber) OK")

    # email_nodes — was logged-only before, never persisted (NEW)
    db.insert_email_node(channel_id="@scam_ch_001", email="scammer@gmail.com")
    db.insert_email_node(channel_id="@scam_ch_001", email="scammer@gmail.com")  # dedup
    emails = db.get_email_nodes_by_channel("@scam_ch_001")
    assert len(emails) == 1 and emails[0]["email"] == "scammer@gmail.com"
    all_emails = db.get_all_email_nodes()
    assert len(all_emails) == 1 and all_emails[0]["channel_name"] == "Scam Channel One"
    print("✓  email_nodes insert/dedup OK")

    print(f"\nAll smoke-tests passed.  DB at: {db_path}")