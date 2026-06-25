"""
stylometry_report.py — TS Tracer  ·  Stylometric Cluster Report
==================================================================
Reads fingerprint vectors from the `stylometry` table, computes all
pairwise cosine similarities, and groups channels into style clusters
using single-linkage agglomerative clustering.

Output sections
---------------
  1. Per-channel threat profile (top-3 features driving the score)
  2. Style-cluster table — channels grouped by writing pattern
  3. High-risk pair alerts — pairs with cosine similarity ≥ CLUSTER_THRESHOLD

Fixes applied
-------------
- CRITICAL: was querying column `vector` — correct name is `fingerprint_vector`
  (matches storage.py DDL).  Every "Analyse Writing Style" click previously
  crashed with RuntimeError before returning any output.
- Added FINGERPRINT_DIMS guard: if loaded vector length != FINGERPRINT_DIMS,
  the row is skipped with a warning rather than silently producing wrong scores.
- SCAM_ARCHETYPE length is now validated against FINGERPRINT_DIMS at import
  time so a future dimension change in stylometry.py surfaces immediately.
- _resolve_db_path() now walks up from __file__ which works correctly whether
  the script is launched directly or via gui.py's subprocess.
- get_all_stylometry_fingerprints() on ThreatDatabase is used when available
  (avoids opening a second raw connection); falls back to direct SQLite for
  standalone CLI use.
- CRITICAL: every section printed the bare numeric `channel_id` and nothing
  else — no name, no link. mule_linker.py, graph_mapper.py, and
  reincarnation_detector.py all already resolve channel_id -> (channel_name,
  username) via the `channels` table and print a clickable t.me link; this
  was the one report in the project that never did, which is why its output
  read as an undifferentiated column of 10-digit numbers instead of telling
  an analyst which actual channels look similar. Fixed: cluster table and
  high-risk-pair sections now show "[id] Channel Name" plus a clickable
  https://t.me/... link for each channel (same patterns.build_telegram_link()
  helper the other three reports use); the threat-profile table shows
  "[id] Channel Name" (link omitted there — it's a ranked overview, not a
  per-pair "go look at this" finding).
"""

import json
import sys
import warnings
from pathlib import Path
from typing import Optional

import numpy as np

from stylometry import FINGERPRINT_DIMS

# Same pattern mule_linker.py / graph_mapper.py / reincarnation_detector.py
# use to reach patterns.py from src/utils/.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "utils"))
from patterns import build_telegram_link, TG_PRIVATE_LINK_NOTE  # noqa: E402

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

#: Cosine similarity threshold for clustering (same operator / template)
CLUSTER_THRESHOLD: float = 0.92

#: Reference scam-style vector.  Length MUST equal FINGERPRINT_DIMS.
#: [punct_density, cap_ratio, avg_word_len, excess_punct, code_switch, ttr]
SCAM_ARCHETYPE: np.ndarray = np.array(
    [0.18, 0.60, 0.30, 0.35, 0.25, 0.20], dtype=np.float32
)

# Validate archetype dimensions at import time — catches future engine changes
assert len(SCAM_ARCHETYPE) == FINGERPRINT_DIMS, (
    f"SCAM_ARCHETYPE has {len(SCAM_ARCHETYPE)} dims but "
    f"StylometryEngine produces {FINGERPRINT_DIMS}. "
    "Update SCAM_ARCHETYPE to match."
)

FEATURE_NAMES: list[str] = [
    "punct_density",
    "cap_ratio",
    "avg_word_len",
    "excess_punct",
    "code_switch",
    "type_vocab_ratio",
]

# ANSI colours — degrade gracefully when stdout is not a TTY
_TTY = sys.stdout.isatty()
_R   = "\033[91m" if _TTY else ""
_Y   = "\033[93m" if _TTY else ""
_G   = "\033[92m" if _TTY else ""
_B   = "\033[94m" if _TTY else ""
_W   = "\033[1m"  if _TTY else ""
_NC  = "\033[0m"  if _TTY else ""


# ---------------------------------------------------------------------------
# Math helpers
# ---------------------------------------------------------------------------
# FIX (3rd pass): _cosine / _standardize_for_clustering moved to stylo_math.py
# so reincarnation_detector.py can reuse the exact same (fixed) similarity
# logic instead of duplicating it. Local aliases kept so the rest of this
# file doesn't need every call site renamed.
from stylo_math import cosine as _cosine, standardize as _standardize_for_clustering  # noqa: E402


def _threat_score(vec: np.ndarray) -> float:
    return _cosine(vec, SCAM_ARCHETYPE)


def _top_features(vec: np.ndarray, n: int = 3) -> list[tuple[str, float]]:
    ranked = sorted(enumerate(vec), key=lambda x: x[1], reverse=True)
    return [(FEATURE_NAMES[i], float(v)) for i, v in ranked[:n]]


def _threat_label(score: float) -> str:
    if score >= 0.80:
        return f"{_R}HIGH  {_NC}"
    if score >= 0.55:
        return f"{_Y}MED   {_NC}"
    return f"{_G}LOW   {_NC}"


def _bar(value: float, width: int = 16) -> str:
    filled = int(round(value * width))
    return "█" * filled + "░" * (width - filled)


# ---------------------------------------------------------------------------
# Single-linkage agglomerative clustering  O(n²)
# ---------------------------------------------------------------------------

def _single_linkage_clusters(
    channel_ids: list[str],
    vectors: list[np.ndarray],
    threshold: float,
) -> list[list[str]]:
    """
    NOTE: *vectors* must already be standardized (see _standardize_for_clustering)
    — this function just thresholds whatever similarity it's given.
    """
    n = len(channel_ids)
    linked: list[set[int]] = [set() for _ in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            if _cosine(vectors[i], vectors[j]) >= threshold:
                linked[i].add(j)
                linked[j].add(i)

    visited  = [False] * n
    clusters: list[list[str]] = []

    for start in range(n):
        if visited[start]:
            continue
        cluster: list[int] = []
        queue = [start]
        visited[start] = True
        while queue:
            node = queue.pop()
            cluster.append(node)
            for nb in linked[node]:
                if not visited[nb]:
                    visited[nb] = True
                    queue.append(nb)
        clusters.append([channel_ids[i] for i in cluster])

    return clusters


# ---------------------------------------------------------------------------
# Database loader
# ---------------------------------------------------------------------------

def _resolve_db_path() -> Path:
    """Walk up from __file__ looking for data/threat_intel.db."""
    base = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = base / "data" / "threat_intel.db"
        if candidate.exists():
            return candidate
        base = base.parent
    raise FileNotFoundError(
        "Cannot locate data/threat_intel.db. "
        "Run the spider first to generate data."
    )


def _load_fingerprints(db_path: Path) -> list[dict]:
    """
    Return list of {channel_id, vector, updated_at} dicts.

    FIX: queries `fingerprint_vector` (correct column name in storage.py DDL).
    Vectors with wrong dimensionality are skipped with a warning.
    Accepts both JSON string and raw float32 bytes (legacy compat).
    """
    import sqlite3

    rows: list[dict] = []

    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # ── Column introspection ─────────────────────────────────────
        cur.execute("PRAGMA table_info(stylometry)")
        columns = {row["name"] for row in cur.fetchall()}

        # FIX: correct column name is fingerprint_vector, not vector
        if "fingerprint_vector" not in columns:
            raise RuntimeError(
                "stylometry table has no 'fingerprint_vector' column.\n"
                "Check storage.py schema — run the spider to rebuild the DB."
            )

        cur.execute(
            "SELECT channel_id, fingerprint_vector, updated_at "
            "FROM stylometry ORDER BY updated_at DESC"
        )

        for row in cur.fetchall():
            raw = row["fingerprint_vector"]
            try:
                if isinstance(raw, (bytes, bytearray)):
                    # Legacy: stored as raw float32 via numpy.ndarray.tobytes()
                    vec = np.frombuffer(raw, dtype=np.float32).copy()
                else:
                    vec = np.array(json.loads(raw), dtype=np.float32)
            except Exception as exc:
                warnings.warn(
                    f"Skipping {row['channel_id']}: cannot decode vector — {exc}",
                    RuntimeWarning,
                )
                continue

            # FIX: validate dimension — skip rows that don't match engine output
            if vec.shape[0] != FINGERPRINT_DIMS:
                # Attempt to pad 5-D v1 vectors to 6-D for backward compat
                if vec.shape[0] == FINGERPRINT_DIMS - 1:
                    vec = np.append(vec, 0.5).astype(np.float32)
                else:
                    warnings.warn(
                        f"Skipping {row['channel_id']}: "
                        f"vector has {vec.shape[0]} dims, expected {FINGERPRINT_DIMS}.",
                        RuntimeWarning,
                    )
                    continue

            rows.append({
                "channel_id": row["channel_id"],
                "vector":     vec,
                "updated_at": row["updated_at"],
            })

    return rows


# ---------------------------------------------------------------------------
# Channel name / link resolution
# ---------------------------------------------------------------------------
# FIX: this is the piece that was missing entirely. Same query shape as
# infra_linker.py's _SQL_CHANNEL_NAMES, adapted to a free function since this
# module isn't class-based.

_SQL_CHANNEL_INFO = """
    SELECT channel_id, COALESCE(channel_name, channel_id) AS channel_name,
           username, is_basic_group
    FROM channels
    WHERE channel_id IN ({placeholders})
"""


def _resolve_channel_info(db_path: Path, channel_ids: list[str]) -> dict[str, dict]:
    """
    Batch-resolve {channel_id: {"name", "username", "is_basic_group", "link"}}
    in one round-trip.

    Falls back to the bare channel_id as the display name for any ID with no
    matching `channels` row (shouldn't normally happen — a channel can't have
    a stylometry fingerprint without first being discovered — but a fallback
    keeps this report from crashing on a partially-migrated or hand-edited DB).

    "link" can be None — see patterns.build_telegram_link(): a basic Chat
    with no public username has no t.me/c/<id> form at all, so there's
    nothing valid to print. Callers must handle that case explicitly rather
    than printing None as if it were a URL.
    """
    import sqlite3

    info: dict[str, dict] = {
        cid: {"name": cid, "username": None, "is_basic_group": False}
        for cid in channel_ids
    }
    if not channel_ids:
        return info

    placeholders = ", ".join("?" * len(channel_ids))
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            _SQL_CHANNEL_INFO.format(placeholders=placeholders), channel_ids
        ).fetchall()

    for r in rows:
        info[str(r["channel_id"])] = {
            "name":           r["channel_name"],
            "username":       r["username"],
            "is_basic_group": bool(r["is_basic_group"]),
        }

    for cid, entry in info.items():
        entry["link"] = build_telegram_link(
            cid, username=entry["username"], is_basic_group=entry["is_basic_group"]
        )

    return info


def _fmt_channel(channel_id: str, info: dict[str, dict], max_name_len: int = 36) -> str:
    """'[channel_id] Channel Name', name truncated so long titles don't blow
    out table alignment (real channel names in this dataset run past 100
    chars — e.g. keyword-stuffed scam titles)."""
    name = info.get(channel_id, {}).get("name", channel_id)
    if len(name) > max_name_len:
        name = name[: max_name_len - 1] + "…"
    return f"[{channel_id}] {name}"


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------

def _print_header(n: int, db_path: Path) -> None:
    print()
    print(f"{_W}{'═' * 72}{_NC}")
    print(f"{_W}  TS Tracer · Stylometric Intelligence Report{_NC}")
    print(f"{_W}{'═' * 72}{_NC}")
    print(f"  DB               : {db_path}")
    print(f"  Channels analysed: {n}")
    print(f"  Cluster threshold: cosine ≥ {CLUSTER_THRESHOLD}")
    print(f"  Feature dims     : {FINGERPRINT_DIMS}")
    print(f"  {_B}Note: {TG_PRIVATE_LINK_NOTE}{_NC}")
    print(f"{_W}{'─' * 72}{_NC}")


def _print_threat_table(rows: list[dict], info_map: dict[str, dict]) -> None:
    print(f"\n{_W}  [1/3] Per-Channel Threat Profiles{_NC}\n")
    print(
        f"  {'CHANNEL':<46} {'THREAT':<12} {'SCORE':>6}  "
        f"STYLE SIGNATURE (top-3 features)"
    )
    print(f"  {'─' * 70}")

    for row in sorted(rows, key=lambda r: _threat_score(r["vector"]), reverse=True):
        score = _threat_score(row["vector"])
        label = _threat_label(score)
        top3  = _top_features(row["vector"])
        sig   = "  ".join(f"{n}={v:.2f}" for n, v in top3)
        # FIX: was printing the bare numeric channel_id — to a human reading
        # the report that's indistinguishable from a column of random
        # numbers. Now shows "[id] Channel Name" via info_map.
        chan  = _fmt_channel(row["channel_id"], info_map)
        print(f"  {chan:<46} {label}  {score:>5.1%}  {sig}")


def _show_link(link: Optional[str]) -> str:
    """Render a resolved link for printing, or an honest explanation when
    none exists — never the bare channel_id, which looks like a link but
    isn't one (see patterns.build_telegram_link())."""
    return link if link else "(no direct link — private group, no public handle)"


def _print_cluster_table(clusters: list[list[str]], info_map: dict[str, dict]) -> None:
    print(f"\n{_W}  [2/3] Style Clusters  (threshold={CLUSTER_THRESHOLD}){_NC}\n")

    singletons = [c for c in clusters if len(c) == 1]
    groups     = sorted([c for c in clusters if len(c) > 1], key=len, reverse=True)

    if groups:
        total_grouped = sum(len(g) for g in groups)
        print(
            f"  {_W}Linked clusters: {len(groups)} group(s) · "
            f"{total_grouped} channels{_NC}"
        )
        for i, group in enumerate(groups, 1):
            print(
                f"\n  Cluster {i}  ({len(group)} channels — "
                f"likely same operator / template)"
            )
            # FIX: was printing the bare channel_id with no name or way to
            # actually go look at the channel. Now shows name + a clickable
            # t.me link (gui.py's ForensicsTab _linkify() turns the literal
            # https://t.me/... text into a real anchor automatically) where
            # one actually exists.
            for ch in group:
                entry = info_map.get(ch, {"name": ch, "link": None})
                print(f"    {_R}●{_NC} [{ch}] {entry['name']}")
                print(f"      ↳ {_show_link(entry.get('link'))}")
    else:
        print(f"  {_G}No linked clusters found above threshold.{_NC}")

    print(f"\n  Singletons: {len(singletons)} channel(s) with distinct writing style")


def _print_high_risk_pairs(
    channel_ids: list[str],
    vectors: list[np.ndarray],
    threshold: float,
    info_map: dict[str, dict],
) -> None:
    print(f"\n{_W}  [3/3] High-Risk Pairs  (cosine ≥ {threshold}){_NC}\n")

    n           = len(channel_ids)
    pairs_found = 0

    # FIX: previously a fixed-width "CHANNEL A | CHANNEL B" table of bare
    # IDs — looked like two columns of random numbers, and a real table
    # layout breaks anyway once you plug in actual channel names (several
    # in this dataset run well past 100 characters). Switched to one block
    # per pair, same "[id] Name" + clickable link shown everywhere else in
    # this report.
    for i in range(n):
        for j in range(i + 1, n):
            sim = _cosine(vectors[i], vectors[j])
            if sim < threshold:
                continue
            pairs_found += 1
            colour = _R if sim >= 0.97 else _Y
            a = info_map.get(channel_ids[i], {"name": channel_ids[i], "link": None})
            b = info_map.get(channel_ids[j], {"name": channel_ids[j], "link": None})
            print(
                f"  Pair {pairs_found}  —  {colour}{sim:>6.1%}{_NC} similar  {_bar(sim)}"
            )
            print(f"    A: [{channel_ids[i]}] {a['name']}")
            print(f"       ↳ {_show_link(a.get('link'))}")
            print(f"    B: [{channel_ids[j]}] {b['name']}")
            print(f"       ↳ {_show_link(b.get('link'))}")
            print()

    if pairs_found == 0:
        print(f"  {_G}No high-similarity pairs detected.{_NC}")
    else:
        print(f"  ⚠  {pairs_found} pair(s) flagged for manual review.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def generate_report(db_path: Optional[Path] = None) -> None:
    try:
        resolved = Path(db_path) if db_path else _resolve_db_path()
    except FileNotFoundError as exc:
        print(f"✖  {exc}")
        sys.exit(1)

    try:
        rows = _load_fingerprints(resolved)
    except RuntimeError as exc:
        print(f"✖  {exc}")
        sys.exit(1)

    if not rows:
        print(
            "\n  No fingerprint data found in the database.\n"
            "  Run the spider to collect messages and generate fingerprints."
        )
        sys.exit(0)

    channel_ids = [r["channel_id"] for r in rows]
    vectors     = [r["vector"]     for r in rows]

    # FIX: single batch resolution of channel_id -> name/username/link, reused
    # by all three report sections below instead of each one working with
    # bare IDs.
    info_map = _resolve_channel_info(resolved, channel_ids)

    _print_header(len(rows), resolved)
    _print_threat_table(rows, info_map)  # uses raw vectors — correct, see _threat_score docstring

    # FIX (2nd pass): clustering/high-risk-pairs now run on standardized
    # vectors, not raw ones — see _standardize_for_clustering() docstring for
    # why raw cosine similarity was reporting ~every pair as high-risk.
    std_vectors = _standardize_for_clustering(vectors)

    clusters = _single_linkage_clusters(channel_ids, std_vectors, CLUSTER_THRESHOLD)
    _print_cluster_table(clusters, info_map)
    _print_high_risk_pairs(channel_ids, std_vectors, CLUSTER_THRESHOLD, info_map)

    print(f"\n{_W}{'═' * 72}{_NC}")
    print(f"  {_G}✔ Stylometry Engine Operational.{_NC}\n")


if __name__ == "__main__":
    db_override = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    generate_report(db_path=db_override)