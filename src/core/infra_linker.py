"""
infra_linker.py — TS Tracer  ·  Cross-Channel Shared-Infrastructure Forensics
=====================================================================
Detects shared infrastructure across Telegram channels by finding
overlapping financial nodes, phone numbers, and payload links.

Renamed (5th pass) from mule_linker.py / class MuleLinker.
-------------------------------------------------------------------
An investigator can't pass judgement on what a shared UPI handle or phone
number means — that's for a human reviewer to decide after looking at the
evidence. "Mule" names a specific criminal role (someone moving stolen
funds); this module doesn't determine that, it only reports that the same
entity appears in more than one channel. The old name asserted a conclusion
this code was never actually in a position to draw, so every reference to
"mule" and "syndicate" in this module's class name, CLI name, and output
text has been replaced with neutral, descriptive language. Functionality
is unchanged — find_shared_financials()/find_shared_phones()/
find_shared_links() behave exactly as before.

Fixes applied (carried over from mule_linker.py)
-------------------------------------------------
- Channel IDs kept as str throughout (_batch_resolve_names, _build_overlaps).
  Previously cast to int, which crashes on supergroup IDs like "-1001234567890".
- SQLite connection is now explicitly closed via contextlib.closing inside
  load_data helpers; was leaking a file handle per query in the old version.
- DB path resolution uses __file__ so the script works when launched by gui.py
  from any working directory, not just src/core/.
- CRITICAL (2nd pass): default db_path resolved to parent.parent (= src/), one
  level short of the real project root. __file__ is src/core/mule_linker.py,
  so parent=src/core, parent.parent=src/ — but data/threat_intel.db lives at
  the project root, i.e. parent.parent.parent. Verified by running this file
  directly: it reported ".../src/data/threat_intel.db" not found even though
  the real DB was sitting one level up. Fixed to parent.parent.parent.
- min_channel_overlap default changed to 1 (flags entities in > 1 channel).
- CRITICAL (3rd pass): every finding showed channel DISPLAY NAMES only — no
  IDs, no links, nothing an investigator could click through to. For a tool
  whose entire purpose is OSINT/monitoring, "the UPI X connects «Channel A»,
  «Channel B»" is not actionable; it doesn't tell you where to go look.
  _batch_resolve_names() now also resolves username, and every OverlapRecord
  carries a channel_links list built via patterns.build_telegram_link().
  generate_report() prints id + clickable link alongside every channel name.

New fix (5th pass)
-------------------
- _batch_resolve_names() now also resolves is_basic_group, and channel_links
  can contain None for a basic Chat with no public username — that entity
  has no t.me/c/<id> form at all (see patterns.build_telegram_link()), so
  printing one was always a dead link, not just a login-gated one. _hit()
  now prints a plain-text explanation instead of a URL in that case.
- generate_report() prints patterns.TG_PRIVATE_LINK_NOTE once up front, so
  a t.me/c/<id> link that IS valid isn't mistaken for broken just because it
  doesn't open in a logged-out browser.
"""

import sqlite3
import sys
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "utils"))
from patterns import build_telegram_link, TG_PRIVATE_LINK_NOTE  # noqa: E402


# ---------------------------------------------------------------------------
# Terminal colour helpers
# ---------------------------------------------------------------------------

class _C:
    _ON = sys.stdout.isatty()
    RED    = "\033[91m" if _ON else ""
    YELLOW = "\033[93m" if _ON else ""
    CYAN   = "\033[96m" if _ON else ""
    GREEN  = "\033[92m" if _ON else ""
    BOLD   = "\033[1m"  if _ON else ""
    DIM    = "\033[2m"  if _ON else ""
    RESET  = "\033[0m"  if _ON else ""


def _banner(text: str) -> str:
    bar = "─" * 60
    return f"\n{_C.BOLD}{bar}\n  {text}\n{bar}{_C.RESET}"


def _hit(label: str, entity: str, names: list[str], ids: list[str], links: list[Optional[str]]) -> str:
    # FIX (3rd pass): was one flat line — "'X' connects: «A», «B», «C»" — with
    # no IDs or links, so there was nothing for an investigator to act on
    # beyond a name they'd have to go search for manually. Each connected
    # channel now gets its own indented line with name + ID + a clickable
    # t.me link where one can actually exist.
    header = (
        f"  {_C.YELLOW}[SHARED ENTITY]{_C.RESET} "
        f"{label} {_C.YELLOW}'{entity}'{_C.RESET} found in {len(names)} channels:"
    )
    rows = []
    for name, cid, link in zip(names, ids, links):
        shown = link if link else "(no direct link — private group, no public handle)"
        rows.append(f"      {_C.CYAN}↳ {name}{_C.RESET} {_C.DIM}(id: {cid}){_C.RESET}  {shown}")
    return header + "\n" + "\n".join(rows)


def _info(text: str) -> str:
    return f"  {_C.DIM}{text}{_C.RESET}"


# ---------------------------------------------------------------------------
# Data containers
# ---------------------------------------------------------------------------

@dataclass
class OverlapRecord:
    entity_type:   str
    entity_value:  str
    channel_ids:   list[str] = field(default_factory=list)   # str, not int
    channel_names: list[str] = field(default_factory=list)
    channel_links: list[Optional[str]] = field(default_factory=list)  # may contain None


@dataclass
class ForensicsReport:
    financial_overlaps: list[OverlapRecord] = field(default_factory=list)
    phone_overlaps:     list[OverlapRecord] = field(default_factory=list)
    link_overlaps:      list[OverlapRecord] = field(default_factory=list)

    @property
    def total_hits(self) -> int:
        return (
            len(self.financial_overlaps)
            + len(self.phone_overlaps)
            + len(self.link_overlaps)
        )

    @property
    def is_clean(self) -> bool:
        return self.total_hits == 0


# ---------------------------------------------------------------------------
# Core class
# ---------------------------------------------------------------------------

class InfrastructureLinker:
    """
    Cross-channel relational forensics on a threat_intel SQLite database.

    Finds entities (UPI/bank handles, phone numbers, payload links) that
    appear in more than one monitored channel. It reports overlaps only —
    whether a given overlap indicates coordinated activity, a coincidence,
    or something else entirely is a judgement call for the analyst
    reviewing the output, not something this class decides.

    Parameters
    ----------
    db_path : str | Path
        Path to threat_intel.db.
    min_channel_overlap : int
        Flag entities appearing in MORE than this many distinct channels.
        Default 1 → flags anything shared by more than 1 channel.
    """

    # Channel name resolution (single round-trip for all IDs)
    # FIX (3rd pass): now also selects username, so links can be built.
    # FIX (5th pass): now also selects is_basic_group — see module docstring.
    _SQL_CHANNEL_NAMES = """
        SELECT channel_id, COALESCE(channel_name, channel_id) AS channel_name,
               username, is_basic_group
        FROM channels
        WHERE channel_id IN ({placeholders})
    """

    _SQL_SHARED_FINANCIALS = """
        SELECT
            fn.entity_value,
            fn.entity_type,
            GROUP_CONCAT(DISTINCT fn.channel_id) AS channel_ids,
            COUNT(DISTINCT fn.channel_id)         AS channel_count
        FROM financial_nodes fn
        GROUP BY fn.entity_value
        HAVING COUNT(DISTINCT fn.channel_id) > ?
        ORDER BY channel_count DESC, fn.entity_value
    """

    _SQL_SHARED_PHONES = """
        SELECT
            cn.phone_number,
            GROUP_CONCAT(DISTINCT cn.channel_id) AS channel_ids,
            COUNT(DISTINCT cn.channel_id)         AS channel_count
        FROM communication_nodes cn
        GROUP BY cn.phone_number
        HAVING COUNT(DISTINCT cn.channel_id) > ?
        ORDER BY channel_count DESC, cn.phone_number
    """

    _SQL_SHARED_LINKS = """
        SELECT
            pl.link_url,
            GROUP_CONCAT(DISTINCT pl.channel_id) AS channel_ids,
            COUNT(DISTINCT pl.channel_id)         AS channel_count
        FROM payload_links pl
        GROUP BY pl.link_url
        HAVING COUNT(DISTINCT pl.channel_id) > ?
        ORDER BY channel_count DESC, pl.link_url
    """

    def __init__(
        self,
        db_path: str | Path = "",
        min_channel_overlap: int = 1,
    ) -> None:
        if not db_path:
            # Default: walk up from this file to project root → data/
            # __file__ = src/core/infra_linker.py
            #   .parent       = src/core
            #   .parent.parent = src           ← was stopping here (BUG)
            #   .parent.parent.parent = project root  ← correct
            db_path = (
                Path(__file__).resolve().parent.parent.parent
                / "data" / "threat_intel.db"
            )
        self._db_path   = Path(db_path).resolve()
        self._threshold = min_channel_overlap
        self._conn: Optional[sqlite3.Connection] = None

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    def connect(self) -> None:
        if not self._db_path.exists():
            raise FileNotFoundError(
                f"Database not found at {self._db_path}\n"
                "Run the spider first to populate data."
            )
        uri = f"file:{self._db_path}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True)
        self._conn.row_factory = sqlite3.Row

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "InfrastructureLinker":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Not connected — call connect() or use 'with'.")
        return self._conn

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _batch_resolve_names(
        self, all_ids: set[str]
    ) -> dict[str, tuple[str, Optional[str], bool]]:
        """
        Resolve (channel_name, username, is_basic_group) for all IDs in one
        DB round-trip. IDs are kept as strings — they are stored as TEXT in
        the DB.

        FIX (3rd pass): previously returned name only. username is needed to
        build a real https://t.me/<username> link instead of just printing
        a name with nothing to click.

        FIX (5th pass): also returns is_basic_group, so a username-less
        basic Chat (which has no t.me/c/<id> form at all) doesn't get a
        guaranteed-dead link printed for it.
        """
        if not all_ids:
            return {}
        conn     = self._require_conn()
        id_list  = list(all_ids)
        ph       = ", ".join("?" * len(id_list))
        sql      = self._SQL_CHANNEL_NAMES.format(placeholders=ph)
        rows     = conn.execute(sql, id_list).fetchall()
        # Seed with the ID itself as fallback display name, no username,
        # assume not a basic group (status quo — see storage.py migration note)
        info_map: dict[str, tuple[str, Optional[str], bool]] = {
            cid: (cid, None, False) for cid in id_list
        }
        for r in rows:
            info_map[str(r["channel_id"])] = (
                r["channel_name"], r["username"], bool(r["is_basic_group"])
            )
        return info_map

    def _build_overlaps(
        self,
        rows: list[sqlite3.Row],
        value_col: str,
        entity_type_col: Optional[str],
        default_type: str,
    ) -> list[OverlapRecord]:
        if not rows:
            return []

        # Pass 1: collect all channel IDs (kept as str)
        parsed: list[tuple[str, str, list[str]]] = []
        all_ids: set[str] = set()

        for row in rows:
            value  = row[value_col]
            etype  = (row[entity_type_col] if entity_type_col else None) or default_type
            id_list = [x.strip() for x in row["channel_ids"].split(",") if x.strip()]
            parsed.append((value, etype, id_list))
            all_ids.update(id_list)

        # Single round-trip name+username+type resolution
        info_map = self._batch_resolve_names(all_ids)

        records = []
        for value, etype, id_list in parsed:
            names = [info_map.get(cid, (cid, None, False))[0] for cid in id_list]
            links = [
                build_telegram_link(
                    cid,
                    username=info_map.get(cid, (cid, None, False))[1],
                    is_basic_group=info_map.get(cid, (cid, None, False))[2],
                )
                for cid in id_list
            ]
            records.append(OverlapRecord(
                entity_type=etype,
                entity_value=value,
                channel_ids=id_list,
                channel_names=names,
                channel_links=links,
            ))
        return records

    # ------------------------------------------------------------------
    # Public analysis
    # ------------------------------------------------------------------

    def find_shared_financials(self) -> list[OverlapRecord]:
        """Return UPI/bank accounts shared across more than threshold channels."""
        conn = self._require_conn()
        rows = conn.execute(self._SQL_SHARED_FINANCIALS, (self._threshold,)).fetchall()
        return self._build_overlaps(rows, "entity_value", "entity_type", "Financial Node")

    def find_shared_phones(self) -> list[OverlapRecord]:
        """Return phone numbers shared across more than threshold channels."""
        conn = self._require_conn()
        rows = conn.execute(self._SQL_SHARED_PHONES, (self._threshold,)).fetchall()
        return self._build_overlaps(rows, "phone_number", None, "Phone Number")

    def find_shared_links(self) -> list[OverlapRecord]:
        """Return payload URLs shared across more than threshold channels."""
        conn = self._require_conn()
        rows = conn.execute(self._SQL_SHARED_LINKS, (self._threshold,)).fetchall()
        return self._build_overlaps(rows, "link_url", None, "Payload Link")

    def run_all(self) -> ForensicsReport:
        return ForensicsReport(
            financial_overlaps=self.find_shared_financials(),
            phone_overlaps=self.find_shared_phones(),
            link_overlaps=self.find_shared_links(),
        )

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def generate_report(self, report: Optional[ForensicsReport] = None) -> str:
        if report is None:
            report = self.run_all()

        lines: list[str] = []

        lines.append(_banner("CROSS-CHANNEL SHARED-INFRASTRUCTURE REPORT"))
        lines.append(f"  {_C.DIM}Database : {self._db_path}{_C.RESET}")
        lines.append(
            f"  {_C.DIM}Threshold: flagging entities in > {self._threshold} channel(s){_C.RESET}"
        )
        lines.append(f"  {_C.DIM}{TG_PRIVATE_LINK_NOTE}{_C.RESET}")

        lines.append(_banner("§1  SHARED FINANCIAL NODES  (UPI / Bank Accounts)"))
        if report.financial_overlaps:
            for rec in report.financial_overlaps:
                lines.append(_hit(rec.entity_type, rec.entity_value,
                                   rec.channel_names, rec.channel_ids, rec.channel_links))
        else:
            lines.append(_info("No shared financial nodes detected."))

        lines.append(_banner("§2  SHARED COMMUNICATION NODES  (Phone Numbers)"))
        if report.phone_overlaps:
            for rec in report.phone_overlaps:
                lines.append(_hit(rec.entity_type, rec.entity_value,
                                   rec.channel_names, rec.channel_ids, rec.channel_links))
        else:
            lines.append(_info("No shared phone numbers detected."))

        lines.append(_banner("§3  SHARED PAYLOAD LINKS  (URLs / Domains)"))
        if report.link_overlaps:
            for rec in report.link_overlaps:
                lines.append(_hit(rec.entity_type, rec.entity_value,
                                   rec.channel_names, rec.channel_ids, rec.channel_links))
        else:
            lines.append(_info("No shared payload links detected."))

        lines.append(_banner("SUMMARY"))
        if report.is_clean:
            lines.append(
                f"  {_C.GREEN}[NO OVERLAPS FOUND]{_C.RESET} "
                f"No entities shared across channels at this threshold."
            )
        else:
            lines.append(
                f"  {_C.YELLOW}{_C.BOLD}[REVIEW RECOMMENDED]{_C.RESET} "
                f"Total overlap indicators: {_C.BOLD}{report.total_hits}{_C.RESET}"
            )
            lines.append(
                f"  {_C.DIM}├─ Financial nodes : {len(report.financial_overlaps)}\n"
                f"  ├─ Phone numbers   : {len(report.phone_overlaps)}\n"
                f"  └─ Payload links   : {len(report.link_overlaps)}"
                f"{_C.RESET}"
            )

        lines.append("")
        output = "\n".join(lines)
        print(output)
        return output


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        prog="infra_linker",
        description=(
            "Cross-channel relational forensics — finds entities (UPI, "
            "phone, links) shared across more than one Telegram channel. "
            "Reports overlaps only; interpreting what an overlap means is "
            "left to the analyst reviewing the output."
        ),
    )
    parser.add_argument(
        "db_path",
        nargs="?",
        default="",
        help="Path to threat_intel.db (default: ../../data/threat_intel.db)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=1,
        metavar="N",
        help="Flag entities in MORE than N distinct channels. Default: 1.",
    )
    args = parser.parse_args()

    try:
        with InfrastructureLinker(db_path=args.db_path, min_channel_overlap=args.threshold) as il:
            report = il.run_all()
            il.generate_report(report)
            sys.exit(2 if not report.is_clean else 0)

    except FileNotFoundError as exc:
        print(f"\n{_C.RED}[ERROR]{_C.RESET} {exc}", file=sys.stderr)
        sys.exit(1)
    except sqlite3.DatabaseError as exc:
        print(f"\n{_C.RED}[DB ERROR]{_C.RESET} {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
