"""
graph_mapper.py — TS Tracer  ·  Threat Intelligence Graph Analysis
=====================================================================
Maps message-forwarding topologies to identify high-value broadcast
hubs and bridge nodes within a monitored set of Telegram channels.

Fixes applied
-------------
- SQLite connection now closed explicitly via contextlib.closing inside
  load_data(); the previous `with conn` block committed but never closed,
  leaking a file handle for the process lifetime.
- DB / export paths resolved relative to __file__ so the script works
  when launched by gui.py from any working directory.
- CRITICAL (2nd pass): main() used parent.parent (= src/), one level short
  of the project root. __file__ is src/core/graph_mapper.py, so the correct
  walk is parent.parent.parent → project root → data/threat_intel.db.
  Verified by running directly: reported ".../src/data/threat_intel.db"
  not found even with a valid DB one level up. Fixed to parent.parent.parent.
- Added graceful "no data" handling in analyze_and_report() for both
  centrality sections (skips printing rather than crashing on empty graph).
- Removed bare `except Exception` that swallowed real errors; now logs and
  re-raises so the GUI's ForensicsTab can display the message.
- CRITICAL (3rd pass): every hub/bridge finding showed a bare ID + name —
  no way to actually visit the channel. load_data() now also loads username
  per channel; analyze_and_report() prints a clickable t.me link (real
  @username link where available, t.me/c/<id> fallback otherwise) next to
  every hub and bridge finding, and next to every spoke in the evidence list.
- FIX (5th pass): renamed `SyndicateGrapher` -> `ChannelGraphMapper` and
  reworded "syndicate"-framed labels ("SYNDICATE BRIDGES", "syndicate
  clusters") to neutral structural language. An investigator maps which
  channels are structurally connected; whether that structure amounts to a
  "syndicate" is a conclusion for a human to draw, not a label this script
  should assert on their behalf. Also: load_data() now loads is_basic_group
  per channel and _link_for() skips printing a link entirely for a basic
  Chat with no username — that entity has no t.me/c/<id> form at all, so a
  printed link there was always guaranteed to be dead, not just
  login-gated. See patterns.build_telegram_link() for the underlying fix.
"""

import os
import sys
import sqlite3
from contextlib import closing
from pathlib import Path

import networkx as nx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "utils"))
from patterns import build_telegram_link, TG_PRIVATE_LINK_NOTE  # noqa: E402


# ---------------------------------------------------------------------------
# Terminal formatting
# ---------------------------------------------------------------------------

class TerminalFormatter:
    def __init__(self) -> None:
        tty = sys.stdout.isatty()
        self.HEADER  = "\033[95m" if tty else ""
        self.BLUE    = "\033[94m" if tty else ""
        self.GREEN   = "\033[92m" if tty else ""
        self.WARNING = "\033[93m" if tty else ""
        self.FAIL    = "\033[91m" if tty else ""
        self.BOLD    = "\033[1m"  if tty else ""
        self.RESET   = "\033[0m"  if tty else ""

    def print_header(self, text: str) -> None:
        print(f"\n{self.HEADER}{self.BOLD}=== {text} ==={self.RESET}")

    def print_success(self, text: str) -> None:
        print(f"{self.GREEN}✔ {text}{self.RESET}")

    def print_warning(self, text: str) -> None:
        print(f"{self.WARNING}⚠ {text}{self.RESET}")

    def print_error(self, text: str) -> None:
        print(f"{self.FAIL}✖ {text}{self.RESET}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Graph builder / analyser
# ---------------------------------------------------------------------------

class ChannelGraphMapper:
    """
    Builds and analyses a directed graph of monitored Telegram channels to
    identify primary broadcast hubs (out-degree) and bridge nodes
    (betweenness) in the forward-relay topology.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path     = str(db_path)
        self.graph       = nx.DiGraph()
        self.channel_map: dict[str, str] = {}
        self.username_map: dict[str, str | None] = {}
        self.basic_group_map: dict[str, bool] = {}
        self.fmt         = TerminalFormatter()

    # ------------------------------------------------------------------
    # Data loading
    # ------------------------------------------------------------------

    def _open_db(self) -> sqlite3.Connection:
        """Open the database read-only. Raises FileNotFoundError if missing."""
        if not os.path.exists(self.db_path):
            raise FileNotFoundError(
                f"Database not found at {self.db_path}\n"
                "Run the spider first to populate data."
            )
        uri = f"file:{os.path.abspath(self.db_path)}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA cache_size = -16000;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        return conn

    def load_data(self) -> None:
        """Load channel metadata and forward-edge topology from the database."""
        # FIX: explicit close() via closing() — 'with conn' only commits/rolls back
        with closing(self._open_db()) as conn:
            cursor = conn.cursor()

            # Channel name lookup table
            cursor.execute(
                "SELECT channel_id, channel_name, username, is_basic_group "
                "FROM channels"
            )
            rows = cursor.fetchall()
            self.channel_map = {
                str(r[0]): str(r[1]) if r[1] else str(r[0]) for r in rows
            }
            self.username_map    = {str(r[0]): r[2] for r in rows}
            self.basic_group_map = {str(r[0]): bool(r[3]) for r in rows}
            self.fmt.print_success(f"Loaded {len(self.channel_map)} channels.")

            # Network topology → directed graph
            cursor.execute("""
                SELECT source_channel, target_channel
                FROM network_topology
                WHERE edge_type = 'FORWARD'
            """)
            edges = [(str(r[0]), str(r[1])) for r in cursor.fetchall()]

        # Build graph outside the DB connection
        if edges:
            self.graph.add_edges_from(edges)
        self.fmt.print_success(
            f"Constructed DiGraph with {self.graph.number_of_nodes()} nodes "
            f"and {self.graph.number_of_edges()} edges."
        )

    # ------------------------------------------------------------------
    # Analysis
    # ------------------------------------------------------------------

    def _link_for(self, channel_id: str) -> str:
        link = build_telegram_link(
            channel_id,
            username=self.username_map.get(channel_id),
            is_basic_group=self.basic_group_map.get(channel_id, False),
        )
        return link if link else "(no direct link — private group, no public handle)"

    def analyze_and_report(self, top_n: int = 5) -> None:
        """Run centrality analyses and print findings to stdout."""
        if self.graph.number_of_nodes() == 0:
            self.fmt.print_warning(
                "Graph is empty — no forwarding relationships found yet. "
                "Run the spider to collect more data."
            )
            return

        print(f"{self.fmt.BLUE}Note: {TG_PRIVATE_LINK_NOTE}{self.fmt.RESET}")

        # ── Out-degree: loudest broadcasters ──────────────────────────
        self.fmt.print_header(f"TOP {top_n} MASTER HUBS  (OUT-DEGREE)")

        out_degrees    = dict(self.graph.out_degree())
        sorted_hubs    = sorted(
            out_degrees.items(), key=lambda x: x[1], reverse=True
        )
        printed_hubs   = 0

        for hub_id, out_deg in sorted_hubs:
            if out_deg == 0:
                continue
            if printed_hubs >= top_n:
                break
            hub_name = self.channel_map.get(hub_id, hub_id)
            hub_link = self._link_for(hub_id)
            all_spokes = list(self.graph.successors(hub_id))
            spokes     = all_spokes[:3]
            # FIX (3rd pass): spokes previously printed as bare "[id] name" —
            # added a link per spoke too, since each one is itself a channel
            # an investigator may want to open directly from this list.
            spoke_lines = "\n".join(
                f"      ↳ [{sid}] {self.channel_map.get(sid, sid)}  {self._link_for(sid)}"
                for sid in spokes
            )
            if len(all_spokes) > 3:
                spoke_lines += f"\n      ↳ … and {len(all_spokes) - 3} more"

            print(
                f"{self.fmt.BOLD}{printed_hubs + 1}. "
                f"[{hub_id}] {hub_name}{self.fmt.RESET}"
            )
            print(f"   {self.fmt.BLUE}Link:{self.fmt.RESET} {hub_link}")
            print(
                f"   {self.fmt.WARNING}Out-Degree:{self.fmt.RESET} "
                f"{out_deg} subordinate channels"
            )
            print(f"   {self.fmt.BLUE}Evidence (Spokes):{self.fmt.RESET}\n{spoke_lines}\n")
            printed_hubs += 1

        if printed_hubs == 0:
            self.fmt.print_warning("No hub nodes with outbound edges found.")

        # ── Betweenness: bridge nodes ──────────────────────────────────
        self.fmt.print_header(f"TOP {top_n} BRIDGE CHANNELS  (BETWEENNESS)")

        betweenness     = nx.betweenness_centrality(self.graph)
        sorted_bridges  = sorted(
            betweenness.items(), key=lambda x: x[1], reverse=True
        )
        printed_bridges = 0

        for bridge_id, score in sorted_bridges:
            if score == 0.0:
                continue
            if printed_bridges >= top_n:
                break
            bridge_name = self.channel_map.get(bridge_id, bridge_id)
            bridge_link = self._link_for(bridge_id)
            print(
                f"{self.fmt.BOLD}{printed_bridges + 1}. "
                f"[{bridge_id}] {bridge_name}{self.fmt.RESET}"
            )
            print(f"   {self.fmt.BLUE}Link:{self.fmt.RESET} {bridge_link}")
            print(
                f"   {self.fmt.WARNING}Bridge Score:{self.fmt.RESET} {score:.4f}"
            )
            print(
                f"   {self.fmt.BLUE}Role:{self.fmt.RESET} "
                f"Connects otherwise-separate channel clusters.\n"
            )
            printed_bridges += 1

        if printed_bridges == 0:
            self.fmt.print_warning("No bridge nodes detected.")

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def export_graphml(self, export_path: str) -> None:
        """Export the graph to GraphML for Gephi / other tools."""
        if self.graph.number_of_nodes() == 0:
            self.fmt.print_warning("Graph is empty — nothing to export.")
            return

        nx.set_node_attributes(self.graph, self.channel_map, "label")
        try:
            nx.write_graphml(self.graph, export_path)
            self.fmt.print_success(f"Network graph exported to: {export_path}")
        except Exception as exc:
            self.fmt.print_error(f"Failed to export GraphML: {exc}")
            raise


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    # Resolve paths relative to this file so GUI launches work correctly.
    # __file__ = src/core/graph_mapper.py
    #   .parent       = src/core
    #   .parent.parent = src           ← was stopping here (BUG)
    #   .parent.parent.parent = project root  ← correct
    base_dir     = Path(__file__).resolve().parent.parent.parent
    target_db    = base_dir / "data" / "threat_intel.db"
    export_file  = base_dir / "data" / "channel_network.graphml"

    grapher = ChannelGraphMapper(db_path=str(target_db))

    try:
        grapher.load_data()
        grapher.analyze_and_report(top_n=5)
        grapher.export_graphml(export_path=str(export_file))
    except FileNotFoundError as exc:
        grapher.fmt.print_error(str(exc))
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nAnalysis aborted by user.")
        sys.exit(0)


if __name__ == "__main__":
    main()