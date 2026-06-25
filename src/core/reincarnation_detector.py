"""
reincarnation_detector.py — TS Tracer  ·  Channel Reincarnation Detector
============================================================================
WHY THIS MODULE EXISTS
-----------------------
TS Tracer's own stated purpose (per project documentation) is to track
"banned scam operators across channel reincarnations using behavioral DNA"
— but as of the 2nd fix pass, no code anywhere actually did this. The
project had all three necessary ingredients sitting unconnected:
  - stylometry.py / stylometry_report.py: a per-channel writing-style
    fingerprint, and (after the 2nd pass) a CORRECT standardized similarity
    measure between channels.
  - infra_linker.py: shared hard entities (UPI/phone/email) across channels.
  - storage.py: per-channel first_seen + last-activity timestamps (via
    ocr_logs / messages), and an `active_status` column that nothing ever
    set to 0.

Nothing combined these into the actual workflow an investigator needs:
"Channel X went dark. Of every channel discovered since, which one is
most likely X operating under a new name?" This module is that workflow.

DESIGN PRINCIPLES
------------------
1. This produces RANKED HYPOTHESES for a human to review, never an
   automatic claim of identity. Output is always framed as "candidate
   match" with a score and the evidence behind it — never "this IS the
   same operator." Two real scammers can independently reuse a popular
   UPI provider name pattern; two unrelated channels can have similar
   writing style by chance. The cost of a false positive (an investigator
   wasting time, or worse, treating an innocent channel as confirmed-linked)
   means this tool must show its work, not just assert a verdict.

2. Stylometry alone is NOT sufiicient evidence (it's circumstantial), and
   entity overlap alone is not sufficient either (a popular UPI provider
   name format can coincidentally collide). The combined score weighs both,
   and a channel pair with ZERO entity overlap needs a much higher
   stylometry bar to surface at all — see MIN_STYLE_ONLY_SCORE below.

3. Standardization for cosine similarity is computed ONCE, against every
   channel in the database that has a usable fingerprint — not per
   dormant/fresh pair. An earlier version of this module standardized
   per-pair (just the two channels being compared) and that is a genuine
   bug, not a design choice: z-scoring a 2-point batch centers on the mean
   of those exact two points, so two nearly-identical raw vectors end up
   equidistant from that mean in opposite directions, driving their cosine
   similarity toward 0 regardless of how similar they actually were.
   Verified with a synthetic near-identical pair: per-pair standardization
   scored 0% similarity; standardizing against the full population scored
   them correctly. See stylo_math.standardize()'s docstring.

4. A channel is "dormant" based on actual last-seen activity (most recent
   of: any message, any OCR hit, or first_seen if neither exists) — NOT
   active_status, since nothing currently sets that column to 0. This
   module does NOT silently flip active_status itself either; that's a
   judgment call for the operator (or a future moderation-feed integration),
   and this module stays read-only with respect to the database by default.

USAGE
-----
    python reincarnation_detector.py                  # default thresholds
    python reincarnation_detector.py --dormant-days 5 --fresh-days 14
    python reincarnation_detector.py --channel 123456  # check one specific channel
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))            # core/   -> stylo_math
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))      # src/    -> storage
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "utils"))  # utils/ -> patterns

from storage import ThreatDatabase   # noqa: E402
from stylo_math import cosine, standardize  # noqa: E402
from patterns import build_telegram_link, TG_PRIVATE_LINK_NOTE    # noqa: E402
from stylometry import FINGERPRINT_DIMS     # noqa: E402


# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------
#
# FIX: the first version of this scoring blended style-similarity and
# entity-overlap into one linear combined_score (0.5 * style + 0.5 * entity).
# That undervalued direct evidence: a single shared UPI handle scored only
# 0.30 combined (entity_score=0.6, style=0.0), well below any reasonable
# "flag this" bar — but a dormant channel and a brand-new channel sharing
# the EXACT SAME payment handle is strong, fairly unambiguous evidence on
# its own; coincidental reuse of someone else's specific UPI VPA string is
# unlikely. Style similarity alone is comparatively weak (circumstantial —
# two unrelated scammers can write in a similar register by chance).
# Replaced the linear blend with explicit confidence TIERS so the evidence
# that actually drove a match is visible, instead of being smeared into one
# opaque number that doesn't distinguish "strong direct evidence" from
# "medium combined signal" from "weak coincidence."

DEFAULT_DORMANT_DAYS = 7    # no activity for this long = "gone dark"
DEFAULT_FRESH_DAYS   = 21   # only consider candidates discovered within this window

# A single shared hard entity (UPI/phone/email) is direct evidence on its
# own — flag it regardless of style similarity.
ENTITY_MATCH_IS_SUFFICIENT = True

# With NO shared entity, style similarity alone must be quite high to be
# worth surfacing at all — it's the only evidence, and it's circumstantial.
MIN_STYLE_ONLY_SCORE = 0.80

# Tier cutoffs for display only (does not gate whether something is shown,
# only how it's labelled) — computed from style similarity AFTER confirming
# the candidate clears one of the two bars above.
STYLE_TIER_HIGH = 0.70
STYLE_TIER_MED  = 0.40


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class ChannelProfile:
    channel_id: str
    channel_name: str
    username: str | None
    is_basic_group: bool
    first_seen: datetime
    last_seen: datetime
    fingerprint: np.ndarray | None         # may be None if never recovered
    entities: set[str] = field(default_factory=set)  # normalized UPI/phone/email values

    @property
    def link(self) -> str:
        # FIX (5th pass): a basic Chat with no public username has no
        # t.me/c/<id> form at all — build_telegram_link() returns None in
        # that case rather than a URL that can never resolve.
        link = build_telegram_link(
            self.channel_id, username=self.username, is_basic_group=self.is_basic_group
        )
        return link if link else "(no direct link — private group, no public handle)"


@dataclass
class ReincarnationCandidate:
    dormant: ChannelProfile
    fresh: ChannelProfile
    style_similarity: float | None   # None if either side has no fingerprint
    shared_entities: set[str]
    confidence: str   # "HIGH" | "MEDIUM" | "LOW" — see find_candidates() for derivation

    def sort_key(self) -> tuple[int, float]:
        """Entity matches sort above style-only matches; ties broken by style similarity."""
        has_entity = 1 if self.shared_entities else 0
        return (has_entity, self.style_similarity or 0.0)


# ---------------------------------------------------------------------------
# Core detector
# ---------------------------------------------------------------------------

def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class ReincarnationDetector:
    def __init__(self, db: ThreatDatabase) -> None:
        self.db = db

    @staticmethod
    def _expected_dims() -> int:
        return FINGERPRINT_DIMS

    def _build_profiles(self) -> dict[str, ChannelProfile]:
        """
        One pass building every channel's activity window, fingerprint, and
        entity set. Several bulk getters (one query each) instead of N+1
        per-channel queries — same pattern as EntityVaultTab.load_from_database.
        """
        channels = {c["channel_id"]: c for c in self.db.get_all_channels()}

        last_activity: dict[str, datetime] = {}

        def _bump(cid: str, ts_raw: str | None) -> None:
            ts = _parse_ts(ts_raw)
            if ts and (cid not in last_activity or ts > last_activity[cid]):
                last_activity[cid] = ts

        for row in self.db.get_all_messages(limit=100_000):
            _bump(row["channel_id"], row["timestamp"])
        for row in self.db.get_all_ocr_logs(limit=100_000):
            _bump(row["channel_id"], row["timestamp"])

        fingerprints: dict[str, np.ndarray] = {}
        skipped_legacy = 0
        for row in self.db.get_all_stylometry_fingerprints():
            vec = np.array(row["fingerprint_vector"], dtype=float)
            # FIX: confirmed against real data that some channels still carry
            # a legacy 5-dim vector (never recovered by migrate_stylometry.py
            # because they had no OCR text to recompute from — see that
            # script's "unrecoverable" reporting). Mixing dimensionalities
            # into np.stack() in the comparison batch crashes with
            # "all input arrays must have the same shape" — reproduced this
            # exact crash before adding this guard. Treat a wrong-dimension
            # vector the same as "no fingerprint" rather than erroring out;
            # the entity-overlap signal still works fine without it.
            if vec.shape[0] != self._expected_dims():
                skipped_legacy += 1
                continue
            fingerprints[row["channel_id"]] = vec
        if skipped_legacy:
            print(
                f"  {_C.DIM}({skipped_legacy} channel(s) skipped for style "
                f"comparison — legacy fingerprint dimension; entity-overlap "
                f"matching still applies to them. See migrate_stylometry.py){_C.RESET}"
            )

        entities: dict[str, set[str]] = {}

        def _add_entity(cid: str, value: str) -> None:
            entities.setdefault(cid, set()).add(value.strip().lower())

        for row in self.db.get_all_financial_nodes():
            _add_entity(row["channel_id"], row["entity_value"])
        for row in self.db.get_all_communication_nodes():
            _add_entity(row["channel_id"], row["phone_number"])
        for row in self.db.get_all_email_nodes():
            _add_entity(row["channel_id"], row["email"])

        profiles: dict[str, ChannelProfile] = {}
        for cid, row in channels.items():
            first_seen = _parse_ts(row["first_seen"]) or datetime.now(tz=timezone.utc)
            last_seen  = last_activity.get(cid, first_seen)
            profiles[cid] = ChannelProfile(
                channel_id=cid,
                channel_name=row["channel_name"] or cid,
                username=row["username"],
                is_basic_group=bool(row["is_basic_group"]),
                first_seen=first_seen,
                last_seen=last_seen,
                fingerprint=fingerprints.get(cid),
                entities=entities.get(cid, set()),
            )
        return profiles

    def find_candidates(
        self,
        dormant_days: int = DEFAULT_DORMANT_DAYS,
        fresh_days: int = DEFAULT_FRESH_DAYS,
        only_channel: str | None = None,
    ) -> list[ReincarnationCandidate]:
        profiles = self._build_profiles()
        now = datetime.now(tz=timezone.utc)
        dormant_cutoff = now - timedelta(days=dormant_days)
        fresh_cutoff   = now - timedelta(days=fresh_days)

        dormant = [
            p for p in profiles.values()
            if p.last_seen < dormant_cutoff
            and (only_channel is None or p.channel_id == only_channel)
        ]
        fresh = [
            p for p in profiles.values()
            if p.first_seen >= fresh_cutoff and p.first_seen > p.last_seen - timedelta(seconds=1)
            and p.channel_id not in {d.channel_id for d in dormant}
        ]
        # A fresh candidate must have been discovered AFTER the dormant
        # channel went quiet — otherwise it can't be "the reincarnation",
        # it would just be a pre-existing different channel.
        candidates: list[ReincarnationCandidate] = []

        # FIX: standardization must happen ONCE, against a stable population
        # of every channel that has a usable fingerprint — NOT per dormant-
        # channel inside the loop below. Re-standardizing a 2-point batch
        # (just the dormant channel + one fresh candidate) is a real bug,
        # not a style choice: z-scoring with n=2 centers on the mean of
        # those exact two points, so two nearly-IDENTICAL raw vectors end up
        # equidistant from that mean in opposite directions — their cosine
        # similarity is driven toward 0 regardless of how similar they
        # actually were. Verified with a synthetic pair of near-identical
        # fingerprints: per-pair standardization scored them at 0% style
        # similarity; standardizing against the full population scored them
        # correctly as highly similar. See stylo_math.standardize()'s
        # docstring — population choice matters, and "exactly the two points
        # being compared" is the wrong population.
        all_with_fp = [p for p in profiles.values() if p.fingerprint is not None]
        std_map: dict[str, np.ndarray] = {}
        if len(all_with_fp) >= 2:
            vecs = standardize([p.fingerprint for p in all_with_fp])
            std_map = {p.channel_id: v for p, v in zip(all_with_fp, vecs)}

        for d in dormant:
            same_window_fresh = [f for f in fresh if f.first_seen > d.last_seen]
            if not same_window_fresh:
                continue

            for f in same_window_fresh:
                shared = d.entities & f.entities

                style_sim: float | None = None
                if d.channel_id in std_map and f.channel_id in std_map:
                    style_sim = cosine(std_map[d.channel_id], std_map[f.channel_id])

                if shared:
                    # Direct evidence — surface regardless of style, but use
                    # style (when available) plus entity count to set the
                    # displayed confidence tier.
                    if len(shared) > 1 or (style_sim is not None and style_sim >= STYLE_TIER_HIGH):
                        confidence = "HIGH"
                    elif style_sim is None or style_sim >= STYLE_TIER_MED:
                        confidence = "HIGH"
                    else:
                        confidence = "MEDIUM"
                elif style_sim is not None and style_sim >= MIN_STYLE_ONLY_SCORE:
                    # Style-only match clearing the high bar — inherently
                    # weaker evidence than a shared entity, capped at MEDIUM.
                    confidence = "MEDIUM"
                else:
                    continue  # neither bar cleared — not worth surfacing

                candidates.append(ReincarnationCandidate(
                    dormant=d, fresh=f,
                    style_similarity=style_sim,
                    shared_entities=shared,
                    confidence=confidence,
                ))

        candidates.sort(key=lambda c: c.sort_key(), reverse=True)
        return candidates


# ---------------------------------------------------------------------------
# CLI report
# ---------------------------------------------------------------------------

class _C:
    RED, YELLOW, GREEN, CYAN, DIM, RESET = (
        "\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[2m", "\033[0m"
    )


def _resolve_db_path() -> Path:
    base = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = base / "data" / "threat_intel.db"
        if candidate.exists():
            return candidate
        base = base.parent
    raise FileNotFoundError("Cannot locate data/threat_intel.db.")


def _print_report(candidates: list[ReincarnationCandidate], dormant_days: int, fresh_days: int) -> None:
    print(f"\n{_C.CYAN}{'═' * 74}{_C.RESET}")
    print(f"  TS Tracer · Reincarnation Detector")
    print(f"  dormant ≥ {dormant_days}d  ·  candidates discovered within last {fresh_days}d")
    print(f"{_C.CYAN}{'═' * 74}{_C.RESET}")
    print(f"  {_C.DIM}Note: {TG_PRIVATE_LINK_NOTE}{_C.RESET}\n")

    if not candidates:
        print("  No reincarnation candidates met the evidence threshold.")
        print(f"  {_C.DIM}(This is expected on a young dataset — there hasn't been")
        print(f"  enough time for any channel to go dark AND a plausible")
        print(f"  successor to appear yet. Re-run as the dataset grows.){_C.RESET}\n")
        return

    for i, c in enumerate(candidates, 1):
        tier_color = {"HIGH": _C.RED, "MEDIUM": _C.YELLOW, "LOW": _C.GREEN}[c.confidence]
        print(f"{tier_color}[{i}] CANDIDATE MATCH — confidence: {c.confidence}{_C.RESET}")
        print(f"    {_C.DIM}DORMANT:{_C.RESET} [{c.dormant.channel_id}] {c.dormant.channel_name}")
        print(f"             {c.dormant.link}")
        print(f"             last activity: {c.dormant.last_seen.strftime('%Y-%m-%d %H:%M UTC')}")
        print(f"    {_C.DIM}FRESH:  {_C.RESET} [{c.fresh.channel_id}] {c.fresh.channel_name}")
        print(f"             {c.fresh.link}")
        print(f"             first seen:    {c.fresh.first_seen.strftime('%Y-%m-%d %H:%M UTC')}")
        if c.style_similarity is not None:
            print(f"    {_C.DIM}Writing-style similarity:{_C.RESET} {c.style_similarity * 100:.1f}%")
        else:
            print(f"    {_C.DIM}Writing-style similarity:{_C.RESET} n/a (insufficient sample on one side)")
        if c.shared_entities:
            print(f"    {_C.DIM}Shared entities ({len(c.shared_entities)}):{_C.RESET} "
                  f"{', '.join(sorted(c.shared_entities)[:5])}"
                  f"{' …' if len(c.shared_entities) > 5 else ''}")
        else:
            print(f"    {_C.DIM}Shared entities:{_C.RESET} none — style-only match, treat with extra caution")
        print()

    print(f"{_C.CYAN}{'─' * 74}{_C.RESET}")
    print(f"  {len(candidates)} candidate(s) found. These are HYPOTHESES for review,")
    print(f"  not confirmed identity links — verify manually before acting on any of them.")
    print(f"{_C.CYAN}{'─' * 74}{_C.RESET}\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="reincarnation_detector",
        description="Detect likely channel reincarnations: dormant channels whose "
                     "behavioral fingerprint and/or entities match a newly discovered channel.",
    )
    parser.add_argument("--dormant-days", type=int, default=DEFAULT_DORMANT_DAYS,
                         help=f"Days of inactivity to consider a channel dormant (default: {DEFAULT_DORMANT_DAYS}).")
    parser.add_argument("--fresh-days", type=int, default=DEFAULT_FRESH_DAYS,
                         help=f"Only consider candidates discovered within this many days (default: {DEFAULT_FRESH_DAYS}).")
    parser.add_argument("--channel", type=str, default=None,
                         help="Only check this specific channel_id as the dormant side.")
    parser.add_argument("db_path", nargs="?", default=None)
    args = parser.parse_args()

    db_path = Path(args.db_path) if args.db_path else _resolve_db_path()
    db = ThreatDatabase(db_path=db_path)
    detector = ReincarnationDetector(db)
    candidates = detector.find_candidates(
        dormant_days=args.dormant_days,
        fresh_days=args.fresh_days,
        only_channel=args.channel,
    )
    _print_report(candidates, args.dormant_days, args.fresh_days)


if __name__ == "__main__":
    main()
