"""
migrate_stylometry.py — TS Tracer · One-time Stylometry Data Repair
======================================================================
Fixes a data-integrity bug found in existing threat_intel.db files:

  Bug
  ---
  StylometryEngine was upgraded from 5 features to 6 (added
  type_vocab_ratio), but rows written by the OLD engine were never
  migrated. stylometry_report.py's backward-compat shim pads any 5-dim
  vector with a synthetic 0.5 for the missing 6th dimension so the report
  doesn't crash — but that means EVERY legacy channel silently shares one
  identical, fabricated value. Since cosine similarity is sensitive to
  every shared dimension, this inflates pairwise similarity across the
  board: verified against the real database, all 29 stored channels were
  5-dim, every one got the same padded 0.5, and the clustering report
  consequently grouped all 29 channels into a single "syndicate" purely
  as an artifact of the padding — not because they're actually similar.

  Separately, insert_stylometry_fingerprint() used INSERT OR REPLACE, so
  even where dimensions matched, the stored vector was never an aggregate
  — it was just whatever single message happened to be processed last for
  that channel. storage.py now has upsert_stylometry_fingerprint() (a
  running average) for all NEW data; this script repairs EXISTING rows
  using historical OCR text as the best available proxy for "the channel's
  writing style", since raw message text itself is not persisted anywhere
  in the schema (only derived entities + OCR text are stored).

What this script does
----------------------
For every channel currently in the `stylometry` table:
  1. Pull all of that channel's rows from `ocr_logs` (the only table that
     stores raw extracted text).
  2. If OCR text exists: re-run StylometryEngine on each OCR sample and
     average them into one genuine 6-dim fingerprint (no fabricated
     dimensions), with sample_count set to the number of OCR samples used.
  3. If no OCR text exists for that channel (legacy vector was based on
     message text that isn't stored anywhere): the channel is reported as
     UNRECOVERABLE and, by default, left untouched — printed in a final
     summary so you can decide whether to re-spider it or drop it. Pass
     --drop-unrecoverable to delete those rows instead of leaving stale
     5-dim data behind.

This script is read-then-write per channel and idempotent — running it
twice on already-migrated (6-dim) rows is a no-op (they're skipped).

Usage
-----
    python migrate_stylometry.py                  # dry run, prints a plan
    python migrate_stylometry.py --apply           # actually writes changes
    python migrate_stylometry.py --apply --drop-unrecoverable
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

import numpy as np

# stylometry.py lives alongside this script in src/core/ — no sys.path hack
# needed when running this script directly from its own directory, but add
# it anyway so `python core/migrate_stylometry.py` from src/ also works.
# storage.py lives one level up, in src/ — add that too.
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))           # src/core  -> stylometry
sys.path.insert(0, str(_HERE.parent))    # src       -> storage
from stylometry import StylometryEngine, FINGERPRINT_DIMS  # noqa: E402


def _resolve_db_path() -> Path:
    """Walk up from __file__ looking for data/threat_intel.db."""
    base = Path(__file__).resolve().parent
    for _ in range(5):
        candidate = base / "data" / "threat_intel.db"
        if candidate.exists():
            return candidate
        base = base.parent
    raise FileNotFoundError("Cannot locate data/threat_intel.db.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Repair legacy 5-dim stylometry fingerprints using stored OCR text."
    )
    parser.add_argument(
        "--apply", action="store_true",
        help="Actually write changes. Without this flag, only prints the plan.",
    )
    parser.add_argument(
        "--drop-unrecoverable", action="store_true",
        help="Delete stylometry rows for channels with no OCR text to recompute from.",
    )
    parser.add_argument(
        "db_path", nargs="?", default=None,
        help="Path to threat_intel.db (default: auto-detected).",
    )
    args = parser.parse_args()

    db_path = Path(args.db_path) if args.db_path else _resolve_db_path()
    print(f"Database: {db_path}")
    print(f"Mode    : {'APPLY' if args.apply else 'DRY RUN (pass --apply to write)'}\n")

    # Ensure the sample_count column exists (storage.py's _migrate_schema adds
    # it on first ThreatDatabase init, but this script may run before the app
    # has ever opened the DB through that path).
    from storage import ThreatDatabase  # noqa: E402  local import, avoids
                                          # circularity if storage ever imports
                                          # this module in the future
    ThreatDatabase(db_path=db_path)  # side effect: runs _init_schema()/migration

    engine = StylometryEngine(keyword_file=None)  # seed keyword list only

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    rows = conn.execute(
        "SELECT channel_id, fingerprint_vector, sample_count FROM stylometry"
    ).fetchall()

    legacy = [r for r in rows if len(json.loads(r["fingerprint_vector"])) != FINGERPRINT_DIMS]
    already_ok = len(rows) - len(legacy)
    print(f"Channels with correct {FINGERPRINT_DIMS}-dim fingerprints already: {already_ok}")
    print(f"Channels with legacy/wrong-dim fingerprints to repair       : {len(legacy)}\n")

    recovered = 0
    unrecoverable: list[str] = []

    for row in legacy:
        channel_id = row["channel_id"]
        ocr_rows = conn.execute(
            "SELECT extracted_text FROM ocr_logs WHERE channel_id = ?",
            (channel_id,),
        ).fetchall()

        if not ocr_rows:
            unrecoverable.append(channel_id)
            continue

        vectors = [
            engine.extract_fingerprint(r["extracted_text"]) for r in ocr_rows
        ]
        mean_vec = np.mean(np.stack(vectors), axis=0)
        mean_vec = [round(float(x), 6) for x in mean_vec.tolist()]
        n_samples = len(vectors)

        print(
            f"  [{channel_id}] recomputed from {n_samples} OCR sample(s) "
            f"→ {mean_vec}"
        )

        if args.apply:
            conn.execute(
                "UPDATE stylometry SET fingerprint_vector = ?, sample_count = ?, "
                "updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') "
                "WHERE channel_id = ?;",
                (json.dumps(mean_vec), n_samples, channel_id),
            )
        recovered += 1

    if args.apply:
        conn.commit()

    print(f"\nRecomputed from real OCR text : {recovered}")
    print(f"Unrecoverable (no OCR text)    : {len(unrecoverable)}")
    if unrecoverable:
        for cid in unrecoverable:
            print(f"  - {cid}")
        if args.drop_unrecoverable:
            if args.apply:
                conn.executemany(
                    "DELETE FROM stylometry WHERE channel_id = ?;",
                    [(cid,) for cid in unrecoverable],
                )
                conn.commit()
                print(
                    f"\nDropped {len(unrecoverable)} unrecoverable row(s) "
                    "from the stylometry table."
                )
            else:
                print(
                    f"\n(--drop-unrecoverable set, but this was a dry run — "
                    "re-run with --apply to actually delete.)"
                )
        else:
            print(
                "\nThese channels' legacy vectors are left as-is (still 5-dim). "
                "stylometry_report.py's padding shim will keep treating their "
                "missing 6th dimension as 0.5 until you either re-spider them "
                "(to collect fresh OCR text) or pass --drop-unrecoverable."
            )

    conn.close()

    if not args.apply:
        print("\nThis was a DRY RUN — no changes were written. Re-run with --apply.")


if __name__ == "__main__":
    main()
