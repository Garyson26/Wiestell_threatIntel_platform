#!/usr/bin/env python3
"""Undo the #105 inflation of ``sighting_count`` and ``last_seen`` on existing rows.

WHY THIS EXISTS
---------------
Until #105, ``BaseFeed._make_ioc`` defaulted ``last_seen`` to ``now()`` when a source
sent only ``first_seen``. The re-read gate then compared ingest time against the stored
value, so every sync of an unchanged record counted as a new sighting: +1 and
``last_seen`` moved to ingest time. The insert stored ingest time as ``last_seen`` too.

The code fix stops new inflation. It does not repair what is stored, and every path that
re-scores a row reads the stored values: the ingest re-read path, the cron's enrichment
rescore (live since #164, up to 100 IOCs every 6 hours) and ``rescore_corpus.py``. So
without this script the inflated counts are permanent and keep being re-derived into
scores. **Run it after the #105 code is deployed** (otherwise the next sync re-inflates)
**and before ``rescore_corpus.py``** (which reads what this corrects).

WHAT IT REPAIRS
---------------
Only IOCs whose ONE linked feed is one of these, where the correct state is knowable:

* first-seen-only sources -- ThreatFox, OTX, MalwareBazaar. The source time never
  advances, so a single-source IOC has exactly one sighting and
  ``last_seen = first_seen``. (``first_seen`` is written only on insert, so it is still
  the source's value.)
* Feodo Tracker -- now passes ``last_online`` as ``last_seen``. ``sighting_count = 1``
  and ``last_seen = max(first_seen, metadata.last_online)``, falling back to
  ``first_seen``. ``metadata`` is written on insert only, so ``last_online`` here is as
  of the first ingest; a still-listed C2 moves to its current date on the next sync.

WHAT IT LEAVES INFLATED, ON PURPOSE
-----------------------------------
* **Mixed-source IOCs.** ``sighting_count`` is one counter shared by every feed that
  reports the IOC, so the excess cannot be attributed to the first-seen-only feed.
  Guessing would be worse than a visible gap. The report counts them.
* **URLhaus and netapi rows.** Those feeds send a real ``last_seen`` except when the
  column is blank, and which rows had a blank column is not stored.

So a flatter distribution after this run means *partially* repaired, not repaired.

WHERE TO RUN IT
---------------
From a developer machine against the Hostinger DSN, like ``rescore_corpus.py``.
**Dry run is the default**; nothing is written without ``--apply``.

bash / zsh::

    cd backend
    DATABASE_URL="mysql+pymysql://user:pass@host/db" \\
    SECRET_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')" \\
    python ../scripts/repair_first_seen_sightings.py

PowerShell (``VAR=value cmd`` is a parse error there)::

    cd backend
    $env:DATABASE_URL = "mysql+pymysql://user:pass@host/db"
    $env:SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
    python ..\\scripts\\repair_first_seen_sightings.py

Review the report, get sign-off, then re-run with ``--apply``.

DESIGN
------
Same shape as ``rescore_corpus.py``, for the same reason: a bulk ``UPDATE`` on ``iocs``
against a shared host. Keyset pagination on ``id``, 30-row chunks, one commit per
chunk, retry on 1205/1213 via ``utils/db_retry``, ``--start-after`` to resume. Three
statements per chunk: the IOC rows, their feed slugs (one ``GROUP BY``), and one
``executemany UPDATE``.

The ``UPDATE`` is guarded on the values it read, so a row that ingestion changed
between the read and the write is left alone and counted, not overwritten.
Idempotent: a repaired row already holds its target values and is not selected again.
Datetimes are passed naive UTC: ``text()`` bypasses ``NaiveUTCDateTime`` (CLAUDE.md).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend"))

from sqlalchemy import bindparam, text  # noqa: E402

from app.services.feed_scheduler import FEED_CONNECTORS  # noqa: E402
from app.utils.db_retry import retry_on_lock_timeout  # noqa: E402

DEFAULT_CHUNK_SIZE = 30

# Connector classes, not slugs: production feed rows use alias slugs
# (`malwarebazaar-feed`, `feodo-tracker-feed`), so the slug sets are derived from the
# registry. tests/test_first_seen_repair.py checks the first class set against what
# each connector actually passes to `_make_ioc`.
FIRST_SEEN_ONLY_CONNECTORS = frozenset({
    "app.feeds.threatfox.ThreatFoxFeed",
    "app.feeds.otx_alienvault.OTXAlienVaultFeed",
    "app.feeds.malwarebazaar.MalwareBazaarFeed",
})
LAST_ONLINE_CONNECTORS = frozenset({"app.feeds.feodo_tracker.FeodoTrackerFeed"})


def _slugs_for(connectors: frozenset) -> frozenset:
    return frozenset(s for s, path in FEED_CONNECTORS.items() if path in connectors)


FIRST_SEEN_ONLY_SLUGS = _slugs_for(FIRST_SEEN_ONLY_CONNECTORS)
LAST_ONLINE_SLUGS = _slugs_for(LAST_ONLINE_CONNECTORS)
AFFECTED_SLUGS = FIRST_SEEN_ONLY_SLUGS | LAST_ONLINE_SLUGS

# The scoring engine's frequency bands (scoring_engine._sighting_frequency_score).
COUNT_BANDS: Tuple[Tuple[str, int], ...] = (
    ("1", 1), ("2-4", 2), ("5-9", 5), ("10-19", 10),
    ("20-49", 20), ("50-99", 50), ("100+", 100),
)

_SELECT_IOCS = """
    SELECT id, sighting_count, first_seen, last_seen,
           JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.last_online')) AS last_online
    FROM iocs
    WHERE id > :last_id
    ORDER BY id
    LIMIT :limit
"""

_SELECT_SOURCES = """
    SELECT s.ioc_id, GROUP_CONCAT(DISTINCT f.slug) AS slugs
    FROM ioc_sources s
    JOIN feed_sources f ON f.id = s.feed_id
    WHERE s.ioc_id IN :ioc_ids
    GROUP BY s.ioc_id
"""

# Guarded on what was read: if ingestion touched the row in between, leave it.
_UPDATE = """
    UPDATE iocs SET sighting_count = :new_count, last_seen = :new_last_seen
    WHERE id = :ioc_id AND sighting_count <=> :old_count AND last_seen <=> :old_last_seen
"""


def band(count: Optional[int]) -> str:
    c = count or 0
    label = COUNT_BANDS[0][0]
    for name, floor in COUNT_BANDS:
        if c >= floor:
            label = name
    return label


def _parse_last_online(value: Any) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d")
    except ValueError:
        return None


def target(row: Dict[str, Any], slugs: List[str]) -> Optional[Tuple[int, datetime]]:
    """``(sighting_count, last_seen)`` this row should hold, or None to leave it.

    Pure, so the rule is testable without a database.
    """
    if len(slugs) != 1 or row.get("first_seen") is None:
        return None
    slug = slugs[0]
    first_seen = row["first_seen"]
    if slug in FIRST_SEEN_ONLY_SLUGS:
        return 1, first_seen
    if slug in LAST_ONLINE_SLUGS:
        last_online = _parse_last_online(row.get("last_online"))
        return 1, max(first_seen, last_online) if last_online else first_seen
    return None


class Repairer:
    def __init__(self, session, chunk_size: int, apply: bool, verbose: bool):
        self.session = session
        self.chunk_size = chunk_size
        self.apply = apply
        self.verbose = verbose
        self.scanned = 0
        self.statements = 0
        self.last_id = ""
        self.to_touch = Counter()          # by slug
        self.written = 0
        self.changed_underneath = 0
        self.mixed_inflated = 0            # mixed-source, includes an affected feed, count > 1
        self.unrepairable_feed_inflated = Counter()  # single-source, other feed, count > 1
        self.touched_before = Counter()
        self.touched_after = Counter()
        self.corpus_before = Counter()
        self.corpus_after = Counter()
        self.last_seen_moved = 0
        self.last_seen_moved_gt_1d = 0

    def _fetch_chunk(self) -> List[Dict[str, Any]]:
        self.statements += 1
        rows = self.session.execute(
            text(_SELECT_IOCS), {"last_id": self.last_id, "limit": self.chunk_size}
        ).mappings().all()
        return [dict(r) for r in rows]

    def _fetch_sources(self, ioc_ids: List[str]) -> Dict[str, List[str]]:
        self.statements += 1
        stmt = text(_SELECT_SOURCES).bindparams(bindparam("ioc_ids", expanding=True))
        rows = self.session.execute(stmt, {"ioc_ids": ioc_ids}).all()
        return {r[0]: sorted((r[1] or "").split(",")) if r[1] else [] for r in rows}

    def _write(self, updates: List[Dict[str, Any]]) -> int:
        @retry_on_lock_timeout(max_retries=3, base_delay=1.0)
        def _do() -> int:
            try:
                result = self.session.execute(text(_UPDATE), updates)
                self.session.commit()
                return result.rowcount
            except Exception:
                self.session.rollback()
                raise  # the decorator retries 1205 / 1213 and re-raises the rest

        self.statements += 1
        return _do()

    def run(self, start_after: str = "") -> None:
        self.last_id = start_after
        chunk_index = 0
        while True:
            rows = self._fetch_chunk()
            if not rows:
                break
            chunk_index += 1
            sources = self._fetch_sources([r["id"] for r in rows])

            updates = []
            for row in rows:
                self.scanned += 1
                slugs = sources.get(row["id"], [])
                old_count = row["sighting_count"]
                self.corpus_before[band(old_count)] += 1
                want = target(row, slugs)
                if want is None or want == (old_count, row["last_seen"]):
                    self.corpus_after[band(old_count)] += 1
                    if (old_count or 0) > 1:
                        if len(slugs) > 1 and AFFECTED_SLUGS.intersection(slugs):
                            self.mixed_inflated += 1
                        elif len(slugs) == 1 and slugs[0] not in AFFECTED_SLUGS:
                            self.unrepairable_feed_inflated[slugs[0]] += 1
                    continue

                new_count, new_last_seen = want
                self.to_touch[slugs[0]] += 1
                self.touched_before[band(old_count)] += 1
                self.touched_after[band(new_count)] += 1
                self.corpus_after[band(new_count)] += 1
                if new_last_seen != row["last_seen"]:
                    self.last_seen_moved += 1
                    if row["last_seen"] and abs(
                        (row["last_seen"] - new_last_seen).total_seconds()
                    ) > 86400:
                        self.last_seen_moved_gt_1d += 1
                updates.append({
                    "ioc_id": row["id"],
                    "new_count": new_count,
                    "new_last_seen": new_last_seen,
                    "old_count": old_count,
                    "old_last_seen": row["last_seen"],
                })

            if updates and self.apply:
                done = self._write(updates)
                self.written += done
                self.changed_underneath += len(updates) - done

            self.last_id = rows[-1]["id"]
            if self.verbose or chunk_index == 1:
                print(f"chunk {chunk_index}: {len(rows)} rows, {len(updates)} to repair, "
                      f"last_id={self.last_id}")
            if len(rows) < self.chunk_size:
                break

    def report(self) -> None:
        mode = "APPLIED" if self.apply else "DRY RUN - nothing written"
        print()
        print("=" * 72)
        print(f"#105 SIGHTING REPAIR ({mode})")
        print("=" * 72)
        print(f"scanned IOCs:                 {self.scanned}")
        print(f"rows to repair:               {sum(self.to_touch.values())}")
        for slug, n in sorted(self.to_touch.items()):
            print(f"    {slug:<26} {n}")
        print(f"last_seen moved:              {self.last_seen_moved} "
              f"({self.last_seen_moved_gt_1d} by more than a day)")
        if self.apply:
            print(f"rows written:                 {self.written}")
            print(f"skipped, changed mid-run:     {self.changed_underneath}")
        print()
        print("sighting_count distribution (scoring engine's frequency bands)")
        names = [b for b, _ in COUNT_BANDS]
        print(f"{'':<20}" + "".join(f"{n:>8}" for n in names))
        for label, counter in (
            ("repaired, before", self.touched_before),
            ("repaired, after", self.touched_after),
            ("corpus, before", self.corpus_before),
            ("corpus, after", self.corpus_after),
        ):
            print(f"{label:<20}" + "".join(f"{counter[n]:>8}" for n in names))
        print()
        print("NOT REPAIRED, ON PURPOSE (count > 1; stored data cannot separate the")
        print("inflated part from genuine sightings)")
        print(f"    mixed-source, includes an affected feed: {self.mixed_inflated}")
        print("    single-source, other feeds (includes pre-gate inflation, before")
        print("    2026-07-31, and URLhaus/netapi rows that had a blank last_seen):")
        for slug, n in sorted(self.unrepairable_feed_inflated.items()):
            print(f"        {slug:<26} {n}")
        print("A flatter distribution means PARTIALLY repaired. See the module docstring.")
        print()
        print(f"statements issued: {self.statements}")
        print(f"resume with:       --start-after {self.last_id}")
        if not self.apply:
            print()
            print("Nothing was written. Get sign-off on this report, then re-run with --apply.")


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Repair #105-inflated sighting_count / last_seen. Dry run by default.",
        epilog="Run after the #105 code is deployed and before rescore_corpus.py.",
    )
    parser.add_argument("--apply", action="store_true",
                        help="write the repair (default: dry run, report only)")
    parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE,
                        help=f"rows per chunk and per commit (default {DEFAULT_CHUNK_SIZE})")
    parser.add_argument("--start-after", default="",
                        help="resume after this IOC id (from an interrupted run)")
    parser.add_argument("--verbose", action="store_true", help="log every chunk")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.chunk_size < 1:
        parser.error("--chunk-size must be at least 1")

    from app.database import SyncSessionLocal

    session = SyncSessionLocal()
    repairer = Repairer(session, args.chunk_size, apply=args.apply, verbose=args.verbose)
    try:
        repairer.run(start_after=args.start_after)
    except KeyboardInterrupt:
        print(f"\ninterrupted - resume with --start-after {repairer.last_id}")
        repairer.report()
        return 130
    finally:
        session.close()
    repairer.report()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
