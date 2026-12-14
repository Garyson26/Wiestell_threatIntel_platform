"""#105, default tier: first-seen-only sources.

Until #105, `_make_ioc` defaulted `last_seen` to now() when a source sent only
`first_seen`, so the re-read gate read every sync as a new sighting. The MariaDB tier
runs real ingestion; this file pins the pieces that need no database.
"""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.feeds.base import BaseFeed

class _Connector(BaseFeed):
    name, slug, feed_type, url = "test", "test", "csv", "https://example.invalid/f"

    async def fetch(self):  # pragma: no cover
        return ""

    async def parse(self, raw_data):  # pragma: no cover
        return []


_C = _Connector(api_key=None)
SOURCE_DAY = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)


class TestMakeIoc:
    def test_first_seen_only_record_reports_last_seen_as_first_seen(self):
        raw = _C._make_ioc(ioc_type="ip", value="198.51.100.1", first_seen=SOURCE_DAY)
        assert raw["last_seen"] == SOURCE_DAY, (
            "a first-seen-only record got last_seen=now(): the re-read gate will count "
            "every sync as a sighting (#105)"
        )
        assert raw["_source_timestamped"] is True

    def test_both_supplied_are_kept(self):
        later = SOURCE_DAY + timedelta(days=3)
        raw = _C._make_ioc(ioc_type="ip", value="198.51.100.1",
                           first_seen=SOURCE_DAY, last_seen=later)
        assert (raw["first_seen"], raw["last_seen"]) == (SOURCE_DAY, later)

    def test_neither_supplied_still_defaults_to_now(self):
        """blocklist.de / Emerging Threats keep their always-fresh behaviour."""
        raw = _C._make_ioc(ioc_type="ip", value="198.51.100.1")
        assert datetime.now(timezone.utc) - raw["last_seen"] < timedelta(seconds=5)
        assert raw["_source_timestamped"] is False


class TestTheReReadGate:
    """An unchanged first-seen-only record, re-read, is not a new sighting."""

    def _existing(self):
        from app.services.feed_ingestion import _strip_tz

        return SimpleNamespace(
            last_seen=_strip_tz(SOURCE_DAY), sighting_count=1,
            tags=["x"], mitre_techniques=[],
        )

    def test_rescore_reason_is_none(self):
        from app.services.feed_ingestion import _rescore_reason

        raw = _C._make_ioc(ioc_type="ip", value="198.51.100.1", tags=["x"],
                           first_seen=SOURCE_DAY)
        assert _rescore_reason(self._existing(), raw, ["x"], [], False) is None

    def test_count_and_last_seen_do_not_move(self):
        from app.services.feed_ingestion import _next_sighting_and_last_seen

        existing = self._existing()
        raw = _C._make_ioc(ioc_type="ip", value="198.51.100.1", first_seen=SOURCE_DAY)
        count, last_seen, advanced = _next_sighting_and_last_seen(existing, raw)
        assert (count, last_seen, advanced) == (1, existing.last_seen, False)


class TestFeodoPassesLastOnline:
    CSV = (
        '"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
        '"2026-01-13 21:41:15","34.204.119.63","443","online","2026-03-01","QakBot"\n'
        '"2026-03-01 21:41:15","34.204.119.64","443","online","2026-03-01","QakBot"\n'
        '"2026-01-13 21:41:15","34.204.119.65","443","offline","","QakBot"\n'
    )

    async def test_last_online_becomes_last_seen_clamped_and_falls_back(self):
        from app.feeds.feodo_tracker import FeodoTrackerFeed

        iocs = {i["value"]: i for i in await FeodoTrackerFeed(api_key=None).parse(self.CSV)}
        assert iocs["34.204.119.63"]["last_seen"] == datetime(2026, 3, 1)
        # Date-only reads as midnight, before a same-day first_seen: clamped.
        assert iocs["34.204.119.64"]["last_seen"] == datetime(2026, 3, 1, 21, 41, 15)
        # Blank last_online: first_seen, not now().
        assert iocs["34.204.119.65"]["last_seen"] == datetime(2026, 1, 13, 21, 41, 15)
