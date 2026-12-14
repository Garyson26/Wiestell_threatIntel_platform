"""#105, default tier: first-seen-only sources and the repair's rule.

Until #105, `_make_ioc` defaulted `last_seen` to now() when a source sent only
`first_seen`, so the re-read gate read every sync as a new sighting. The MariaDB tier
(`test_first_seen_repair_mysql.py`) runs real ingestion and the repair script itself;
this file pins the pieces that need no database.
"""

import ast
import importlib
import importlib.util
import inspect
import pathlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.feeds.base import SHAPE_CUMULATIVE_CATALOGUE, BaseFeed

_SCRIPT = (
    pathlib.Path(__file__).resolve().parents[2] / "scripts" / "repair_first_seen_sightings.py"
)


def _load_script():
    spec = importlib.util.spec_from_file_location("repair_first_seen_sightings", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


repair = _load_script()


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


def _make_ioc_calls(module):
    """Every `_make_ioc(...)` call in a connector module, as keyword-arg dicts."""
    tree = ast.parse(inspect.getsource(module))
    return [
        {k.arg: k.value for k in node.keywords}
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "_make_ioc"
    ]


def _passes_no_independent_last_seen(kw):
    """first_seen given; last_seen absent, or the very same expression as first_seen."""
    if "first_seen" not in kw:
        return False
    if "last_seen" not in kw:
        return True
    return ast.dump(kw["last_seen"]) == ast.dump(kw["first_seen"])


class TestTheRepairSetMatchesTheConnectors:
    """The repair's first-seen-only set must be exactly the connectors that qualify.

    Derived from the source rather than trusted: a connector that starts passing a real
    last_seen must leave the set, and a new first-seen-only connector must join it.
    Cumulative catalogues (CISA KEV, MISP) pass first_seen == last_seen too, but their
    shape freezes both stamps, so #105 never inflated them.
    """

    def _derived(self):
        from app.services.feed_scheduler import FEED_CONNECTORS

        found, calls_seen = set(), 0
        for path in set(FEED_CONNECTORS.values()):
            module_name, cls_name = path.rsplit(".", 1)
            module = importlib.import_module(module_name)
            cls = getattr(module, cls_name)
            calls = _make_ioc_calls(module)
            calls_seen += len(calls)
            if not calls or cls.source_shape == SHAPE_CUMULATIVE_CATALOGUE:
                continue
            if all(_passes_no_independent_last_seen(kw) for kw in calls):
                found.add(path)
        return found, calls_seen

    def test_the_extractor_sees_the_connectors(self):
        found, calls_seen = self._derived()
        assert calls_seen >= 14, f"only {calls_seen} _make_ioc calls found"
        assert "app.feeds.threatfox.ThreatFoxFeed" in found, found

    def test_the_sets_agree(self):
        found, _ = self._derived()
        assert found == set(repair.FIRST_SEEN_ONLY_CONNECTORS), (
            f"connectors that send first_seen only: {sorted(found)}; the repair "
            f"treats as such: {sorted(repair.FIRST_SEEN_ONLY_CONNECTORS)}"
        )

    def test_alias_slugs_are_included(self):
        assert {"threatfox", "otx-alienvault", "malwarebazaar",
                "malwarebazaar-feed"} <= repair.FIRST_SEEN_ONLY_SLUGS
        assert {"feodo-tracker", "feodo-tracker-feed"} <= repair.LAST_ONLINE_SLUGS
        assert "urlhaus" not in repair.AFFECTED_SLUGS


class TestTheRepairRule:
    FIRST = datetime(2026, 1, 13, 21, 41, 15)

    def _row(self, **kw):
        return {"first_seen": self.FIRST, "last_seen": datetime(2026, 12, 14),
                "sighting_count": 40, "last_online": None, **kw}

    @pytest.mark.parametrize("slug", ["threatfox", "otx-alienvault", "malwarebazaar-feed"])
    def test_single_first_seen_only_source(self, slug):
        assert repair.target(self._row(), [slug]) == (1, self.FIRST)

    def test_feodo_uses_stored_last_online(self):
        assert repair.target(self._row(last_online="2026-03-01"), ["feodo-tracker"]) == (
            1, datetime(2026, 3, 1))

    def test_feodo_last_online_is_clamped_and_falls_back(self):
        assert repair.target(self._row(last_online="2026-01-13"), ["feodo-tracker"]) == (
            1, self.FIRST)
        assert repair.target(self._row(last_online="n/a"), ["feodo-tracker"]) == (
            1, self.FIRST)

    @pytest.mark.parametrize("slugs", [
        ["threatfox", "urlhaus"],      # mixed: the counter is shared, cannot attribute
        ["urlhaus"],                   # real last_seen except when blank; not stored which
        ["netapi-attackers"],
        ["abuseipdb"],
        [],                            # no feed link: manual IOC
    ])
    def test_everything_else_is_left_alone(self, slugs):
        assert repair.target(self._row(), slugs) is None

    def test_no_first_seen_is_left_alone(self):
        assert repair.target(self._row(first_seen=None), ["threatfox"]) is None

    @pytest.mark.parametrize("count,expected", [
        (None, "1"), (1, "1"), (4, "2-4"), (5, "5-9"), (99, "50-99"), (100, "100+"),
    ])
    def test_bands_match_the_frequency_thresholds(self, count, expected):
        assert repair.band(count) == expected

    def test_dry_run_is_the_default(self):
        parser_src = inspect.getsource(repair.main)
        assert '"--apply"' in parser_src and '"--dry-run"' not in parser_src
