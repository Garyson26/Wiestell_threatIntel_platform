"""The live cron sweep (`POST /feeds/sync-all`) — issue #103, default tier.

Two independent bugs kept the sweep's enrichment step from ever persisting anything:

* **No commit, since the step was added (3578014, 2026-04-11).** The sweep opens its own
  session and never committed it, so closing the session rolled back every enrichment
  row and every rescore. The step ran and logged ``background_enrichment_completed``
  either way.
* **NameError, since 7ca69da (2026-08-20).** Splitting `_sync_all_sweep` out of the
  single-flight wrapper left `IOC`, `Enrichment`, `selectinload` and `enrich_ioc`
  imported only in the wrapper.

Both fail inside a background task after the endpoint has already returned 202, so
nothing but the server log ever showed either one. Fixing the NameError alone would
have produced a sweep that ran clean and still saved nothing.

These tests use a fake session factory, so they prove the commit is *issued*. That
the rows are *visible afterwards* on the real engine, including IOCs ingested by the
same run, is `tests/test_sync_all_sweep_mysql.py`.
"""

import builtins
import dis
from types import SimpleNamespace

import pytest


class _World:
    """Shared log of every session the sweep opens and what it does with it."""

    def __init__(self, feeds=(), ioc_ids=()):
        self.feeds = list(feeds)
        self.ioc_ids = list(ioc_ids)
        self.log = []
        self.statements = []
        self.open_sessions = 0
        self._n = 0

    def factory(self):
        self._n += 1
        return _FakeSession(self, self._n)


class _Result:
    def __init__(self, items):
        self._items = items

    def scalars(self):
        return self

    def all(self):
        return list(self._items)


class _FakeSession:
    def __init__(self, world, n):
        self.world, self.n = world, n

    async def __aenter__(self):
        self.world.open_sessions += 1
        self.world.log.append(("open", self.n))
        return self

    async def __aexit__(self, *exc):
        self.world.open_sessions -= 1
        self.world.log.append(("close", self.n))
        return False

    async def execute(self, stmt):
        from app.models.feed import FeedSource

        self.world.statements.append(stmt)
        entity = stmt.column_descriptions[0].get("entity")
        if entity is FeedSource:
            return _Result(self.world.feeds)
        return _Result(self.world.ioc_ids)

    async def get(self, model, ident):
        return SimpleNamespace(id=ident, type="ip", value=f"value-of-{ident}")

    async def commit(self):
        self.world.log.append(("commit", self.n))


@pytest.fixture
def sweep(monkeypatch):
    """Run `_sync_all_sweep` against a `_World`; returns the world."""
    import app.database as database
    from app.api import feeds

    async def _run(world, *, enrich=True, enrich_limit=100, enrich_fn=None, sync_fn=None):
        monkeypatch.setattr(database, "AsyncSessionLocal", world.factory)

        async def default_enrich(session, ioc, sources=None):
            world.log.append(("enrich", session.n, ioc.id))
            return [{"source": "stub"}]

        async def default_sync(feed_id, feed_slug, connector_path):
            world.log.append(("sync", feed_slug))

        monkeypatch.setattr(feeds, "enrich_ioc", enrich_fn or default_enrich)
        monkeypatch.setattr(feeds, "run_feed_sync", sync_fn or default_sync)
        await feeds._sync_all_sweep(
            force=True, feed_slug=None, enrich=enrich, enrich_limit=enrich_limit
        )
        return world

    return _run


class TestEveryNameTheSweepLoadsResolves:
    """The NameError class, checked the way #103 found it: by the bytecode.

    A global the function loads but the module never binds raises only when that line
    runs, which for step 2 means inside a background task after a 202.
    """

    @staticmethod
    def _global_loads(fn):
        return {
            ins.argval
            for ins in dis.get_instructions(fn.__code__)
            if ins.opname == "LOAD_GLOBAL"
        }

    @pytest.mark.parametrize("name", ["_sync_all_sweep", "_run_sync_all_background"])
    def test_no_global_is_unbound(self, name):
        from app.api import feeds

        fn = getattr(feeds, name)
        loaded = self._global_loads(fn)
        # Non-emptiness first, or the comparison below passes over nothing.
        assert "logger" in loaded, f"extractor found no globals in {name}: {loaded}"
        unbound = sorted(
            n for n in loaded if n not in vars(feeds) and not hasattr(builtins, n)
        )
        assert not unbound, f"{name} loads globals the module never binds: {unbound}"

    def test_the_extractor_sees_the_step_two_names(self):
        """The four names that were missing must be among those the check inspects."""
        from app.api import feeds

        loaded = self._global_loads(feeds._sync_all_sweep)
        assert {"IOC", "Enrichment", "enrich_ioc"} <= loaded, loaded


class TestEnrichmentIsCommitted:
    async def test_each_ioc_is_enriched_and_committed_in_its_own_session(self, sweep):
        world = await sweep(_World(ioc_ids=["a", "b", "c"]))

        enriched = [e for e in world.log if e[0] == "enrich"]
        assert [e[2] for e in enriched] == ["a", "b", "c"]
        for _, n, ioc_id in enriched:
            after = world.log[world.log.index(("enrich", n, ioc_id)):]
            assert after[1] == ("commit", n), (
                f"IOC {ioc_id} was enriched in session {n} but that session was not "
                f"committed before it closed: {after[:3]}. Closing an uncommitted "
                "session rolls the enrichment back."
            )
        assert len({n for _, n, _ in enriched}) == 3, "IOCs should not share a session"

    async def test_one_failing_ioc_does_not_stop_the_rest(self, sweep):
        world = _World(ioc_ids=["a", "boom", "c"])

        async def flaky(session, ioc, sources=None):
            if ioc.id == "boom":
                raise RuntimeError("enricher exploded")
            world.log.append(("enrich", session.n, ioc.id))
            return []

        await sweep(world, enrich_fn=flaky)

        assert [e[2] for e in world.log if e[0] == "enrich"] == ["a", "c"]
        assert sum(1 for e in world.log if e[0] == "commit") == 2

    async def test_enrich_false_skips_step_two(self, sweep):
        world = await sweep(_World(ioc_ids=["a"]), enrich=False)
        assert not [e for e in world.log if e[0] in ("enrich", "commit")]


class TestTheSelection:
    async def test_it_refreshes_expired_rows_and_returns_each_ioc_once(self, sweep):
        """Section E's predicate, and DISTINCT so expired rows do not eat the limit.

        The predicate outer-joins one row per enrichment, so an IOC with several
        expired sources comes back several times. Measured on MariaDB at the cron's
        6-hour interval, a LIMIT of 100 reached 50 distinct IOCs (34 at 24 hours).
        """
        from sqlalchemy.dialects import mysql

        world = await sweep(_World(ioc_ids=["a"]), enrich_limit=7)
        selects = [
            str(s.compile(dialect=mysql.dialect()))
            for s in world.statements
            if "enrichments" in str(s)
        ]
        assert len(selects) == 1, selects
        sql = selects[0]
        assert "DISTINCT" in sql, sql
        assert "expires_at" in sql, f"expired rows are never refreshed: {sql}"
        assert "json_extract" in sql.lower(), f"failed rows are not excluded: {sql}"
        assert "LIMIT" in sql, sql


class TestNoSessionSpansTheFeedSync:
    async def test_no_session_is_open_while_feeds_sync(self, sweep):
        """A session held across step 1 breaks step 2 twice over, both seen on MariaDB.

        Its REPEATABLE READ snapshot predates this run's ingestion, so step 2 never
        sees the IOCs it was meant to enrich; and it sits idle for the whole feed sync,
        so it is dropped once that outlasts `wait_timeout` (2013 on the next query).
        """
        feed = SimpleNamespace(
            id="f1", name="URLhaus", slug="urlhaus", sync_frequency=3600,
            last_attempt_at=None, consecutive_failures=0, last_sync_at=None,
        )
        world = _World(feeds=[feed], ioc_ids=["a"])
        open_during_sync = []

        async def sync(feed_id, feed_slug, connector_path):
            open_during_sync.append(world.open_sessions)

        await sweep(world, sync_fn=sync)

        assert open_during_sync == [0], (
            f"{open_during_sync[0]} sweep session(s) open while the feed synced"
        )
