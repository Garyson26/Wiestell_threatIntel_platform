"""The live cron sweep against MariaDB — issue #103.

    docker compose up -d db
    python -m pytest -m mysql tests/test_sync_all_sweep_mysql.py

The default-tier file proves the sweep *issues* a commit. These prove what only the
real engine can: that the rows are visible from a fresh session afterwards, and two
behaviours SQLite cannot exhibit, both observed against the pre-fix sweep:

* **Snapshot isolation.** The sweep held one session from the step-1 feed SELECT to
  the step-2 selection. Under InnoDB REPEATABLE READ that SELECT fixes the snapshot,
  so an IOC ingested and committed by this run's feed sync was invisible to step 2.
  Even with a commit, the cron would only ever have enriched the previous run's IOCs.
* **Idle drop.** The same session sat idle through the whole feed sync. Past
  `wait_timeout` the server closes it, and step 2's first query failed with
  2013 "Lost connection". Production sets `wait_timeout=300` per connection
  (`database._set_mysql_session_timeouts`); this test engine does not, so the
  container's 30 s applies and the drop is reproducible in seconds.

Enrichers are stubbed: the subject is the transaction shape, not any third party.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

pytestmark = pytest.mark.mysql


def _naive_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _ioc(value, ioc_type="domain"):
    from app.models.ioc import IOC

    t = _naive_utc()
    return IOC(
        id=str(uuid.uuid4()), type=ioc_type, value=value, threat_score=50,
        confidence=50, first_seen=t, last_seen=t, sighting_count=1, tags=[],
        metadata_={}, mitre_techniques=[], created_at=t, updated_at=t,
    )


def _feed():
    from app.models.feed import FeedSource

    return FeedSource(
        id=str(uuid.uuid4()), name="URLhaus", slug="urlhaus", feed_type="url",
        url="https://example.invalid/feed", is_enabled=True,
    )


@pytest.fixture
async def Session(mysql_session, mysql_async_url, monkeypatch):
    """An async sessionmaker on the container, installed as the app's.

    `mysql_session` is requested for its truncation of every table.
    """
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.database as database
    from app.services import enrichment_engine

    async def stub_enricher(source, ioc):
        return {"assessed": [], "stub": source}

    engine = create_async_engine(mysql_async_url, pool_pre_ping=True)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(database, "AsyncSessionLocal", factory)
    monkeypatch.setattr(enrichment_engine, "_run_enricher_bounded", stub_enricher)
    yield factory
    await engine.dispose()


async def _seed(Session, *objs):
    async with Session() as s:
        for o in objs:
            s.add(o)
        await s.commit()


async def _rows_by_ioc(Session):
    from app.models.enrichment import Enrichment
    from app.models.ioc import IOC

    async with Session() as s:
        rows = await s.execute(
            select(IOC.value, func.count(Enrichment.id))
            .outerjoin(Enrichment, IOC.id == Enrichment.ioc_id)
            .group_by(IOC.value)
        )
        return dict(rows.all())


async def _sweep(monkeypatch, *, sync_fn=None, enrich_limit=100, force=True):
    from app.api import feeds

    if sync_fn is not None:
        monkeypatch.setattr(feeds, "run_feed_sync", sync_fn)
    await feeds._sync_all_sweep(
        force=force, feed_slug=None, enrich=True, enrich_limit=enrich_limit
    )


class TestTheSweepPersistsEnrichment:
    async def test_rows_are_visible_from_a_fresh_session(self, Session, monkeypatch):
        await _seed(Session, _ioc("persisted.example"))

        await _sweep(monkeypatch)

        counts = await _rows_by_ioc(Session)
        assert counts["persisted.example"] > 0, (
            "the sweep ran but no enrichment row is visible afterwards: it was rolled "
            "back when the sweep's session closed"
        )

    async def test_iocs_ingested_by_this_run_are_enriched_by_this_run(
        self, Session, monkeypatch
    ):
        await _seed(Session, _feed(), _ioc("previous-run.example"))

        async def ingest(feed_id, feed_slug, connector_path):
            # Stands in for run_feed_sync: its own session, committed.
            await _seed(Session, _ioc("this-run.example"))

        await _sweep(monkeypatch, sync_fn=ingest)

        counts = await _rows_by_ioc(Session)
        assert counts["previous-run.example"] > 0
        assert counts["this-run.example"] > 0, (
            "the IOC this run ingested was not enriched by this run: step 2 read a "
            "snapshot taken before the feed sync committed it"
        )

    @pytest.mark.slow
    async def test_a_feed_sync_longer_than_wait_timeout_does_not_break_step_two(
        self, Session, monkeypatch, mysql_server_info
    ):
        _, _, wait_timeout = mysql_server_info
        assert wait_timeout <= 60, "container wait_timeout too long to test the drop"
        await _seed(Session, _feed(), _ioc("after-a-long-sync.example"))

        async def slow_sync(feed_id, feed_slug, connector_path):
            await asyncio.sleep(wait_timeout + 3)

        await _sweep(monkeypatch, sync_fn=slow_sync)

        assert (await _rows_by_ioc(Session))["after-a-long-sync.example"] > 0


class TestTheLimitCountsIOCsNotRows:
    async def test_iocs_with_several_expired_rows_each_take_one_slot(
        self, Session, monkeypatch
    ):
        """At the cron's 6-hour interval a domain's dns and reputation rows have both
        expired, and every fourth run whois too. Without DISTINCT the outer join
        returns one row per expired source, so `enrich_limit` IOCs became a third of
        that here."""
        from app.models.enrichment import Enrichment

        n = 9
        stale = _naive_utc() - timedelta(hours=1)
        iocs = [_ioc(f"stale-{i}.example") for i in range(n)]
        rows = [
            Enrichment(
                id=str(uuid.uuid4()), ioc_id=ioc.id, source=source,
                data={"stale": True}, enriched_at=stale - timedelta(days=1),
                expires_at=stale,
            )
            for ioc in iocs
            for source in ("whois", "dns", "reputation")
        ]
        await _seed(Session, *iocs)
        await _seed(Session, *rows)

        await _sweep(monkeypatch, enrich_limit=n)

        async with Session() as s:
            refreshed = (await s.execute(
                select(func.count(func.distinct(Enrichment.ioc_id)))
                .where(Enrichment.expires_at > _naive_utc())
            )).scalar_one()
        assert refreshed == n, (
            f"only {refreshed} of {n} IOCs were refreshed with enrich_limit={n}. Zero "
            "means expired rows are not selected at all (the pre-Section-E predicate); "
            "between zero and n means slots went to duplicate rows of the same IOC"
        )
