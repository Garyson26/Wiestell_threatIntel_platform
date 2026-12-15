"""#105 against MariaDB: real ingestion of first-seen-only records, and the repair.

    docker compose up -d db
    python -m pytest -m mysql tests/test_first_seen_repair_mysql.py

Measured on Master before the fix, each connector's own `_make_ioc` through
`_ingest_chunk`, one insert then three re-reads of an unchanged record:
ThreatFox, OTX, MalwareBazaar, Feodo, URLhaus (blank `last_online`) and netapi (blank
`last_seen`) all went 1 -> 2 -> 3 -> 4 with reason `timestamp-advanced` each time, and
the insert stored ingest time as `last_seen`.
"""

from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

pytestmark = pytest.mark.mysql

_SCRIPT = (
    pathlib.Path(__file__).resolve().parents[2] / "scripts" / "repair_first_seen_sightings.py"
)
_spec = importlib.util.spec_from_file_location("repair_first_seen_sightings", _SCRIPT)
repair = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(repair)

SOURCE_FIRST = datetime(2026, 12, 1, 8, 0, 0)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


# ── Ingestion ────────────────────────────────────────────────────────────────


@pytest.fixture
async def ingest(mysql_session, mysql_async_url):
    """`(run, read)`: one committed `_ingest_chunk` per call, as a sync does."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.models.feed import FeedSource
    from app.models.ioc import IOC
    from app.services.feed_ingestion import _ingest_chunk

    engine = create_async_engine(mysql_async_url, pool_pre_ping=True)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    feeds = {}

    async def run(slug, raw):
        async with Session() as s:
            if slug not in feeds:
                feed = FeedSource(
                    id=str(uuid.uuid4()), name=slug, slug=slug, feed_type="csv",
                    url="https://example.invalid", is_enabled=True,
                    sync_frequency=3600, ioc_count=0, config={}, created_at=_now(),
                )
                s.add(feed)
                await s.commit()
                feeds[slug] = feed.id
            feed = (await s.execute(
                sa.select(FeedSource).where(FeedSource.id == feeds[slug])
            )).scalar_one()
            await _ingest_chunk(s, feed, [raw])
            await s.commit()

    async def read(value):
        async with Session() as s:
            return (await s.execute(sa.select(IOC).where(IOC.value == value))).scalar_one()

    yield run, read
    await engine.dispose()


def _connector(path):
    import importlib

    module, cls = path.rsplit(".", 1)
    return getattr(importlib.import_module(module), cls)(api_key="x")


@pytest.mark.parametrize("path,ioc_type,value", [
    ("app.feeds.threatfox.ThreatFoxFeed", "url", "http://tf.example/x"),
    ("app.feeds.otx_alienvault.OTXAlienVaultFeed", "domain", "otx.example"),
    ("app.feeds.malwarebazaar.MalwareBazaarFeed", "hash", "a" * 64),
    ("app.feeds.urlhaus.URLhausFeed", "url", "http://uh-blank.example/x"),
    ("app.feeds.netapi.NetAPIAttackersFeed", "ip", "198.51.100.77"),
])
async def test_unchanged_re_reads_are_not_sightings(ingest, path, ioc_type, value):
    run, read = ingest
    connector = _connector(path)
    for _ in range(4):
        await run(connector.slug, connector._make_ioc(
            ioc_type=ioc_type, value=value, tags=["x"], first_seen=SOURCE_FIRST,
        ))
        await asyncio.sleep(1.1)  # whole-second timestamps: give now() room to move

    ioc = await read(value)
    assert ioc.sighting_count == 1, f"{connector.slug}: {ioc.sighting_count} sightings"
    assert ioc.last_seen == SOURCE_FIRST, (
        f"{connector.slug}: last_seen {ioc.last_seen} is not the source's first_seen"
    )


async def test_feodo_advances_only_when_last_online_does(ingest):
    from app.feeds.feodo_tracker import FeodoTrackerFeed

    run, read = ingest
    feed = FeodoTrackerFeed(api_key=None)

    def csv(last_online):
        return ('"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
                f'"2026-01-13 21:41:15","34.204.119.63","443","online","{last_online}","QakBot"\n')

    async def record(last_online):
        # The live CSV's header row is not commented, so parse() also yields a
        # "dst_ip" record; ingest_iocs drops it at validation, _ingest_chunk does not.
        parsed = await feed.parse(csv(last_online))
        return next(i for i in parsed if i["value"] == "34.204.119.63")

    for _ in range(3):
        await run(feed.slug, await record("2026-03-01"))
        await asyncio.sleep(1.1)
    ioc = await read("34.204.119.63")
    assert (ioc.sighting_count, ioc.last_seen) == (1, datetime(2026, 3, 1))

    await run(feed.slug, await record("2026-03-07"))
    ioc = await read("34.204.119.63")
    assert (ioc.sighting_count, ioc.last_seen) == (2, datetime(2026, 3, 7)), (
        "a genuine re-confirmation must still count"
    )


# ── The repair script ────────────────────────────────────────────────────────


def _seed(session, slugs, *, count, last_seen, first_seen=SOURCE_FIRST, metadata=None):
    from app.models.feed import FeedSource
    from app.models.ioc import IOC
    from app.models.ioc_source import IOCSource

    ioc = IOC(
        id=str(uuid.uuid4()), type="url", value=f"http://{uuid.uuid4().hex}.example/",
        threat_score=50, confidence=50, first_seen=first_seen, last_seen=last_seen,
        sighting_count=count, tags=[], metadata_=metadata or {}, mitre_techniques=[],
        created_at=_now(), updated_at=_now(),
    )
    session.add(ioc)
    for slug in slugs:
        feed = session.execute(
            sa.select(FeedSource).where(FeedSource.slug == slug)
        ).scalar_one_or_none()
        if feed is None:
            feed = FeedSource(id=str(uuid.uuid4()), name=slug, slug=slug, feed_type="csv",
                              url="https://example.invalid", is_enabled=True,
                              sync_frequency=3600, ioc_count=0, config={},
                              created_at=_now())
            session.add(feed)
        session.flush()
        session.add(IOCSource(id=str(uuid.uuid4()), ioc_id=ioc.id, feed_id=feed.id))
    session.commit()
    return ioc.id


def _state(session, ioc_id):
    row = session.execute(
        sa.text("SELECT sighting_count, last_seen FROM iocs WHERE id = :i"), {"i": ioc_id}
    ).one()
    return row[0], row[1]


@pytest.fixture
def corpus(mysql_session):
    inflated = _now()
    ids = {
        "threatfox": _seed(mysql_session, ["threatfox"], count=37, last_seen=inflated),
        "alias": _seed(mysql_session, ["malwarebazaar-feed"], count=5, last_seen=inflated),
        "feodo": _seed(mysql_session, ["feodo-tracker"], count=120, last_seen=inflated,
                       metadata={"last_online": "2026-12-05"}),
        "mixed": _seed(mysql_session, ["threatfox", "urlhaus"], count=9, last_seen=inflated),
        "urlhaus": _seed(mysql_session, ["urlhaus"], count=4, last_seen=inflated),
        "clean": _seed(mysql_session, ["otx-alienvault"], count=1, last_seen=SOURCE_FIRST),
    }
    return mysql_session, ids, inflated


def _run(session, **kw):
    r = repair.Repairer(session, chunk_size=kw.pop("chunk_size", 30),
                        apply=kw.pop("apply", False), verbose=False)
    r.run(start_after=kw.pop("start_after", ""))
    return r


def test_dry_run_reports_and_writes_nothing(corpus):
    session, ids, inflated = corpus
    r = _run(session)
    assert sum(r.to_touch.values()) == 3
    assert r.touched_before["20-49"] == 1 and r.touched_before["100+"] == 1
    assert r.touched_after["1"] == 3
    assert r.mixed_inflated == 1
    assert _state(session, ids["threatfox"]) == (37, inflated)


def test_apply_repairs_single_source_rows_and_leaves_the_rest(corpus):
    session, ids, inflated = corpus
    r = _run(session, apply=True)
    assert r.written == 3 and r.changed_underneath == 0
    assert _state(session, ids["threatfox"]) == (1, SOURCE_FIRST)
    assert _state(session, ids["alias"]) == (1, SOURCE_FIRST)
    assert _state(session, ids["feodo"]) == (1, datetime(2026, 12, 5))
    assert _state(session, ids["mixed"]) == (9, inflated), "mixed-source must stay as is"
    assert _state(session, ids["urlhaus"]) == (4, inflated)
    assert _state(session, ids["clean"]) == (1, SOURCE_FIRST)


def test_second_run_touches_nothing(corpus):
    session, _, _ = corpus
    _run(session, apply=True)
    assert sum(_run(session, apply=True).to_touch.values()) == 0


def test_small_chunks_and_resume_cover_every_row(corpus):
    session, ids, _ = corpus
    first = repair.Repairer(session, chunk_size=2, apply=True, verbose=False)
    first._fetch_chunk_original = first._fetch_chunk
    calls = []

    def one_chunk_then_stop():
        if calls:
            return []
        calls.append(1)
        return first._fetch_chunk_original()

    first._fetch_chunk = one_chunk_then_stop
    first.run()
    resumed = _run(session, apply=True, chunk_size=2, start_after=first.last_id)
    assert first.written + resumed.written == 3
    assert first.scanned + resumed.scanned == len(ids)


def test_a_row_changed_mid_run_is_not_overwritten(corpus):
    session, ids, _ = corpus
    r = repair.Repairer(session, chunk_size=30, apply=True, verbose=False)
    original = r._fetch_sources

    def concurrent_ingest(ioc_ids):
        sources = original(ioc_ids)
        session.execute(sa.text("UPDATE iocs SET sighting_count = 38 WHERE id = :i"),
                        {"i": ids["threatfox"]})
        session.commit()
        return sources

    r._fetch_sources = concurrent_ingest
    r.run()
    assert r.changed_underneath == 1 and r.written == 2
    assert _state(session, ids["threatfox"])[0] == 38
