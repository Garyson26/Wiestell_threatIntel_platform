"""Feed management API endpoints."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import structlog
from app.api.deps import get_current_user, require_admin, require_admin_or_cron
from app.api.enrichment import _needs_enrichment
from app.database import get_db
from app.models.enrichment import Enrichment
from app.models.feed import FeedSource
from app.models.ioc import IOC
from app.schemas.feed import FeedCreate, FeedUpdate, FeedResponse
from app.services.enrichment_engine import enrich_ioc
from app.services.feed_scheduler import FEED_CONNECTORS, _effective_interval, run_feed_sync
from app.utils import to_ist_str
from app.utils.sanitize import redact_secrets

logger = structlog.get_logger()

router = APIRouter()


@router.get("", response_model=list[FeedResponse], dependencies=[Depends(get_current_user)])
async def list_feeds(db: AsyncSession = Depends(get_db)):
    """List all feed sources with their status."""
    try:
        result = await db.execute(select(FeedSource).order_by(FeedSource.name))
        feeds = result.scalars().all()
        return [FeedResponse.model_validate(f) for f in feeds]
    except Exception as e:
        logger.error("failed_to_list_feeds", error=str(e), error_type=type(e).__name__)
        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve feed sources. Please try again."
        )


@router.post("", response_model=FeedResponse, dependencies=[Depends(require_admin)])
async def create_feed(feed_data: FeedCreate, db: AsyncSession = Depends(get_db)):
    """Add a custom feed source."""
    existing = await db.execute(
        select(FeedSource).where(FeedSource.slug == feed_data.slug)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Feed with this slug already exists")

    feed = FeedSource(
        name=feed_data.name,
        slug=feed_data.slug,
        description=feed_data.description,
        feed_type=feed_data.feed_type,
        url=feed_data.url,
        api_key_env=feed_data.api_key_env,
        sync_frequency=feed_data.sync_frequency,
        config=feed_data.config or {},
    )
    db.add(feed)
    await db.flush()
    return FeedResponse.model_validate(feed)


@router.put("/{feed_id}", response_model=FeedResponse, dependencies=[Depends(require_admin)])
async def update_feed(feed_id: str, update: FeedUpdate, db: AsyncSession = Depends(get_db)):
    """Update feed configuration."""
    result = await db.execute(select(FeedSource).where(FeedSource.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    for field, value in update.model_dump(exclude_unset=True).items():
        setattr(feed, field, value)

    await db.flush()
    return FeedResponse.model_validate(feed)


@router.delete("/{feed_id}", dependencies=[Depends(require_admin)])
async def delete_feed(feed_id: str, db: AsyncSession = Depends(get_db)):
    """Remove a feed source."""
    result = await db.execute(select(FeedSource).where(FeedSource.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    await db.delete(feed)
    await db.flush()
    return {"status": "deleted", "feed_id": str(feed_id)}


@router.post("/{feed_id}/sync", status_code=202, dependencies=[Depends(require_admin)])
async def trigger_sync(feed_id: str, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    """Queue a feed sync. Returns 202 immediately; ingestion runs in the background."""
    result = await db.execute(select(FeedSource).where(FeedSource.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    connector_path = FEED_CONNECTORS.get(feed.slug)
    if not connector_path:
        raise HTTPException(
            status_code=400,
            detail=f"No connector registered for feed slug '{feed.slug}'",
        )


    background_tasks.add_task(run_feed_sync, feed_id=feed_id, feed_slug=feed.slug, connector_path=connector_path)

    return {
        "status": "sync_started",
        "feed_id": str(feed_id),
        "feed_name": feed.name,
        "message": f"Sync for {feed.name} is running in the background.",
    }


#: Guards the LIVE sweep against overlapping itself. One flag, because one process --
#: see the single-worker invariant in CLAUDE.md; at N workers this needs a shared store
#: exactly like the rate limiter does.
_sweep_running = False


async def _run_sync_all_background(
    force: bool,
    feed_slug: str,
    enrich: bool,
    enrich_limit: int
):
    """Background task that performs feed sync and enrichment.

    SINGLE-FLIGHT, added 2026-08-20 after production showed why.

    `feed_scheduler` has a `_running` set that prevents a feed syncing concurrently with
    itself -- but it is read only by `_tick`, the asyncio scheduler that is never started.
    THIS is the live path, and it had no guard at all: every POST to `/feeds/sync-all`
    launched a fresh sweep of all eleven feeds alongside any already in flight.

    Observed 2026-08-20: five `sync-all?force=true` calls landed within 121 seconds
    (07:34:07, :13, :20, :31, 07:36:08), each logging `background_cron_started`. The
    result is visible in the ingest log as the same feed replaying the same batches --
    `batch=10 processed=300` for CISA KEV at 07:34:21, :27, 07:34:46 and 07:35:16.

    Why that is worse than merely wasteful: concurrent sweeps ingest the SAME rows, so
    they collide on `UNIQUE(type, value)` and serialise on row locks against each other,
    while sharing one 5-connection async pool. Throughput drops, and the measurement it
    produces is not a measurement of anything.

    An overlapping call now returns without starting work, which is honest -- the sweep
    it was asked for is already happening.
    """
    global _sweep_running

    if _sweep_running:
        logger.warning(
            "background_cron_already_running",
            hint="a sweep is already in flight; this invocation does nothing",
            force=force,
            feed_slug=feed_slug,
        )
        return

    _sweep_running = True
    try:
        await _sync_all_sweep(force, feed_slug, enrich, enrich_limit)
    finally:
        # `finally`, not a trailing assignment: an exception anywhere in the sweep would
        # otherwise leave the flag set and block every future sync until a restart --
        # trading a throughput bug for a total outage.
        _sweep_running = False


async def _sync_all_sweep(
    force: bool,
    feed_slug: str,
    enrich: bool,
    enrich_limit: int
):
    """The sweep itself. Split out so the single-flight guard wraps it in one place.

    NO SESSION SPANS THE FEED SYNC, and each enriched IOC commits in its own session
    (#103). Until then one session ran from the step-1 feed SELECT to the end of step 2
    and was never committed, which broke enrichment three separate ways:

    * closing it rolled back every enrichment row and rescore -- the step has never
      persisted anything since it was added (3578014, 2026-04-11);
    * its REPEATABLE READ snapshot was fixed by the step-1 SELECT, so step 2 could not
      see IOCs that this run's feed sync had just committed;
    * it sat idle through the whole feed sync, so a sync longer than `wait_timeout`
      (300 s per connection, `database._set_mysql_session_timeouts`) got it dropped,
      and step 2's first query failed with 2013.

    All three were observed on MariaDB 11.8 -- see tests/test_sync_all_sweep_mysql.py.
    """
    from datetime import datetime

    from app.database import AsyncSessionLocal

    start_time = datetime.utcnow()

    # ═══════════════════════════════════════════════════════════════════════
    # STEP 1: FEED SYNCHRONIZATION
    # ═══════════════════════════════════════════════════════════════════════
    logger.info("background_cron_started", step="feed_sync", force=force, feed_slug=feed_slug)

    # Build query - filter by slug if specified
    query = select(FeedSource).where(FeedSource.is_enabled == True)  # noqa: E712
    if feed_slug:
        query = query.where(FeedSource.slug == feed_slug)

    # Read and release. run_feed_sync opens its own sessions, and the attributes read
    # below are loaded here -- nothing is committed, so nothing expires.
    async with AsyncSessionLocal() as db:
        result = await db.execute(query)
        feeds = result.scalars().all()

    if feed_slug and not feeds:
        logger.error("background_cron_feed_not_found", slug=feed_slug)
        return

    now = datetime.utcnow()
    synced_results = []
    skipped_count = 0

    for feed in feeds:

        # Check if feed should be synced
        if not force:
            # SMART MODE, and this is THE LIVE PATH -- the asyncio scheduler in
            # feed_scheduler.py is never started (see CLAUDE.md), so this endpoint
            # is what the deploy cron drives. The cadence fix and back-off therefore
            # have to be applied HERE, not only in `_tick`.
            #
            # Found by the 2026-08-17 deploy rehearsal: Section A moved the
            # scheduling input to `last_attempt_at` and stopped stamping
            # `last_sync_at` on failure, but this check still read `last_sync_at`.
            # The combination was a REGRESSION on the live path, not merely a missed
            # improvement: a failing feed's `last_sync_at` is now frozen at its last
            # SUCCESS, so `overdue` was permanently true and the feed would be
            # retried on every single cron run forever -- exactly the behaviour
            # back-off exists to prevent, made worse by the very change that
            # introduced back-off.
            freq = feed.sync_frequency or 3600  # default 1 hour
            last = feed.last_attempt_at
            interval = _effective_interval(freq, feed.consecutive_failures or 0)
            overdue = last is None or (now - last).total_seconds() >= interval

            if not overdue:
                skipped_count += 1
                continue
        # If force=True, skip the overdue check and sync all feeds

        connector_path = FEED_CONNECTORS.get(feed.slug)
        if not connector_path:
            logger.warning("background_sync_no_connector", slug=feed.slug)
            synced_results.append({
                "feed_id": str(feed.id),
                "name": feed.name,
                "slug": feed.slug,
                "status": "error",
                "message": "No connector registered"
            })
            continue

        # Sync synchronously (blocking)
        try:
            await run_feed_sync(
                feed_id=str(feed.id),
                feed_slug=feed.slug,
                connector_path=connector_path
            )

            synced_results.append({
                "feed_id": str(feed.id),
                "name": feed.name,
                "slug": feed.slug,
                "status": "success",
                "last_sync": to_ist_str(feed.last_sync_at) if feed.last_sync_at else "never",
            })

            logger.info("background_sync_success", feed=feed.slug, forced=force)

        except Exception as e:
            logger.error("background_sync_failed", feed=feed.slug, error=str(e))
            synced_results.append({
                "feed_id": str(feed.id),
                "name": feed.name,
                "slug": feed.slug,
                "status": "failed",
                "error": str(e)
            })

    synced_count = len([r for r in synced_results if r.get("status") == "success"])
    failed_count = len([r for r in synced_results if r.get("status") == "failed"])

    feed_sync_duration = (datetime.utcnow() - start_time).total_seconds()
    logger.info("background_feed_sync_completed",
                synced=synced_count,
                failed=failed_count,
                skipped=skipped_count,
                duration_sec=feed_sync_duration)

    # ═══════════════════════════════════════════════════════════════════════
    # STEP 2: ENRICHMENT
    # ═══════════════════════════════════════════════════════════════════════
    enriched = 0
    if enrich:
        enrich_start = datetime.utcnow()
        logger.info("background_enrichment_started", limit=enrich_limit)

        # Section E's selection, shared with the backfill: never enriched, or expired
        # and not a recorded failure. DISTINCT because the predicate is over an outer
        # join with one row per enrichment source: without it an IOC with several
        # expired sources takes several slots of `enrich_limit`. Measured on MariaDB at
        # the cron's 6-hour interval, LIMIT 100 reached 50 distinct IOCs (34 at 24 h).
        due_query = (
            select(IOC.id)
            .outerjoin(Enrichment, IOC.id == Enrichment.ioc_id)
            .where(_needs_enrichment())
            .distinct()
            .limit(enrich_limit)
        )
        # A fresh session, opened after the feed sync, so this run's IOCs are visible.
        async with AsyncSessionLocal() as db:
            ioc_ids = (await db.execute(due_query)).scalars().all()

        logger.info("found_unenriched_iocs", count=len(ioc_ids))

        failed = 0

        for ioc_id in ioc_ids:
            try:
                # One session and one commit per IOC, as `_run_backfill` does: a
                # failure loses that IOC only, and no row lock outlives its IOC.
                async with AsyncSessionLocal() as db:
                    ioc = await db.get(IOC, ioc_id)
                    if ioc is None:  # deleted since the selection
                        continue
                    await enrich_ioc(db, ioc)
                    await db.commit()
                enriched += 1

                if enriched % 10 == 0:
                    logger.info("background_enrichment_progress",
                               enriched=enriched,
                               total=len(ioc_ids))

            except Exception as e:
                failed += 1
                logger.warning("background_enrichment_failed",
                              ioc_id=str(ioc_id),
                              error=redact_secrets(str(e)))

        enrichment_duration = (datetime.utcnow() - enrich_start).total_seconds()

        logger.info("background_enrichment_completed",
                   enriched=enriched,
                   failed=failed,
                   duration_sec=enrichment_duration)

    total_duration = (datetime.utcnow() - start_time).total_seconds()
    logger.info("background_cron_completed",
               total_duration_sec=round(total_duration, 2),
               synced_feeds=synced_count,
               enriched_iocs=enriched)


@router.post("/sync-all", status_code=202, dependencies=[Depends(require_admin_or_cron)])
async def sync_all_feeds(
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    force: bool = Query(False, description="Force sync all feeds (ignore sync_frequency)"),
    feed_slug: str = Query(None, description="Sync only specific feed by slug (e.g., 'threatfox')"),
    enrich: bool = Query(True, description="Auto-enrich unenriched IOCs after feed sync"),
    enrich_limit: int = Query(100, description="Max IOCs to enrich", ge=1, le=500)
):
    """
    🔄 UNIFIED DAILY CRON JOB - Sync feeds + Enrich IOCs (Background)
    
    This endpoint queues ALL background maintenance and returns immediately:
    
    STEP 1: Feed Synchronization (runs in background)
    - If force=False: Syncs only overdue feeds based on sync_frequency
    - If force=True: Syncs ALL enabled feeds regardless of last sync time
    - If feed_slug provided: Syncs ONLY that specific feed (e.g., 'threatfox')
    - Each feed completes fully before next feed starts (no parallel processing)
    
    STEP 2: Enrichment (runs in background if enrich=True)
    - Finds IOCs without enrichment data or with expired enrichments
    - Enriches up to enrich_limit IOCs (default: 100)
    
    ⚠️ Returns 202 Accepted immediately - actual work runs in background
    
    Usage Examples:
    - Sync all feeds: POST /api/v1/feeds/sync-all?force=true
    - Sync only ThreatFox: POST /api/v1/feeds/sync-all?feed_slug=threatfox
    - Sync ThreatFox without enrichment: POST /api/v1/feeds/sync-all?feed_slug=threadfox&enrich=false
    
    Access: an admin bearer token, or an ``X-Cron-Secret`` header matching the
    ``CRON_SECRET`` environment variable (for scheduler-driven invocations).
    """
    from datetime import datetime
    from sqlalchemy import select
    
    # Validate feed_slug if provided
    if feed_slug:
        query = select(FeedSource).where(
            FeedSource.slug == feed_slug,
            FeedSource.is_enabled == True  # noqa: E712
        )
        result = await db.execute(query)
        feed = result.scalar_one_or_none()
        if not feed:
            raise HTTPException(
                status_code=404,
                detail=f"Feed with slug '{feed_slug}' not found or disabled"
            )
    
    # Queue the background task - returns immediately
    background_tasks.add_task(
        _run_sync_all_background,
        force=force,
        feed_slug=feed_slug,
        enrich=enrich,
        enrich_limit=enrich_limit
    )
    
    logger.info("sync_all_queued",
               force=force,
               feed_slug=feed_slug,
               enrich=enrich,
               enrich_limit=enrich_limit)
    
    return {
        "status": "queued",
        "message": "Feed synchronization and enrichment has been queued and will run in the background",
        "parameters": {
            "force": force,
            "feed_slug": feed_slug or "all",
            "enrich": enrich,
            "enrich_limit": enrich_limit if enrich else 0
        },
        "note": "Check server logs for progress and results"
    }



@router.get("/{feed_id}/logs", dependencies=[Depends(get_current_user)])
async def get_sync_logs(feed_id: str, db: AsyncSession = Depends(get_db)):
    """Get recent sync logs for a feed."""
    result = await db.execute(select(FeedSource).where(FeedSource.id == feed_id))
    feed = result.scalar_one_or_none()
    if not feed:
        raise HTTPException(status_code=404, detail="Feed not found")

    return {
        "feed_id": str(feed.id),
        "feed_name": feed.name,
        "logs": [
            {
                "timestamp": to_ist_str(feed.last_sync_at),
                "status": feed.last_sync_status or "never_synced",
                "iocs_ingested": feed.ioc_count,
            }
        ],
    }
