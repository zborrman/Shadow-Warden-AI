"""
warden/workers/connected_sites_sync.py
──────────────────────────────────────
ARQ cron: reads the connected client feeds whose owner chose a schedule (Catalog Pro PR-D).

Every 15 minutes, at most ``connected_sites.SCHEDULE_BATCH`` due sources, one at a time, inside a
time budget. Each read is ``connected_sites.sync_site``: the same SSRF rules, size cap, injection
screen and quarantine as the owner's "Read feed now" button, with conditional HTTP so an unchanged
feed answers 304. A source with no schedule (the default) is never read here.
"""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("warden.workers.connected_sites_sync")


async def sync_scheduled_connected_sites(ctx: dict) -> dict:
    # One failed feed is handled inside run_scheduled. A failure of the whole tick (the database
    # unreachable) is re-raised so the worker wrapper records it as failed and does not move the
    # last-success metric.
    try:
        from warden.m2m_store import connected_sites
        counts = await asyncio.to_thread(connected_sites.run_scheduled)
    except Exception as exc:
        log.error("scheduled connected-site reads failed: %s", type(exc).__name__)
        raise
    log.info("scheduled connected-site reads: %s", counts)
    return {"ok": True, **counts}
