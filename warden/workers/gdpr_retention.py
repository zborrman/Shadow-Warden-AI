"""
warden/workers/gdpr_retention.py
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ARQ background task: automatic GDPR data retention enforcement.

Runs daily at 02:00 UTC (configured in workers/settings.py).
Removes log entries older than GDPR_LOG_RETENTION_DAYS (default 30).
"""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("warden.workers.gdpr_retention")


async def run_gdpr_retention(ctx: dict) -> dict:
    """ARQ task entrypoint for daily GDPR log retention enforcement."""
    wiped = False
    for _attempt in range(3):  # sealed 3PL addresses expire even for a store nobody opens
        try:
            from warden.m2m_store import fulfillment_3pl
            log.info("3PL retention: %d addresses wiped", fulfillment_3pl.scrub_pii())
            wiped = True
            break
        except Exception as exc:
            log.error("3PL retention failed: %s", type(exc).__name__)
            await asyncio.sleep(5)
    try:
        from warden.api.gdpr import run_retention_purge  # noqa: PLC0415
        removed = await run_retention_purge()
        log.info("GDPR retention: removed %d expired log entries", removed)
        return {"ok": wiped, "removed": removed} | ({} if wiped else {"error": "3pl_address_wipe_failed"})
    except Exception as exc:
        log.error("GDPR retention failed: %s", exc)
        return {"ok": False, "error": str(exc)}
