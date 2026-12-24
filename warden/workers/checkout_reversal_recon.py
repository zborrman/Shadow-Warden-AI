"""
warden/workers/checkout_reversal_recon.py
─────────────────────────────────────────
ARQ cron: applies refunds and disputes that came before their payment and are still kept because
applying them failed when the payment arrived (W1, PR #971).

Every 5 minutes, at most ``native_checkout.RECONCILE_BATCH`` paid orders. While a reversal is kept,
``fulfillment_3pl.submit`` does not send the order, so this pass is what lets it go (or stops it for
good, when the reversal is a full refund) without waiting for the provider to resend the payment.
It then sends paid orders whose send never started (``fulfillment_3pl.dispatch_stranded``): a
process that stopped before its queued send ran no longer leaves the order waiting for the seller.
"""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("warden.workers.checkout_reversal_recon")


async def reconcile_held_reversals(ctx: dict) -> dict:
    # A failure of the whole pass (the database unreachable) is re-raised so the worker wrapper
    # records it as failed; the orders stay held until the next pass.
    try:
        from warden.m2m_store import fulfillment_3pl, native_checkout
        counts = await asyncio.to_thread(native_checkout.reconcile_held)
        counts["stranded"] = await asyncio.to_thread(fulfillment_3pl.dispatch_stranded)
    except Exception as exc:
        log.error("held reversal reconciliation failed: %s", type(exc).__name__)
        raise
    if counts["held"] or counts["stranded"]:
        log.info("held reversal reconciliation: %s", counts)
    return {"ok": True, **counts}
