"""The seller's daily pulse (Executive Agent, stage 1).

Plain reads over rows the store already keeps: no model is called, nothing is written, no
notification is sent. Counts, amounts and the seller's own product titles; no buyer data. A store with few orders also
gets the setup checklist from ``launch_readiness``.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from . import connected_sites as csites
from . import fulfillment_3pl as f3
from . import launch_readiness as launch
from . import order_requests as orq
from . import scoped_keys_and_billing as billing
from . import shop_productivity as productivity
from . import slack_optin
from . import storefront as sf
from .agentic_profile import THRESHOLD
from .documents import registry
from .inventory import _conn, _db_lock

QUEUE_SIZE = 5
_SEVERITY = {"critical": 0, "warning": 1, "info": 2}


def _shipment_states(store_id: str, tenant_id: str) -> dict[str, int]:
    marks = ",".join("?" * len(f3.ALERT_STATES))
    with _db_lock, _conn() as con:
        rows = con.execute(
            f"SELECT state, COUNT(*) AS n FROM fulfillment_shipments WHERE store_id=? AND tenant_id=?"
            f" AND state IN ({marks}) GROUP BY state", (store_id, tenant_id, *f3.ALERT_STATES)).fetchall()
    return {r["state"]: int(r["n"]) for r in rows}


def pulse(tenant_id: str, store_id: str | None, window_days: int) -> dict[str, Any]:
    stores = [sf.get_store(store_id, tenant_id)] if store_id else sf.list_stores(tenant_id)
    figures = productivity.summary(tenant_id, store_id, window_days)
    attention: list[dict[str, Any]] = []

    def add(kind: str, severity: str, count: int, sid: str = "") -> None:
        if count:
            attention.append({"kind": kind, "severity": severity, "count": count, "store_id": sid})

    launching: list[str] = []
    for store in stores:
        sid = store["id"]
        full = sf.get_store(sid, tenant_id)
        if launch.recent_orders(full, tenant_id) < launch.ORDER_FLOOR:
            launching.append(sid)
            for kind, severity, count in launch.checks(full, tenant_id):
                add(kind, severity, count, sid)
        states = _shipment_states(sid, tenant_id)
        add("shipments_exception", "critical", states.get("EXCEPTION", 0), sid)
        add("shipments_on_hold", "critical", states.get("ON_HOLD", 0), sid)
        add("shipments_unrouted", "warning", states.get("UNROUTED", 0), sid)
        add("sites_quarantined", "critical",
            sum(s["status"] == "QUARANTINED" for s in csites.list_sites(sid, tenant_id)), sid)
        add("orders_waiting", "warning", orq.live_counts(sid, tenant_id)["orders_waiting"], sid)
        docs = [d["freshness_status"] for d in registry.list_private(sid, tenant_id)]
        add("documents_expired", "critical", docs.count("EXPIRED"), sid)
        add("documents_expiring", "warning", docs.count("EXPIRING_SOON"), sid)
        add("documents_older_180d", "warning", docs.count("STALE_180D"), sid)

    add("slack_invites_pending", "info", slack_optin.pending_count(tenant_id, [s["id"] for s in stores]))
    for meter in billing.quota_meters(tenant_id):
        if meter.alert_level != "ok":
            attention.append({
                "kind": "quota", "severity": "critical" if meter.alert_level == "exceeded_100" else "warning",
                "count": meter.used, "limit": meter.limit, "meter": meter.key, "store_id": ""})
    attention.sort(key=lambda a: (_SEVERITY[a["severity"]], a["kind"], a["store_id"]))

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "window_days": window_days,
        "stores": [{"id": s["id"], "name": s["name"]} for s in stores],
        "money": figures["money"],
        "action_counts": figures["action_counts"],
        "urgent_action_count": figures["urgent_action_count"],
        "priority_queue": figures["priority_queue"][:QUEUE_SIZE],
        "attention": attention,
        "launch": {"store_ids": launching, "order_floor": launch.ORDER_FLOOR,
                   "window_days": launch.WINDOW_DAYS, "ready_score": THRESHOLD},
        "basis": "estimate from your own store data",
    }
