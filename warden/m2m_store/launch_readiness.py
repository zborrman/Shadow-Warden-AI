"""Setup checklist for a store that has few orders yet (part of the daily pulse, stage 1).

Below ORDER_FLOOR paid orders the sales figures are empty, so the pulse lists what the seller
has not set up instead. Plain reads of the seller's own rows: no model, nothing written. It is a
checklist, not a statement that the store is ready or compliant.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from . import agentic_profile, ai_feeds, categories, native_checkout
from . import shop_productivity as productivity
from . import storefront as sf
from .documents import registry
from .inventory import _conn, _db_lock

ORDER_FLOOR = 5   # paid plus seller-confirmed orders in WINDOW_DAYS
WINDOW_DAYS = 30


def recent_orders(store: dict[str, Any], tenant_id: str) -> int:
    orders = productivity._sales(store["id"], tenant_id, store["default_currency"],
                                 productivity._since(WINDOW_DAYS), datetime.now(UTC).isoformat())["orders"]
    return int(orders["paid_checkouts"] + orders["seller_confirmed"])


def _photographed(tenant_id: str) -> set[str]:
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT DISTINCT product_id FROM m2m_product_images"
                           " WHERE tenant_id=? AND deleted_at=''", (tenant_id,)).fetchall()
    return {r["product_id"] for r in rows}


def _has_policy(store_id: str, tenant_id: str, published: list[Any]) -> tuple[bool, bool]:
    """(returns, shipping): a published hosted page, or the seller's own link."""
    own = registry.get_settings(store_id, tenant_id)
    return (bool("RETURN_POLICY" in published or own["custom_return_policy_url"]),
            bool("SHIPPING_POLICY" in published or own["custom_shipping_policy_url"]))


def checks(store: dict[str, Any], tenant_id: str) -> list[tuple[str, str, int]]:
    """(kind, severity, count) for everything not set up yet."""
    sid = store["id"]
    found: list[tuple[str, str, int]] = []
    record = sf.get_store(sid, tenant_id)
    if not record["active"]:
        found.append(("store_hidden", "warning", 1))

    products = [p for p in categories.live_products(sid, tenant_id) if p.active]
    photos = _photographed(tenant_id)
    if not products:
        found.append(("no_active_product", "warning", 1))
    elif not any(p.id in photos for p in products):
        found.append(("no_product_photo", "warning", len(products)))

    if not sf.list_zones(sid):
        found.append(("no_shipping_zone", "warning", 1))
    returns, shipping = _has_policy(sid, tenant_id, registry._published_types(sid))
    if not returns:
        found.append(("no_return_policy", "warning", 1))
    if not shipping:
        found.append(("no_shipping_policy", "warning", 1))

    if products and ai_feeds.is_enabled(sid):
        saved = agentic_profile.summaries(sid, tenant_id)
        ready = sum(saved.get(p.id, {}).get("tier") == "READY" for p in products)
        if ready < len(products):
            found.append(("products_not_ready", "info" if ready else "warning", len(products) - ready))

    payment = native_checkout.get_config(sid, tenant_id)
    if payment["checkout_mode"] == "QUOTE_ONLY" or not payment["has_credentials"]:
        found.append(("no_hosted_checkout", "info", 1))
    without_gtin = sum(not p.gtin for p in products)
    if without_gtin:
        found.append(("products_without_gtin", "info", without_gtin))
    return found
