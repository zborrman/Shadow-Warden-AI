"""
warden/m2m_store/ai_feeds.py
─────────────────────────────
Public AI discovery feeds for one store (Task 11): a UCP profile and catalog, an
OpenAI-style product feed and an ``llms.txt`` index.

Rules this module keeps:
  * A feed exists only while the store is open to buyers AND the seller switched
    ``ai_feeds_enabled`` on. Anything else is the same 404 as a missing store.
  * Native products need a READY readiness profile (score >= 70, no flagged claim),
    stock and a photo. External items come only from ``connected_sites.eligible_items()``
    and also need a READY score and an https image, so a QUARANTINED, PAUSED or
    unverified source never reaches a feed.
  * External items are discovery-only (``is_eligible_checkout`` false) and link to the
    client's own page with a fixed utm query. Nothing here signs anything per request,
    so the output is deterministic and can carry an ETag.
  * An external item carries a price only when its feed gave one in a currency we know and
    the item is in stock (Task 12 stores both at sync). Otherwise the catalog omits price and
    availability and the OpenAI feed (which requires them) leaves the item out. None is invented.
  * No trademark data: the owner decision of 2026-12-05 keeps it out of every feed.
  * Rendered feeds are cached (Redis, 300 s, bounded in-process fallback). Content is
    never logged, and the fault warning carries no slug.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
from decimal import Decimal
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen

from . import agentic_profile as agentic
from . import categories, media, variants
from . import connected_sites as csites
from .inventory import _conn, _db_lock, _now_iso, get_inventory
from .models import MINOR_DIGITS
from .storefront import StoreNotFoundError, get_prices, get_store, get_translations

log = logging.getLogger("warden.m2m_store.ai_feeds")

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_ai_feeds (
        store_id   TEXT PRIMARY KEY,
        tenant_id  TEXT NOT NULL,
        enabled    INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_ai_feeds_tenant ON m2m_ai_feeds(tenant_id);
"""
register("m2m_store", "ai_feeds", _DDL)

PURGE_SQL = {"ai_feeds": "DELETE FROM m2m_ai_feeds WHERE tenant_id=?"}

UCP_VERSION = "2026-08-25"
MAX_ITEMS = 250
CACHE_TTL = 300
CACHE_MAX = 256
KINDS = ("ucp-profile", "ucp-catalog", "openai-products", "llms-txt")
UTM = (("utm_source", "shadow_warden_agent"), ("utm_medium", "ai_feed"))


def origin() -> str:
    return (os.getenv("STOREFRONT_ORIGIN") or "https://portal.shadow-warden-ai.com").rstrip("/")


# ── The seller's switch ───────────────────────────────────────────────────────

def is_enabled(store_id: str) -> bool:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT enabled FROM m2m_ai_feeds WHERE store_id=?", (store_id,)).fetchone()
    return bool(r and r["enabled"])


def set_enabled(store_id: str, tenant_id: str, enabled: bool) -> None:
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_ai_feeds(store_id, tenant_id, enabled, updated_at) VALUES(?,?,?,?)"
            " ON CONFLICT(store_id) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at"
            " WHERE m2m_ai_feeds.tenant_id=excluded.tenant_id",
            (store_id, tenant_id, int(enabled), _now_iso()))


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return {"ai_feeds_enabled": is_enabled(store_id)}


# ── Cache ─────────────────────────────────────────────────────────────────────

_local: dict[str, tuple[float, dict[str, Any]]] = {}
_lock = threading.Lock()
_warned_at = 0.0
_PREFIX = "warden:aifeeds:"


def _redis():
    from warden.cache import _get_client
    return _get_client()


def _warn_throttled() -> None:
    global _warned_at
    now = time.monotonic()
    if now - _warned_at >= 60:
        _warned_at = now
        log.warning("ai feed cache: Redis unavailable, using the process-local cache")


def _cache_get(slug: str, kind: str) -> dict[str, Any] | None:
    key = f"{_PREFIX}{slug}:{kind}"
    r = _redis()
    if r is not None:
        try:
            raw = r.get(key)
            if raw:
                return json.loads(raw)
            return None
        except Exception:
            record_failopen("ai_feeds", Reason.REDIS_UNAVAILABLE, RuntimeError("cache_get"))
            _warn_throttled()
    with _lock:
        hit = _local.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        _local.pop(key, None)
    return None


def _cache_put(slug: str, kind: str, entry: dict[str, Any]) -> None:
    key = f"{_PREFIX}{slug}:{kind}"
    r = _redis()
    if r is not None:
        try:
            r.setex(key, CACHE_TTL, json.dumps(entry))
            return
        except Exception:
            record_failopen("ai_feeds", Reason.REDIS_UNAVAILABLE, RuntimeError("cache_put"))
            _warn_throttled()
    with _lock:
        _local[key] = (time.monotonic() + CACHE_TTL, entry)
        while len(_local) > CACHE_MAX:
            _local.pop(next(iter(_local)))


def invalidate_slug(slug: str) -> None:
    """Drop every cached feed of one store. Fail-soft: a stale feed lives at most CACHE_TTL."""
    keys = [f"{_PREFIX}{slug}:{k}" for k in KINDS]
    with _lock:
        for k in keys:
            _local.pop(k, None)
    r = _redis()
    if r is not None:
        try:
            r.delete(*keys)
        except Exception:
            record_failopen("ai_feeds", Reason.REDIS_UNAVAILABLE, RuntimeError("invalidate"))
            _warn_throttled()


def invalidate_store(store_id: str) -> None:
    try:
        with _db_lock, _conn() as con:
            r = con.execute("SELECT slug FROM m2m_stores WHERE id=?", (store_id,)).fetchone()
        if r:
            invalidate_slug(r["slug"])
    except Exception:
        record_failopen("ai_feeds", Reason.BACKEND_ERROR, RuntimeError("invalidate_store"))


def invalidate_tenant(tenant_id: str) -> None:
    """Drop the cached feeds of every store a tenant owns (account closure)."""
    try:
        with _db_lock, _conn() as con:
            slugs = [r["slug"] for r in con.execute("SELECT slug FROM m2m_stores WHERE tenant_id=?", (tenant_id,))]
    except Exception:
        record_failopen("ai_feeds", Reason.BACKEND_ERROR, RuntimeError("invalidate_tenant"))
        return
    for slug in slugs:
        invalidate_slug(slug)


def cache_refreshed_at(slug: str) -> str | None:
    hit = _cache_get(slug, "ucp-catalog")
    return hit.get("built_at") if hit else None


# ── Text hygiene ──────────────────────────────────────────────────────────────

_TAG = re.compile(r"<[^>]*>")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")
_SCHEME = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://\S*")


def plain(text: str, limit: int) -> str:
    t = _CTRL.sub(" ", _TAG.sub(" ", text or ""))
    return " ".join(t.split())[:limit].strip()


def md_safe(text: str, limit: int = 200) -> str:
    """Text for a Markdown bullet: no brackets, no parentheses, no links, one line."""
    t = _SCHEME.sub("", plain(text, limit * 2))
    for ch in "[]()<>`*_#|\\":
        t = t.replace(ch, "")
    return " ".join(t.split())[:limit].strip()


def md_dest(url: str) -> str:
    """A link destination that cannot close the link or open another one."""
    return "".join(f"%{ord(c):02X}" if c in "()[]<>\\`\"' " or ord(c) < 33 else c for c in url)


def _external_url(url: str) -> str:
    p = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k not in dict(UTM)]
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q + list(UTM)), p.fragment))


# ── The eligible set ──────────────────────────────────────────────────────────

def _store_row(slug: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT * FROM m2m_stores WHERE slug=? AND active=1 AND deleted_at=''",
                        (slug,)).fetchone()
    if r is None or not is_enabled(r["id"]):
        raise StoreNotFoundError("store")
    return {"id": r["id"], "tenant_id": r["tenant_id"], "slug": r["slug"], "name": r["name"],
            "description": r["description"], "default_currency": r["default_currency"]}


def _profiles(store_id: str, tenant_id: str) -> dict[str, agentic.ProfileIn]:
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT product_id, data_json FROM m2m_product_agentic"
                           " WHERE tenant_id=? AND store_id=?", (tenant_id, store_id)).fetchall()
    out: dict[str, agentic.ProfileIn] = {}
    for r in rows:
        try:
            out[r["product_id"]] = agentic.ProfileIn(**json.loads(r["data_json"]))
        except Exception:  # a profile that no longer validates is not publishable
            continue
    return out


def _money(amount_minor: int, currency: str) -> str:
    digits = MINOR_DIGITS[currency]
    return f"{Decimal(amount_minor) / (10 ** digits):.{digits}f}"


def _native_item(store: dict[str, Any], p: Any, prof: agentic.ProfileIn, images: list[dict[str, Any]],
                 options: list[dict[str, Any]], score: int) -> dict[str, Any] | None:
    """One product as a feed item, or None when it has no price to publish."""
    prices = {x["currency"]: x["amount_minor"] for x in get_prices(p.id)}
    cur = store["default_currency"] if store["default_currency"] in prices else "USD"
    if cur not in prices:
        return None
    swapped = (not p.name.isascii()) and bool(prof.english_title.strip())
    title = prof.english_title.strip() if swapped else p.name
    summary = (prof.english_summary if swapped and prof.english_summary.strip()
               else prof.plain_description or p.description)
    localized = {loc: t["name"] for loc, t in get_translations(p.id).items() if t["name"]}
    if swapped:
        localized["original"] = p.name
    gtin = p.gtin or (prof.identifier_value if prof.identifier_type == "GTIN" else "")
    return {
        "id": p.id, "source_type": "native", "seller_domain": urlsplit(origin()).hostname or "",
        "title": plain(title, 200), "localized_titles": localized,
        "description": plain(summary, 2000),
        "url": f"{origin()}/s/{store['slug']}/p/{p.id}/",
        "image_link": origin() + media.public_image_url(store["slug"], images[0]["id"]) if images else "",
        "price": {"amount": _money(prices[cur], cur), "currency": cur},
        "availability": "in_stock" if p.available > 0 else "out_of_stock", "brand": prof.brand_name,
        "identifier_type": prof.identifier_type, "identifier_value": prof.identifier_value,
        "gtin": gtin, "sku": p.sku, "technical_attributes": dict(prof.technical_attributes),
        "use_cases": list(prof.use_cases), "not_suitable_for": list(prof.not_suitable_for),
        "question_and_answer": [{"question": f.question, "answer": f.answer} for f in prof.faq_pairs],
        "return_policy_url": prof.return_policy_url, "score": score,
        "checkout": False, "stock_qty": p.available,
        "product_category": "", "buying_guide": "",
        "variants": [v for v in options if v["is_active"]],
    }


def _in_stock(p: Any, options: list[dict[str, Any]]) -> bool:
    active = [v for v in options if v["is_active"]]
    return any(v["stock_qty"] > 0 for v in active) if active else p.available > 0


def _native(store: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """(eligible native items, count of live products that are not eligible)."""
    profiles = _profiles(store["id"], store["tenant_id"])
    live = [p for p in get_inventory().list_products(active_only=True)
            if p.store_id == store["id"] and not p.deleted_at]
    options = variants.by_parent(store["id"], store["tenant_id"])
    items: list[dict[str, Any]] = []
    from .documents import registry as doc_registry  # late: it imports this module
    store_return_url = doc_registry.feed_return_policy_url(store["id"])  # once per store, not per product
    placed = categories.feed_categories(store, live)
    for p in live:
        prof = profiles.get(p.id)
        mine = options.get(p.id, [])
        # "INCLUDED" never skips the readiness gate; only "EXCLUDED" changes the outcome.
        if prof is None or p.feed_visibility == "EXCLUDED" or not _in_stock(p, mine):
            continue
        images = media.list_images(p.id)
        if not images:
            continue
        prof = agentic.with_store_return_policy(prof, store["id"], store_return_url)
        ev = agentic.evaluate(p.name, p.description, prof, len(images))
        if ev["tier"] != "READY" or ev["readiness_score"] < agentic.THRESHOLD:
            continue
        item = _native_item(store, p, prof, images, mine, ev["readiness_score"])
        if item is not None:
            items.append(_categorised(item, placed.get(p.id, ("", "", []))))
    items.sort(key=lambda i: (-i["score"], i["id"]))
    return items, len(live) - len(items)


def _categorised(item: dict[str, Any], placed: tuple[str, str, list[str]]) -> dict[str, Any]:
    return item | {"product_category": plain(placed[0], 200), "buying_guide": plain(placed[1], 600),
                   "disclosures": list(placed[2])}


def expand_variants(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per active variant, grouped by the parent id. Only the published feeds use this:
    the sales agent and checkout work on parent products."""
    out: list[dict[str, Any]] = []
    for i in items:
        if not i.get("variants"):
            out.append(i)
            continue
        for v in i["variants"]:
            out.append(i | {
                "id": v["id"], "item_group_id": i["id"], "localized_titles": {},
                "title": plain(f"{i['title']} - {v['option_summary']}", 200),
                "price": {"amount": _money(v["price_minor"], v["currency"]), "currency": v["currency"]},
                "availability": "in_stock" if v["stock_qty"] > 0 and i["stock_qty"] > 0 else "out_of_stock",
                "gtin": v["gtin"], "sku": v["sku"], "stock_qty": v["stock_qty"],
                "identifier_type": "GTIN" if v["gtin"] else "SKU" if v["sku"] else "NONE",
                "identifier_value": v["gtin"] or v["sku"],
                "technical_attributes": i["technical_attributes"] | {
                    plain(k, 40): plain(val, 80) for k, val in v["attributes"].items()},
            })
    return out


def studio_rows(store_id: str, tenant_id: str, products: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The extra columns of the seller's product list, keyed by product id."""
    profiles = _profiles(store_id, tenant_id)
    options = variants.by_parent(store_id, tenant_id)
    from .documents import registry as doc_registry
    store_return_url = doc_registry.feed_return_policy_url(store_id)
    slug = get_store(store_id, tenant_id)["slug"]
    out: dict[str, dict[str, Any]] = {}
    for row in products:
        p = get_inventory().get_product(row["id"])
        prof = profiles.get(row["id"]) or agentic.ProfileIn()
        images = media.list_images(row["id"])
        mine = options.get(row["id"], [])
        ev = agentic.evaluate(p.name, p.description,
                              agentic.with_store_return_policy(prof, store_id, store_return_url), len(images))
        out[row["id"]] = {
            "ai_score": ev["readiness_score"],
            "ai_eligible": (row["id"] in profiles and p.active and p.feed_visibility != "EXCLUDED"
                            and bool(images) and _in_stock(p, mine) and ev["tier"] == "READY"
                            and ev["readiness_score"] >= agentic.THRESHOLD),
            "identifier_type": "GTIN" if p.gtin else prof.identifier_type,
            "identifier_value": p.gtin or prof.identifier_value,
            "variants_count": len(mine),
            "primary_image_url": media.public_image_url(slug, images[0]["id"]) if images else "",
        }
    return out


def preview(store_id: str, product_id: str, tenant_id: str) -> dict[str, Any]:
    """What this product looks like in the feeds, built by the feed renderers, with what keeps it out."""
    p = variants.owned(store_id, product_id, tenant_id)
    store = get_store(store_id, tenant_id)
    from .documents import registry as doc_registry
    store_return_url = doc_registry.feed_return_policy_url(store_id)
    saved = _profiles(store_id, tenant_id).get(product_id)
    prof = agentic.with_store_return_policy(saved or agentic.ProfileIn(), store_id, store_return_url)
    images = media.list_images(product_id)
    mine = variants.by_parent(store_id, tenant_id).get(product_id, [])
    ev = agentic.evaluate(p.name, p.description, prof, len(images))
    item = _native_item(store, p, prof, images, mine, ev["readiness_score"])
    if item:
        placed = categories.feed_categories(store | {"tenant_id": tenant_id}, [p])
        item = _categorised(item, placed.get(p.id, ("", "", [])))
    rows = expand_variants([item]) if item else []
    warnings = list(ev["missing_requirements"])
    checks = (
        (saved is None, "Save the product profile: a product without one is not published."),
        (item is None, "Set a price in the store currency or in USD."),
        (not p.active, "The product is hidden."),
        (p.feed_visibility == "EXCLUDED", "Feed visibility is set to Excluded."),
        (not _in_stock(p, mine), "Out of stock."),
        (not images, "Add a photo: a product without one is not published."),
        (ev["readiness_score"] < agentic.THRESHOLD, f"The readiness score is below {agentic.THRESHOLD}."),
        (not (store["active"] and is_enabled(store_id)), "The store's AI feeds are not public."),
    )
    warnings += [text for failed, text in checks if failed]
    published = not any(failed for failed, _ in checks) and ev["tier"] == "READY"
    if published:  # the store's feed holds MAX_ITEMS rows; this product's may fall beyond them
        listed = {r["id"] for r in expand_variants(_eligible(store | {"tenant_id": tenant_id})[0])[:MAX_ITEMS]}
        if not all(r["id"] in listed for r in rows):
            published = False
            warnings.append(f"The feed is full ({MAX_ITEMS} rows): some of this product's rows are left out.")
    return {"published": published, "score": ev["readiness_score"], "tier": ev["tier"], "warnings": warnings,
            "openai_items": _render_openai(store | {"tenant_id": tenant_id}, rows)["items"],
            "ucp_items": _render_catalog(store, rows)["items"],
            "store_hosted_return_policy_url": store_return_url or ""}


def _external(store: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """Only ``eligible_items()`` feeds this; rows that fail the score or image rule are counted."""
    raw = csites.eligible_items(store["id"], store["tenant_id"])
    items: list[dict[str, Any]] = []
    for r in raw:
        if r["tier"] != "READY" or r["score"] < agentic.THRESHOLD or not r["image_url"].startswith("https://"):
            continue
        if urlsplit(r["url"]).scheme != "https" or not urlsplit(r["url"]).hostname:
            continue  # a SKU with no page of its own has nothing to link to
        host = urlsplit(r["url"]).hostname or ""
        items.append({
            "id": f"{r['site_id']}:{r['ext_id']}", "source_type": "connected_site", "seller_domain": host,
            "title": plain(r["title"], 200), "localized_titles": {}, "description": "",
            "url": _external_url(r["url"]), "image_link": r["image_url"], "brand": plain(r["brand"], 100),
            "identifier_type": "GTIN" if r["gtin"] else "", "identifier_value": r["gtin"], "gtin": r["gtin"],
            "technical_attributes": {}, "use_cases": [], "not_suitable_for": [], "question_and_answer": [],
            "return_policy_url": "", "score": r["score"], "checkout": False,
            # internal keys for the sales agent; none is in _catalog_item's keep list
            "site_id": r["site_id"], "site_domain": r["domain"], "handoff_mode": r["handoff_mode"],
            "ext_id": r["ext_id"], "cart_ref": r["cart_ref"], "raw_url": r["url"],
            "in_stock": bool(r["in_stock"]), "search_text": plain(r["description"], 500),
        })
        # A price is published only when the feed gave one in a currency we know AND the item is in
        # stock; otherwise the key is absent (never zero, never a guess).
        if r.get("price_amount") is not None and r.get("in_stock"):
            items[-1]["price"] = {"amount": r["price_amount"], "currency": r["currency"]}
            items[-1]["availability"] = "in_stock"
    items.sort(key=lambda i: (-i["score"], i["id"]))
    return items, len(raw) - len(items)


def _eligible(store: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    native, native_out = _native(store)
    external, external_out = _external(store)
    held = csites.held_back_count(store["id"], store["tenant_id"])
    items = (native + external)[:MAX_ITEMS]
    return items, {"eligible_native": len(native), "eligible_external": len(external),
                   "excluded_not_ready": native_out + external_out, "excluded_quarantined_or_paused": held}


# ── Renderers ─────────────────────────────────────────────────────────────────

def _window() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(time.time()) // CACHE_TTL * CACHE_TTL))


def _urls(slug: str) -> dict[str, str]:
    base = f"{origin()}/s/{slug}"
    return {"ucp_profile": f"{base}/.well-known/ucp", "ucp_catalog": f"{base}/ucp/catalog.json",
            "openai_feed": f"{base}/feeds/openai-products.json", "llms_txt": f"{base}/llms.txt"}


def open_store(slug: str) -> dict[str, Any]:
    """The Task 11 gate for other public surfaces: 404 unless the store is open and feeds are on."""
    return _store_row(slug)


def agent_items(store: dict[str, Any]) -> list[dict[str, Any]]:
    """Eligible items with their internal keys, for the sales agent (same eligibility as the feeds)."""
    return _eligible(store)[0]


def urls_for(slug: str) -> dict[str, str]:
    return _urls(slug)


def _render_profile(store: dict[str, Any], items: list[dict[str, Any]]) -> dict[str, Any]:
    u = _urls(store["slug"])
    returns = sorted({i["return_policy_url"] for i in items if i["return_policy_url"]})
    out: dict[str, Any] = {
        "version": UCP_VERSION, "name": plain(store["name"], 120),
        "url": f"{origin()}/s/{store['slug']}/",
        "capabilities": {"dev.ucp.shopping.catalog": {"endpoint": u["ucp_catalog"]}},
        "catalog_endpoint": u["ucp_catalog"],
    }
    if len(returns) == 1:
        out["return_policy_url"] = returns[0]
    from . import (
        fulfillment_3pl,
        native_checkout,  # imported late: sales_agent imports both modules
    )

    hubs = fulfillment_3pl.public_hubs(store["id"])
    if hubs:  # the delivery wording is the seller's own
        out["fulfillment"] = {"hubs": hubs, "sla_is_seller_stated": True}
    mode = native_checkout.checkout_mode(store["id"])
    if mode in native_checkout.PAYING_MODES:  # the seller is the merchant of record
        out["checkout"] = {"supported": True, "mode": mode, "merchant_of_record": True}
    return out


def _catalog_item(i: dict[str, Any]) -> dict[str, Any]:
    keep = ("id", "source_type", "seller_domain", "title", "localized_titles", "description", "url",
            "image_link", "price", "availability", "brand", "identifier_type", "identifier_value",
            "technical_attributes", "use_cases", "not_suitable_for", "question_and_answer",
            "item_group_id", "sku", "product_category", "disclosures")
    return {k: i[k] for k in keep if k in i and (k not in ("product_category", "disclosures") or i[k])}


def _render_catalog(store: dict[str, Any], items: list[dict[str, Any]]) -> dict[str, Any]:
    return {"ucp_version": UCP_VERSION, "generated_at": _window(), "store_slug": store["slug"],
            "items": [_catalog_item(i) for i in items]}


def protocol_facts(store: dict[str, Any], *, with_return_url: bool = True) -> dict[str, Any]:
    """Seller-level facts the OpenAI-style feed and the readiness checks share: who sells, where it
    ships, and the policy pages that are really published (a hosted page, or none)."""
    from . import native_checkout, trademarks  # late: both import this module
    from .documents import registry as doc_registry
    from .storefront import list_zones

    u = _urls(store["slug"])
    countries = sorted({c.upper() for z in list_zones(store["id"]) for c in z["countries"]})
    brand = trademarks.get_brand_settings(store["id"], store["tenant_id"])["applicant_country"]
    privacy, tos = doc_registry.feed_seller_policy_urls(store["id"])
    mode = native_checkout.checkout_mode(store["id"])
    return {"slug": store["slug"], "seller_name": plain(store["name"], 120),
            "seller_url": f"{origin()}/s/{store['slug']}/", "catalog_url": u["ucp_catalog"],
            "target_countries": countries,
            "store_country": brand.upper() if re.fullmatch(r"[A-Za-z]{2}", brand or "") else "",
            "seller_privacy_policy": privacy, "seller_tos": tos,
            "return_policy_url": doc_registry.feed_return_policy_url(store["id"]) if with_return_url else "",
            "checkout_mode": mode, "checkout_enabled": mode in native_checkout.PAYING_MODES}


def _render_openai(store: dict[str, Any], items: list[dict[str, Any]]) -> dict[str, Any]:
    facts = protocol_facts(store, with_return_url=False)  # the build already read it once
    out = []
    for i in items:
        if "price" not in i:  # required by the format, and unknown for an external item
            continue
        row: dict[str, Any] = {
            "item_id": i["id"], "id": i["id"], "title": i["title"],
            "description": plain(i["description"], 2000), "url": i["url"], "image_link": i["image_link"],
            "price": f"{i['price']['amount']} {i['price']['currency']}", "availability": i["availability"],
            "brand": i["brand"], "is_eligible_search": True, "enable_search": True,
            "is_eligible_checkout": i["checkout"], "enable_checkout": i["checkout"],
            "seller_name": facts["seller_name"] if i["source_type"] == "native" else plain(i["seller_domain"], 120),
            "seller_url": facts["seller_url"] if i["source_type"] == "native" else f"https://{i['seller_domain']}/",
        }
        if i["source_type"] == "native":  # these describe this store, not a connected client's shop
            for key in ("seller_privacy_policy", "seller_tos", "store_country"):
                if facts[key]:
                    row[key] = facts[key]
            if facts["target_countries"]:
                row["target_countries"] = facts["target_countries"]
        for key in ("gtin", "sku", "item_group_id", "product_category", "disclosures"):
            if i.get(key):
                row[key] = i[key]
        if i["return_policy_url"]:
            row["return_policy_url"] = i["return_policy_url"]
        out.append(row)
    return {"items": out}


def _render_llms(store: dict[str, Any], items: list[dict[str, Any]]) -> str:
    u = _urls(store["slug"])
    lines = [f"# {md_safe(store['name'], 120)}", ""]
    if store["description"].strip():
        lines += [f"> {md_safe(store['description'], 300)}", ""]
    lines += ["## Machine-readable feeds", "",
              f"- [UCP discovery profile]({u['ucp_profile']})",
              f"- [UCP product catalog]({u['ucp_catalog']})",
              f"- [OpenAI product feed]({u['openai_feed']})", ""]

    def bullet(i: dict[str, Any]) -> str:
        price = f"{i['price']['amount']} {i['price']['currency']} — " if "price" in i else ""
        summary = md_safe(i["description"], 140)
        return f"- [{md_safe(i['title'], 120)}]({md_dest(i['url'])}): {price}{summary}".rstrip(" —:")

    native = [i for i in items if i["source_type"] == "native"]
    if native:
        lines += ["## Store Catalog", "", *[bullet(i) for i in native], ""]
    by_domain: dict[str, list[dict[str, Any]]] = {}
    for i in items:
        if i["source_type"] != "native":
            by_domain.setdefault(md_safe(i["seller_domain"], 100), []).append(i)
    for dom in sorted(by_domain):
        lines += [f"## Verified Partner Catalogs ({dom})", "", *[bullet(i) for i in by_domain[dom]], ""]
    return "\n".join(lines).rstrip() + "\n"


def _etag(payload: Any) -> str:
    if isinstance(payload, dict) and "generated_at" in payload:
        payload = {k: v for k, v in payload.items() if k != "generated_at"}
    raw = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return '"sha256-' + hashlib.sha256(raw.encode()).hexdigest() + '"'


def render(slug: str, kind: str, *, fresh: bool = False) -> dict[str, Any]:
    """The cached entry for one feed: body, content type, ETag. Raises StoreNotFoundError.
    ``fresh`` skips the cache read: the feed is built from current data and put back."""
    if kind not in KINDS:
        raise StoreNotFoundError("feed")
    # The gate runs before the cache: hiding the store or switching the feeds off closes them
    # at once, whatever a cache or a failed invalidation still holds. One indexed row read.
    store = _store_row(slug)
    hit = None if fresh else _cache_get(slug, kind)
    if hit:
        return hit | {"cache": "hit"}
    items, _counts = _eligible(store)
    if kind == "llms-txt":
        payload: Any = _render_llms(store, items)
        body, ctype = payload, "text/plain; charset=utf-8"
    else:
        payload = {"ucp-profile": _render_profile, "ucp-catalog": _render_catalog,
                   "openai-products": _render_openai}[kind](
            store, items if kind == "ucp-profile" else expand_variants(items)[:MAX_ITEMS])
        body, ctype = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=1), "application/json"
    entry = {"body": body, "content_type": ctype, "etag": _etag(payload), "built_at": _now_iso()}
    _cache_put(slug, kind, entry)
    return entry | {"cache": "miss"}


def status(store: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    """The seller's view: switch, whether it is live, counts, URLs. Never feed content."""
    enabled = is_enabled(store["id"])
    visible = bool(store["active"])
    counts = {"eligible_native": 0, "eligible_external": 0, "excluded_not_ready": 0,
              "excluded_quarantined_or_paused": 0}
    if visible or enabled:
        probe = {"id": store["id"], "tenant_id": tenant_id, "slug": store["slug"],
                 "default_currency": store["default_currency"]}
        counts = _eligible(probe)[1]
    return {"ai_feeds_enabled": enabled, "store_visible_to_buyers": visible,
            "public_live": enabled and visible, "counts": counts, "urls": _urls(store["slug"]),
            "last_cache_refresh_at": cache_refreshed_at(store["slug"])}


def seller_view(store_id: str, tenant_id: str) -> dict[str, Any]:
    return status(get_store(store_id, tenant_id), tenant_id)
