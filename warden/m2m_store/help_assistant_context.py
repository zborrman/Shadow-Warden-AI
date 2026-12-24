"""Store Help Assistant, step 2a (PR-HA2a): read-only guidance for four store screens.

Nothing here writes. Payments, refunds, disputes and 3PL shipments are explained and linked to
their own screens, never changed; a quarantined connected site stays quarantined (the owner's own
"Read feed now" is the way out). The AI feed checks are our reading of the store's own data, not a
verdict by OpenAI or Google.
"""
from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlparse

from . import ai_feed_diagnostics, native_checkout
from . import connected_sites as csites
from . import storefront as sf
from .help_assistant import _operational
from .help_assistant_bulk import simulate
from .inventory import _conn, _db_lock

ContextRubric = Literal["payments_checkout", "shipping_3pl", "connected_sites", "ai_feeds"]

NOTES = {
    "refunded_restocked": ("Refunded, units back on sale", "The order was refunded before it shipped and its "
                           "units went back into stock once. Nothing to do."),
    "refunded_check_stock": ("Refunded, count the stock", "The order was paid before stock deductions were "
                             "recorded, so nothing was added back. Count the stock of its products."),
    "refunded_check_return": ("Refunded, check the return", "The order was refunded after it reached the "
                              "warehouse or shipped. Check whether the goods come back before you restock."),
    "partially_refunded_check_return": ("Partly refunded", "Part of the order was refunded. Stock was not "
                                        "changed: check what, if anything, is coming back."),
    "disputed_check_shipment": ("Disputed after shipping", "The buyer opened a dispute after the order "
                                "shipped. Answer it with your payment provider; the shipment is not changed."),
}
UNREAD = [
    "A payment event signed with a webhook key you have since replaced, for an order opened with the new key.",
    "A PayPlus refund callback that names no order of this store (for example a changed more_info field) or "
    "has no readable amount.",
    "A Stripe dispute without a payment_intent: it cannot belong to a Checkout payment of this store.",
]
PAYPLUS_GATE = ("PayPlus live onboarding is on hold: its refund and chargeback callbacks have not yet been checked "
                "against the PayPlus sandbox. Until they are, an unmatched PayPlus refund is counted as unread "
                "and nothing changes on the order.")

SITE_FIXES = {
    ("id", "missing"): "Some rows have no product id. Give every item a unique id in the feed.",
    ("title", "missing"): "Some rows have no title. Every item needs a product name.",
    ("gtin", "invalid"): "A barcode number (GTIN) has the wrong length or check digit. Copy it from the label.",
    ("image_link", "not_public_https"): "An image link is not a public https:// address. Host images on https.",
    ("price", "invalid_amount"): "A price could not be read, or its currency differs from the feed's currency "
                                 "(an object price such as {amount, currency} must name the same currency).",
    ("price", "unknown_currency"): "A price names a currency this store cannot list. Use an ISO code such as USD.",
    ("product", "not_an_object"): "A row is not a product object. Check the feed's structure.",
    ("feed", "row_limit_reached"): "The feed has more rows than one read takes. Split it or trim old items.",
}
PRESET_HINTS = (
    ("products.json", "SHOPIFY_JSON"), (".xml", "MERCHANT_XML"), ("rss", "MERCHANT_XML"),
    (".tsv", "TSV_FEED"), (".csv", "CSV_FEED"), (".json", "JSON_FEED"),
)


def _payments(store: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT note, COUNT(*) AS n FROM checkout_aftercare WHERE store_id=? AND tenant_id=?"
                           " GROUP BY note", (store["id"], tenant_id)).fetchall()
    markers = [{"note": r["note"], "count": int(r["n"]), "label": NOTES[r["note"]][0],
                "explanation": NOTES[r["note"]][1], "link": f"payments?note={r['note']}"}
               for r in rows if r["note"] in NOTES]
    cfg = native_checkout.get_config(store["id"], tenant_id)
    return {"checkout_mode": cfg["checkout_mode"], "provider": cfg["provider"], "markers": markers,
            "unread_explained": UNREAD, "payplus_gate": PAYPLUS_GATE,
            "payplus_gate_blocking": cfg["provider"] == "payplus",
            "read_only": True}


def _shipping(store: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        keep = con.execute("SELECT COUNT(*) AS n FROM fulfillment_cancel_intents WHERE store_id=? AND tenant_id=?",
                           (store["id"], tenant_id)).fetchone()["n"]
    items = [g for g in _operational(store["id"], tenant_id) if g["rubric"] == "shipping_3pl"]
    if keep:
        items.append({"kind": "OPERATIONAL_REVIEW", "rubric": "shipping_3pl", "code": "no_restock_cancel",
                      "message": f"{keep} shipment(s) cancelled without restocking: their units stay off sale "
                                 "until you decide.", "link": "warehouses", "count": int(keep)})
    return {"reviews": items, "simulation": simulate(store, sf.list_zones(store["id"])),
            "read_only": True,
            "note": "The assistant never releases a hold, sends a shipment again or cancels one: use Warehouses."}


def normalize_site_url(raw: str) -> dict[str, Any]:
    """A pasted shop address as a bare hostname, with the feed format its path suggests."""
    text = (raw or "").strip()
    if text and "://" not in text:
        text = "https://" + text
    try:
        parsed = urlparse(text)
        domain = csites.clean_domain((parsed.hostname or "").removeprefix("www."))
    except (ValueError, sf.StoreInvalidError) as exc:
        return {"input_ok": False, "error": str(exc)}
    path = (parsed.path or "").lower()
    preset = next((p for hint, p in PRESET_HINTS if hint in path), "")
    return {"input_ok": True, "domain": domain, "suggested_connector": preset,
            "feed_url": text if preset and parsed.scheme == "https" else ""}


def _sites(store: dict[str, Any], tenant_id: str, url: str) -> dict[str, Any]:
    out = []
    for site in csites.list_sites(store["id"], tenant_id):
        fixes = []
        for e in site.get("last_errors") or []:
            key = (e.get("field"), e.get("reason"))
            text = SITE_FIXES.get(key) or ("The feed address could not be read: check it opens in a browser."
                                           if e.get("field") == "fetch" else
                                           f"{e.get('field')}: {e.get('reason')}")
            fixes.append({"field": e.get("field"), "reason": e.get("reason"), "count": e.get("count", 1),
                          "first_row": e.get("first_row", 0), "fix": text})
        out.append({"site_id": site["id"], "domain": site["domain"], "connector_type": site["connector_type"],
                    "status": site["status"], "freshness": site.get("freshness"),
                    "quarantine_reason": site.get("quarantine_reason"), "fixes": fixes,
                    "next_step": ("Fix the feed, then press Read feed now: only your own read clears a quarantine."
                                  if site["status"] == "QUARANTINED" else "")})
    return {"sites": out, "normalized": normalize_site_url(url) if url else None, "read_only": True}


def _feeds(store: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    d = ai_feed_diagnostics.diagnostics(store["id"], tenant_id, page=1, page_size=50)
    groups: dict[str, dict[str, Any]] = {}
    for item in d["excluded"]["items"]:
        for reason in item["missing_reasons"]:
            g = groups.setdefault(reason, {"reason": reason, "count": 0, "product_ids": [],
                                           "draft_rubric": "product_profile"})
            g["count"] += 1
            if len(g["product_ids"]) < 10:
                g["product_ids"].append(item["product_id"])
    blockers = [c | {"draft_rubric": {"products": "product_profile", "documents": "documents_settings",
                                      "settings": "documents_settings", "categories": "categories"}
                     .get((c.get("fix") or {}).get("tab", ""), "")}
                for proto in ("openai_acp", "google_ucp") for c in d["checks"][proto] if c["status"] != "pass"]
    return {"public_live": d["public_live"], "mcp_ready": bool(store["active"]) and d["public_live"],
            "excluded_total": d["excluded"]["total"],
            "excluded_groups": sorted(groups.values(), key=lambda g: -g["count"]),
            "blockers": blockers, "summary": d["checks"]["summary"], "note": d["note"], "read_only": True}


def context(store_id: str, tenant_id: str, rubric: str, url: str = "") -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)
    if rubric == "payments_checkout":
        body = _payments(store, tenant_id)
    elif rubric == "shipping_3pl":
        body = _shipping(store, tenant_id)
    elif rubric == "connected_sites":
        body = _sites(store, tenant_id, url)
    elif rubric == "ai_feeds":
        body = _feeds(store, tenant_id)
    else:
        raise sf.StoreNotFoundError("help assistant view")
    return {"rubric": rubric, "store_id": store["id"], **body}
