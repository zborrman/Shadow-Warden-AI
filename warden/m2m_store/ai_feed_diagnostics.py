"""AI Feeds diagnostics for the seller (Catalog Pro, PR-C).

Three read-mostly jobs, all in-process and with no outbound request:

  * the excluded-SKU inspector: why a live product is not in the public feeds, with the same gate
    ``ai_feeds._native`` applies (a test keeps the two in step);
  * the readiness checklist: deterministic checks of the rendered feeds against the fields
    OpenAI's product-feed page (read 2026-12-21) and the UCP profile we publish call for. It is OUR
    reading of those pages, a checklist, never OpenAI's or Google's verdict;
  * crawler telemetry: hourly counters of who asked for the four public files. Counts only, in a
    bounded vocabulary - no address, no raw User-Agent, no query string is kept.
"""
from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import urlsplit

from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen

from . import agentic_profile as agentic
from . import ai_feeds, media, variants
from .inventory import _conn, _db_lock, get_inventory
from .storefront import get_prices, get_store

KEEP_SECONDS = 31 * 24 * 3600
WINDOWS = {"24h": 24, "7d": 7 * 24}
PAGE_MAX = 50

BOT_FAMILIES = ("OAI_SEARCHBOT", "GPTBOT", "GOOGLE_EXTENDED", "CLAUDEBOT", "PERPLEXITYBOT",
                "OTHER_AGENT", "BROWSER_OR_UNKNOWN")
STATUS_CLASSES = ("2xx", "4xx")
_BOT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OAI_SEARCHBOT", re.compile(r"oai-searchbot", re.I)),
    ("GPTBOT", re.compile(r"gptbot", re.I)),
    ("GOOGLE_EXTENDED", re.compile(r"google-extended|googleother", re.I)),
    ("CLAUDEBOT", re.compile(r"claudebot|claude-web|anthropic-ai", re.I)),
    ("PERPLEXITYBOT", re.compile(r"perplexitybot|perplexity-user", re.I)),
)
_ANY_BOT = re.compile(r"bot\b|crawler|spider|slurp|fetcher|scrapy|python-requests|python-httpx|curl/|wget/|"
                      r"go-http-client|java/|okhttp|axios|node-fetch|headless", re.I)

_DDL = """
    CREATE TABLE IF NOT EXISTS ai_feed_crawler_hits_hourly (
        store_id     TEXT NOT NULL,
        tenant_id    TEXT NOT NULL,
        hour         INTEGER NOT NULL,
        bot_family   TEXT NOT NULL,
        feed_kind    TEXT NOT NULL,
        status_class TEXT NOT NULL,
        n            INTEGER NOT NULL DEFAULT 0,
        last_seen    INTEGER NOT NULL,
        PRIMARY KEY (store_id, hour, bot_family, feed_kind, status_class)
    );
    CREATE INDEX IF NOT EXISTS ix_ai_crawler_hour ON ai_feed_crawler_hits_hourly(hour);
    CREATE INDEX IF NOT EXISTS ix_ai_crawler_tenant ON ai_feed_crawler_hits_hourly(tenant_id, store_id);
"""
register("m2m_store", "ai_feed_crawler", _DDL)

PURGE_SQL = {"ai_feed_crawler_hits": "DELETE FROM ai_feed_crawler_hits_hourly WHERE tenant_id=?"}


# ── Crawler telemetry ─────────────────────────────────────────────────────────

def crawler_family(user_agent: str) -> str:
    """One of ``BOT_FAMILIES``. The header is read here and dropped; nothing of it is stored."""
    ua = (user_agent or "")[:512]
    if not ua.strip():
        return "BROWSER_OR_UNKNOWN"
    for label, pat in _BOT_PATTERNS:
        if pat.search(ua):
            return label
    if _ANY_BOT.search(ua):
        return "OTHER_AGENT"
    return "BROWSER_OR_UNKNOWN"


_pruned_hour = 0


def prune(ts: int | None = None) -> int:
    """Delete counters older than the 31-day window. Any feed hit or report read runs it, so an idle
    store's old rows go as soon as anything touches the table; reads and exports filter by age too."""
    now = int(ts if ts is not None else time.time())
    with _db_lock, _conn() as con:
        return con.execute("DELETE FROM ai_feed_crawler_hits_hourly WHERE hour < ?",
                           ((now - KEEP_SECONDS) // 3600,)).rowcount


def record_hit(slug: str, feed_kind: str, user_agent: str, status: int, now: int | None = None) -> None:
    """Count one public request for a feed. Never raises and never touches the response: the write
    runs in its own SAVEPOINT, so a failure rolls back only this counter. The store is looked up in
    the same locked section as the insert, so a store closed a moment ago gets no new row."""
    global _pruned_hour
    if feed_kind not in ai_feeds.KINDS:
        return
    try:
        ts = int(now if now is not None else time.time())
        family = crawler_family(user_agent)
        klass = "2xx" if status < 400 else "4xx"
        with _db_lock, _conn() as con:
            ids = con.execute("SELECT id, tenant_id FROM m2m_stores WHERE slug=? AND deleted_at=''",
                              (slug,)).fetchone()
            if ids is None:
                return  # no such live store: nothing to attribute the count to
            con.execute("SAVEPOINT ai_crawler_hit")
            try:
                con.execute(
                    "INSERT INTO ai_feed_crawler_hits_hourly(store_id, tenant_id, hour, bot_family, feed_kind,"
                    " status_class, n, last_seen) VALUES(?,?,?,?,?,?,1,?)"
                    " ON CONFLICT(store_id, hour, bot_family, feed_kind, status_class)"
                    " DO UPDATE SET n=n+1, last_seen=excluded.last_seen",
                    (ids["id"], ids["tenant_id"], ts // 3600, family, feed_kind, klass, ts))
                con.execute("RELEASE SAVEPOINT ai_crawler_hit")
            except Exception:
                con.execute("ROLLBACK TO SAVEPOINT ai_crawler_hit")
                con.execute("RELEASE SAVEPOINT ai_crawler_hit")
                raise
        if ts // 3600 != _pruned_hour:  # once an hour per process
            _pruned_hour = ts // 3600
            prune(ts)
    except Exception:  # telemetry never stops a feed
        record_failopen("ai_feeds", Reason.BACKEND_ERROR, RuntimeError("crawler_hit"))


def crawler_summary(store_id: str, tenant_id: str, now: int | None = None) -> dict[str, Any]:
    ts = int(now if now is not None else time.time())
    floor = (ts - KEEP_SECONDS) // 3600
    out: dict[str, Any] = {}
    with _db_lock, _conn() as con:
        first = con.execute("SELECT MIN(hour) AS h FROM ai_feed_crawler_hits_hourly"
                            " WHERE tenant_id=? AND store_id=? AND hour>=?", (tenant_id, store_id, floor)).fetchone()
        for label, hours in WINDOWS.items():
            rows = con.execute(
                "SELECT bot_family, status_class, SUM(n) AS n, MAX(last_seen) AS seen"
                " FROM ai_feed_crawler_hits_hourly WHERE tenant_id=? AND store_id=? AND hour>=?"
                " GROUP BY bot_family, status_class", (tenant_id, store_id, ts // 3600 - hours + 1)).fetchall()
            fam: dict[str, dict[str, Any]] = {}
            for r in rows:
                f = fam.setdefault(r["bot_family"], {"bot_family": r["bot_family"], "requests": 0,
                                                      "status_2xx": 0, "status_4xx": 0, "last_seen_at": None})
                f["requests"] += r["n"]
                f["status_2xx" if r["status_class"] == "2xx" else "status_4xx"] += r["n"]
                seen = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["seen"]))
                if f["last_seen_at"] is None or seen > f["last_seen_at"]:
                    f["last_seen_at"] = seen
            out[label] = sorted(fam.values(), key=lambda x: (-x["requests"], x["bot_family"]))
    out["counting_since"] = (time.strftime("%Y-%m-%dT%H:00:00Z", time.gmtime(first["h"] * 3600))
                             if first and first["h"] is not None else None)
    out["note"] = ("Estimates from the User-Agent header, which any client can write. "
                   "Only counts are kept: no address, no header text, no query.")
    return out


def export_store(store_id: str, tenant_id: str, now: int | None = None) -> dict[str, Any]:
    """Every counter inside the 31-day window: no row cap, nothing dropped without a word."""
    floor = (int(now if now is not None else time.time()) - KEEP_SECONDS) // 3600
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT hour, bot_family, feed_kind, status_class, n FROM ai_feed_crawler_hits_hourly"
            " WHERE tenant_id=? AND store_id=? AND hour>=? ORDER BY hour DESC, bot_family, feed_kind, status_class",
            (tenant_id, store_id, floor)).fetchall()
    return {"ai_feed_crawler_hits_hourly": [
        {"hour_utc": time.strftime("%Y-%m-%dT%H:00:00Z", time.gmtime(r["hour"] * 3600)),
         "bot_family": r["bot_family"], "feed_kind": r["feed_kind"], "status_class": r["status_class"],
         "requests": r["n"]} for r in rows]}


# ── Excluded SKUs ─────────────────────────────────────────────────────────────

def _reasons(p: Any, prof: agentic.ProfileIn | None, options: list[dict[str, Any]], photos: int,
             store_return_url: str) -> tuple[list[str], int | None]:
    """(why this live product is not published, its score). Empty list = it is published.

    The gate is the one ``ai_feeds._native`` applies. Hints about what to improve are added only
    to a product the gate holds back: a published product is never listed here."""
    gate: list[str] = []
    if p.feed_visibility == "EXCLUDED":
        gate.append("Hidden from the feeds by you (feed visibility: excluded)")
    if not ai_feeds._in_stock(p, options):
        gate.append("Out of stock")
    if not photos:
        gate.append("No photo")
    if prof is None:
        return gate + ["No AI readiness profile saved yet"], None
    prof = agentic.with_store_return_policy(prof, p.store_id, store_return_url)
    ev = agentic.evaluate(p.name, p.description, prof, photos)
    score = ev["readiness_score"]
    if score < agentic.THRESHOLD:
        gate.append(f"AI Score {score}/100 (< {agentic.THRESHOLD})")
    elif ev["tier"] != "READY":
        gate.append("Wording that needs proof or a registration is flagged")
    if not gate:
        return [], score
    hints: list[str] = []
    if len(prof.brand_name.strip()) < 2:
        hints.append("Missing brand")
    if prof.identifier_type == "NONE" or len(prof.identifier_value.strip()) < 3:
        hints.append("Missing GTIN, part number or SKU")
    attrs = len(prof.technical_attributes)
    if attrs < 4:
        hints.append(f"Missing {4 - attrs} technical attribute{'s' if 4 - attrs != 1 else ''} (4 needed)")
    if len(prof.plain_description.strip()) < 150:
        hints.append("Plain description under 150 characters")
    if not prof.return_policy_url:
        hints.append("No return policy link")
    hints += [f"Flagged wording “{fl['term']}” in the {fl['field']}" for fl in ev["flags"][:3]]
    return gate + hints, score


def excluded_skus(store: dict[str, Any], page: int, page_size: int) -> dict[str, Any]:
    """Live products that are not in the feeds, with the reasons. Paginated, worst score first."""
    from .documents import registry as doc_registry  # late: it imports ai_feeds

    profiles = ai_feeds._profiles(store["id"], store["tenant_id"])
    opts = variants.by_parent(store["id"], store["tenant_id"])
    return_url = doc_registry.feed_return_policy_url(store["id"])
    # What the public catalog really lists, rows after the row cap included (same calculation as the
    # product preview): a product that passes the gate but is not here is cut by price or by capacity.
    listed = {r.get("item_group_id") or r["id"]
              for r in ai_feeds.expand_variants(ai_feeds._eligible(store)[0])[:ai_feeds.MAX_ITEMS]}
    rows: list[dict[str, Any]] = []
    for p in get_inventory().list_products(active_only=True):
        if p.store_id != store["id"] or p.deleted_at:
            continue
        mine = opts.get(p.id, [])
        reasons, score = _reasons(p, profiles.get(p.id), mine, len(media.list_images(p.id)), return_url)
        if not reasons and p.id not in listed:
            has_price = any(x["currency"] in (store["default_currency"], "USD") for x in get_prices(p.id))
            reasons = (["Set a price in the store currency or in USD"] if not has_price else
                       [f"The feed is full ({ai_feeds.MAX_ITEMS} rows): this product's rows are left out"])
        if not reasons:
            continue
        rows.append({"product_id": p.id, "title": ai_feeds.plain(p.name, 200), "ai_score": score,
                     "stock_qty": p.available, "missing_reasons": reasons})
    rows.sort(key=lambda r: (r["ai_score"] if r["ai_score"] is not None else -1, r["title"].casefold(), r["product_id"]))
    size = max(1, min(page_size, PAGE_MAX))
    pages = max(1, -(-len(rows) // size))
    page = max(1, min(page, pages))
    return {"total": len(rows), "page": page, "page_size": size, "pages": pages,
            "items": rows[(page - 1) * size: page * size]}


# ── Readiness checks ──────────────────────────────────────────────────────────

PLACEHOLDERS = frozenset({"n/a", "na", "n.a.", "tbd", "tba", "unknown", "none", "null", "undefined", "-", "--",
                          "?", "todo", "placeholder", "test", "xxx", "not available", "not specified"})
AVAILABILITY = frozenset({"in_stock", "out_of_stock", "pre_order", "backorder"})
_PRICE_RE = re.compile(r"^\d+(\.\d+)? [A-Z]{3}$")
OPENAI_MARKETS = ("US", "CA", "MX")
FIX = {"settings": "Settings", "products": "Products", "categories": "Categories", "documents": "Documents"}


def _placeholder(value: Any) -> bool:
    return not isinstance(value, str) or not value.strip() or value.strip().casefold() in PLACEHOLDERS


def _https(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    u = urlsplit(value.strip())
    return u.scheme == "https" and bool(u.hostname)


def _check(cid: str, protocol: str, label: str, status: str, detail: str, fix: str | None = None,
           count: int = 0, examples: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"id": cid, "protocol": protocol, "label": label, "status": status, "detail": detail}
    if fix:
        out["fix"] = {"tab": fix, "label": FIX[fix]}
    if count:
        out["count"] = count
    if examples:
        out["examples"] = examples[:5]
    return out


def _first(row: dict[str, Any], *names: str) -> Any:
    for n in names:
        if n in row:
            return row[n]
    return None


def validate_openai(rows: list[dict[str, Any]], facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Checks of the OpenAI-style feed rows and the seller facts that go beside them."""
    proto = "openai_acp"
    out: list[dict[str, Any]] = []
    if not rows:
        return [_check("rows", proto, "Products in the feed", "fail",
                       "No product is eligible, so the feed is empty. Open Excluded to see why.", "products")]
    out.append(_check("rows", proto, "Products in the feed", "pass", f"{len(rows)} product row(s)."))
    # (check id, label, field aliases, kind)
    specs = (("item_id", "Item id", ("item_id", "id"), "text"), ("title", "Title", ("title",), "text"),
             ("description", "Description", ("description",), "text"),
             ("url", "Product page link (https)", ("url", "link"), "url"),
             ("image", "Image link (https)", ("image_url", "image_link"), "url"),
             ("brand", "Brand", ("brand",), "text"), ("seller_name", "Seller name", ("seller_name",), "text"))
    for cid, label, names, kind in specs:
        bad = []
        for r in rows:
            v = _first(r, *names)
            if _placeholder(v) or (kind == "url" and not _https(v)):
                bad.append(str(r.get("item_id") or r.get("id") or "?"))
        fix = "products" if cid != "seller_name" else "settings"
        if bad:
            why = "missing, a placeholder (n/a, tbd…) or not an https link" if kind == "url" else \
                  "missing or a placeholder value such as n/a or tbd"
            out.append(_check(cid, proto, label, "fail", f"{len(bad)} of {len(rows)} row(s): {why}.", fix, len(bad), bad))
        else:
            out.append(_check(cid, proto, label, "pass", "Present on every row."))
    bad = [str(r.get("item_id") or r.get("id") or "?") for r in rows if not _PRICE_RE.match(str(r.get("price", "")))]
    out.append(_check("price", proto, "Price as “amount CURRENCY”", "fail", f"{len(bad)} row(s) have no valid price.",
                      "products", len(bad), bad) if bad else _check("price", proto, "Price as “amount CURRENCY”", "pass",
                                                                    "Valid on every row."))
    bad = [str(r.get("item_id") or r.get("id") or "?") for r in rows if r.get("availability") not in AVAILABILITY]
    out.append(_check("availability", proto, "Availability", "fail", f"{len(bad)} row(s) have an empty or unknown value.",
                      "products", len(bad), bad) if bad else _check("availability", proto, "Availability", "pass",
                                                                    "A known value on every row."))
    # Seller-level facts.
    if _https(facts.get("seller_url")):
        out.append(_check("seller_url", proto, "Seller URL", "pass", "Set."))
    else:
        out.append(_check("seller_url", proto, "Seller URL", "fail", "The storefront address is not an https link.", "settings"))
    countries = [c for c in facts.get("target_countries", []) if c in OPENAI_MARKETS]
    if countries:
        out.append(_check("target_countries", proto, "Target countries", "pass", ", ".join(countries) + "."))
    else:
        out.append(_check("target_countries", proto, "Target countries", "warn",
                          "No shipping zone covers US, CA or MX, the markets that format represents. "
                          "An empty value does not mean worldwide.", "settings"))
    if facts.get("store_country"):
        out.append(_check("store_country", proto, "Store country", "pass", f"{facts['store_country']}."))
    else:
        out.append(_check("store_country", proto, "Store country", "warn",
                          "Set the applicant country in Settings so the feed can name where the store is.", "settings"))
    paying = bool(facts.get("checkout_enabled"))
    for cid, label, key, tab in (("privacy", "Seller privacy policy link", "seller_privacy_policy", "documents"),
                                 ("tos", "Seller terms of service link", "seller_tos", "documents")):
        ok = _https(facts.get(key))
        out.append(_check(cid, proto, label, "pass" if ok else ("fail" if paying else "warn"),
                          "Published." if ok else
                          ("Hosted checkout is on and this link is missing." if paying else
                           "Needed only if you offer checkout. Publish it under Documents."),
                          None if ok else tab))
    ok = _https(facts.get("return_policy_url"))
    out.append(_check("return_policy", proto, "Return policy link", "pass" if ok else "warn",
                      "Set." if ok else "No return policy link: publish one under Documents.", None if ok else "documents"))
    return out


def validate_ucp(profile: dict[str, Any], catalog: dict[str, Any], facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Checks of the UCP profile and catalog we publish, against each other and the store's checkout mode."""
    proto = "google_ucp"
    out: list[dict[str, Any]] = []
    need = ("version", "name", "url", "catalog_endpoint")
    miss = [k for k in need if _placeholder(profile.get(k))]
    out.append(_check("profile", proto, "Discovery profile structure", "fail" if miss else "pass",
                      ("Missing: " + ", ".join(miss) + ".") if miss else "Version, name, url and catalog endpoint are set.",
                      "settings" if miss else None))
    cap = (profile.get("capabilities") or {}).get("dev.ucp.shopping.catalog", {}).get("endpoint")
    linked = bool(cap) and cap == profile.get("catalog_endpoint") == facts.get("catalog_url")
    out.append(_check("catalog_link", proto, "Profile points at the catalog", "pass" if linked else "fail",
                      "The profile's catalog endpoint is the published catalog address." if linked else
                      "The profile's catalog endpoint does not match the published catalog address.", "settings"))
    same = catalog.get("ucp_version") == profile.get("version") and catalog.get("store_slug") == facts.get("slug")
    out.append(_check("version_parity", proto, "Profile and catalog agree", "pass" if same else "fail",
                      "Same protocol version and store." if same else "The catalog reports another version or store."))
    items = catalog.get("items") or []
    bad = [str(i.get("id") or "?") for i in items
           if any(_placeholder(i.get(k)) for k in ("id", "title")) or not _https(i.get("url"))
           or not _https(i.get("image_link"))]
    if not items:
        out.append(_check("catalog_items", proto, "Catalog items", "fail", "The catalog is empty.", "products"))
    elif bad:
        out.append(_check("catalog_items", proto, "Catalog items", "fail",
                          f"{len(bad)} of {len(items)} item(s) lack an id, title, https page or https image.",
                          "products", len(bad), bad))
    else:
        out.append(_check("catalog_items", proto, "Catalog items", "pass", f"{len(items)} item(s) with id, title, page and image."))
    nopr = [str(i.get("id")) for i in items if "price" not in i]
    if nopr:
        out.append(_check("catalog_prices", proto, "Prices in the catalog", "warn",
                          f"{len(nopr)} item(s) from connected sites carry no price (the site's feed gave none).",
                          None, len(nopr), nopr))
    else:
        out.append(_check("catalog_prices", proto, "Prices in the catalog", "pass", "Every item has a price."))
    mode, paying = facts.get("checkout_mode"), bool(facts.get("checkout_enabled"))
    advertised = bool((profile.get("checkout") or {}).get("supported"))
    if paying == advertised and (not paying or profile["checkout"].get("mode") == mode):
        out.append(_check("checkout_parity", proto, "Checkout matches the store's mode", "pass",
                          "The profile advertises checkout." if paying else "The profile does not advertise checkout, "
                          "and none is set up."))
    else:
        out.append(_check("checkout_parity", proto, "Checkout matches the store's mode", "fail",
                          "The profile's checkout block disagrees with the store's hosted-checkout mode.", "settings"))
    out.append(_check("mcp", proto, "Sales-agent MCP endpoint", "pass" if facts.get("mcp_url") else "warn",
                      f"Answers at {facts['mcp_url']} while the feeds are live (it is not listed in the profile)."
                      if facts.get("mcp_url") else "Not available."))
    return out


def summarize(checks: list[dict[str, Any]]) -> dict[str, int]:
    return {s: sum(1 for c in checks if c["status"] == s) for s in ("pass", "warn", "fail")}


# ── The seller's report ───────────────────────────────────────────────────────

def _probe(store: dict[str, Any], tenant_id: str) -> dict[str, Any]:
    return {"id": store["id"], "tenant_id": tenant_id, "slug": store["slug"], "name": store["name"],
            "description": store["description"], "default_currency": store["default_currency"]}


def _render_all(probe: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    items, counts = ai_feeds._eligible(probe)
    expanded = ai_feeds.expand_variants(items)[:ai_feeds.MAX_ITEMS]
    bodies = {
        "ucp-profile": ai_feeds._render_profile(probe, items),
        "ucp-catalog": ai_feeds._render_catalog(probe, expanded),
        "openai-products": ai_feeds._render_openai(probe, expanded),
        "llms-txt": ai_feeds._render_llms(probe, items),
    }
    return bodies | {"_counts": counts}, items


def feed_sizes(bodies: dict[str, Any]) -> dict[str, dict[str, int]]:
    import json
    out = {}
    for kind in ai_feeds.KINDS:
        b = bodies[kind]
        raw = b if isinstance(b, str) else json.dumps(b, ensure_ascii=False, sort_keys=True, indent=1)
        n = (len(b.get("items", [])) if kind in ("ucp-catalog", "openai-products")
             else 1 if kind == "ucp-profile" else len([ln for ln in raw.splitlines() if ln.startswith("- ")]))
        out[kind] = {"bytes": len(raw.encode("utf-8")), "items": n}
    return out


def diagnostics(store_id: str, tenant_id: str, page: int = 1, page_size: int = 20) -> dict[str, Any]:
    store = get_store(store_id, tenant_id)  # 404 for another seller's store
    prune()
    probe = _probe(store, tenant_id)
    bodies, _items = _render_all(probe)
    facts = ai_feeds.protocol_facts(probe)
    live = ai_feeds.is_enabled(store_id) and bool(store["active"])
    facts["mcp_url"] = f"{ai_feeds.origin()}/s/{store['slug']}/mcp" if live else ""
    openai_checks = validate_openai(bodies["openai-products"]["items"], facts)
    ucp_checks = validate_ucp(bodies["ucp-profile"], bodies["ucp-catalog"], facts)
    sizes = feed_sizes(bodies)
    urls = ai_feeds.urls_for(store["slug"])
    return {
        "last_refreshed_at": ai_feeds.cache_refreshed_at(store["slug"]),
        "public_live": live,
        "counts": bodies["_counts"],
        "feeds": [{"kind": k, "url": urls[u], "bytes": sizes[k]["bytes"], "items": sizes[k]["items"]}
                  for k, u in (("ucp-profile", "ucp_profile"), ("ucp-catalog", "ucp_catalog"),
                               ("openai-products", "openai_feed"), ("llms-txt", "llms_txt"))],
        "excluded": excluded_skus(probe, page, page_size),
        "checks": {"openai_acp": openai_checks, "google_ucp": ucp_checks,
                   "summary": {"openai_acp": summarize(openai_checks), "google_ucp": summarize(ucp_checks)}},
        "crawlers": crawler_summary(store_id, tenant_id),
        "note": ("These checks are our reading of the public feed pages, run on your own data. They are not "
                 "a review by OpenAI or Google, and a pass does not mean a product will be shown."),
    }


def preview(store_id: str, tenant_id: str, kind: str, limit_bytes: int = 60_000) -> dict[str, Any]:
    if kind not in ai_feeds.KINDS:
        raise ai_feeds.StoreNotFoundError("feed")
    store = get_store(store_id, tenant_id)
    bodies, _ = _render_all(_probe(store, tenant_id))
    import json
    b = bodies[kind]
    raw = b if isinstance(b, str) else json.dumps(b, ensure_ascii=False, sort_keys=True, indent=1)
    data = raw.encode("utf-8")
    cut = len(data) > limit_bytes
    return {"kind": kind, "content_type": "text/plain" if kind == "llms-txt" else "application/json",
            "bytes": len(data), "truncated": cut, "body": data[:limit_bytes].decode("utf-8", "ignore")}


def refresh(store_id: str, tenant_id: str) -> dict[str, Any]:
    """Drop the cached files and build them again now, from current data. ``rebuilt`` is true only when
    all four files were built fresh and the cache now holds exactly those bodies: a failed invalidation
    or write cannot pass as a success. A store whose feeds are off has nothing to build."""
    store = get_store(store_id, tenant_id)
    ai_feeds.invalidate_store(store_id)
    rebuilt = False
    if ai_feeds.is_enabled(store_id) and store["active"]:
        built = {kind: ai_feeds.render(store["slug"], kind, fresh=True) for kind in ai_feeds.KINDS}
        rebuilt = all((ai_feeds._cache_get(store["slug"], k) or {}).get("etag") == e["etag"]
                      for k, e in built.items())
    bodies, _ = _render_all(_probe(store, tenant_id))
    return {"rebuilt": rebuilt, "last_refreshed_at": ai_feeds.cache_refreshed_at(store["slug"]),
            "counts": bodies["_counts"], "feeds": feed_sizes(bodies)}
