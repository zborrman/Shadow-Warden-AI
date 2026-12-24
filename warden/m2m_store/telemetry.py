"""
warden/m2m_store/telemetry.py
─────────────────────────────
Telemetry for the agentic shop surface (Task 15): feeds, sales agent, widget, attribution,
connected sites and the TSDR client.

Three rules shape every line here.

* **Low cardinality.** A label value is either one of a fixed set (``_enum`` collapses anything
  else) or a store slug that was *confirmed to exist* (``slug=None`` means "not confirmed" and
  becomes ``_unmatched_``). No session id, product id, external id, IP, raw User-Agent or
  scanner-chosen URL ever reaches a label.
* **Never in the way.** Every ``record`` helper swallows its own errors; the optional Grafana Live
  push is queued on one background thread with a 1.0 s timeout and is dropped when that thread is
  busy, so a down Grafana cannot slow or fail a buyer request.
* **Zero content.** Only counts, durations and bounded enum tags are kept or pushed.

The metrics live in the default prometheus_client registry like the other ``warden_*`` metrics, so
the multiprocess setup the gateway already runs (``PROMETHEUS_MULTIPROC_DIR``) covers them. The
scrape endpoint (``GET /internal/metrics``, registered in ``main.py``) builds a per-scrape registry,
keeps only ``sw_*`` series and adds the two gauges, computed from SQLite behind a 15 s cache.
"""
from __future__ import annotations

import asyncio
import hmac
import logging
import re
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

from fastapi import Request, Response
from prometheus_client import (
    REGISTRY,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    multiprocess,
)
from prometheus_client.core import GaugeMetricFamily

log = logging.getLogger("warden.m2m_store.telemetry")

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
UNMATCHED = "_unmatched_"
INVALID = "_invalid_"

# ── Bounded label vocabularies ────────────────────────────────────────────────

AGENT_FAMILIES = frozenset({
    "openai_search", "chatgpt_user", "gptbot", "claudebot", "perplexity", "google_ai",
    "googlebot", "bing_copilot", "meta_ai", "mcp_client", "browser", "other_http",
})
FEED_KINDS = frozenset({"ucp_profile", "ucp_catalog", "openai_feed", "llms_txt", "policy"})
CACHE_RESULTS = frozenset({"hit", "miss", "304", "404"})
CHANNELS = frozenset({"storefront_chat", "mcp_jsonrpc", "embed_widget"})
ACTIONS = frozenset({"search_catalog", "compare_products", "chat_turn"})
CHECKOUT_ACTIONS = frozenset({"QUOTE_ONLY", "CLIENT_CART_HANDOFF", "NATIVE_CHECKOUT"})
ORDER_PROVIDERS = frozenset({"stripe", "payplus"})
# "unread": a verified provider event we could not act on (a PayPlus type we do not read, a refund
# with no readable amount, a Stripe reversal that names no payment). Counted and logged, never silent.
ORDER_STATUSES = frozenset({"created", "paid", "failed", "refunded", "partially_refunded", "disputed", "unread"})
SECURITY_REASONS = frozenset({
    "prompt_injection", "quarantine_tripped", "widget_origin_mismatch", "rate_limit_429",
    "checkout_bad_signature", "checkout_amount_mismatch", "3pl_bad_signature",
})
TSDR_RESULTS = frozenset({
    "cache_hit", "live_200", "negative_cache", "redis_fallback", "rate_limited",
})
SURFACES = frozenset({"feeds", "agent_chat", "mcp", "widget", "attribution"})
SOURCE_TYPES = ("native", "connected_site")
SITE_STATUSES = ("PENDING_VERIFICATION", "ACTIVE", "QUARANTINED", "PAUSED")

_FEED_KIND_OF_ROUTE = {
    "ucp-profile": "ucp_profile", "ucp-catalog": "ucp_catalog",
    "openai-products": "openai_feed", "llms-txt": "llms_txt",
}

_BOT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_search", re.compile(r"OAI-SearchBot", re.I)),
    ("chatgpt_user", re.compile(r"ChatGPT-User", re.I)),
    ("gptbot", re.compile(r"GPTBot", re.I)),
    ("claudebot", re.compile(r"ClaudeBot|Claude-Web|anthropic-ai", re.I)),
    ("perplexity", re.compile(r"PerplexityBot|Perplexity-User", re.I)),
    ("google_ai", re.compile(r"Google-Extended|GoogleOther", re.I)),
    ("googlebot", re.compile(r"Googlebot", re.I)),
    ("bing_copilot", re.compile(r"bingbot", re.I)),
    ("meta_ai", re.compile(r"Meta-ExternalAgent|FacebookBot", re.I)),
    ("mcp_client", re.compile(r"mcp|ModelContextProtocol", re.I)),
)
_SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_MEASUREMENT_RE = re.compile(r"^[a-z_][a-z0-9_]{1,63}$")
_TAG_CLEAN_RE = re.compile(r"[^a-zA-Z0-9_.-]")


def classify_agent_family(user_agent: str) -> str:
    """One of the 12 ``AGENT_FAMILIES``. An empty or odd User-Agent is ``other_http``."""
    if not user_agent:
        return "other_http"
    ua = user_agent[:512]
    for label, pat in _BOT_PATTERNS:
        if pat.search(ua):
            return label
    if "Mozilla/" in ua:
        return "browser"
    return "other_http"


def normalize_metric_slug(slug: str, known_store_exists: bool) -> str:
    if not known_store_exists:
        return UNMATCHED
    clean = slug.strip().lower()
    return clean if _SAFE_SLUG_RE.match(clean) else INVALID


def _slug(slug: str | None) -> str:
    """``None`` = this request did not confirm a store; anything else is a confirmed slug."""
    return normalize_metric_slug(slug, True) if slug else UNMATCHED


def _enum(value: str, allowed: frozenset[str]) -> str | None:
    return value if value in allowed else None


def format_grafana_live_influx_line(
    measurement: str,
    tags: dict[str, str],
    fields: dict[str, int | float],
    now_ns: int | None = None,
) -> str:
    if not _MEASUREMENT_RE.match(measurement):
        raise ValueError("Invalid measurement identifier")
    tag_parts = [f"{k}={_TAG_CLEAN_RE.sub('_', tags[k])[:64]}" for k in sorted(tags)]
    field_parts = []
    for k in sorted(fields):
        val = fields[k]
        if isinstance(val, bool) or not isinstance(val, int | float):
            raise ValueError("Only numeric fields allowed")
        field_parts.append(f"{k}={val}i" if isinstance(val, int) else f"{k}={val:.4f}")
    ts = now_ns if now_ns is not None else time.time_ns()
    tag_str = ("," + ",".join(tag_parts)) if tag_parts else ""
    return f"{measurement}{tag_str} {','.join(field_parts)} {ts}"


# ── Metrics ───────────────────────────────────────────────────────────────────

def _once(factory: Any, name: str, doc: str, labels: list[str], **kw: Any) -> Any:
    """Create a metric, or fetch it when a test re-imports this module."""
    try:
        return factory(name, doc, labels, **kw)
    except ValueError:
        return REGISTRY._names_to_collectors[name if factory is not Counter else name + "_total"]


FEED_REQUESTS = _once(Counter, "sw_ai_feed_requests", "AI discovery feed requests.",
                      ["store_slug", "feed_kind", "agent_family", "cache_result"])
AGENT_ACTIONS = _once(Counter, "sw_agent_actions", "Sales-agent actions.",
                      ["store_slug", "channel", "action"])
CHECKOUT_PLANS = _once(Counter, "sw_agent_checkout_plans", "Checkout plans prepared.",
                       ["store_slug", "action_type"])
CONVERSIONS = _once(Counter, "sw_agent_attributed_conversions", "Signed handoff conversions confirmed.",
                    ["store_slug"])
SECURITY_EVENTS = _once(Counter, "sw_security_events", "Refusals and trips on the shop surface.",
                        ["store_slug", "reason"])
NATIVE_ORDERS = _once(Counter, "sw_native_checkout_orders", "Hosted checkout sessions and payments.",
                      ["store_slug", "provider", "status"])
SHIPMENTS = _once(Counter, "sw_3pl_shipments", "3PL shipments by the state they reached.",
                  ["region", "provider", "state"])
TSDR_LOOKUPS = _once(Counter, "sw_tsdr_lookups", "TSDR status lookups by how they were answered.",
                     ["result"])
REQUEST_SECONDS = _once(
    Histogram, "sw_shop_request_duration_seconds", "Shop request duration.",
    ["store_slug", "surface"], buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5))


def _safe(fn: Any) -> Any:
    def wrapper(*a: Any, **kw: Any) -> None:
        try:
            fn(*a, **kw)
        except Exception:  # telemetry never stops a request
            log.debug("shop telemetry skipped", exc_info=True)
    wrapper.__name__ = fn.__name__
    return wrapper


@_safe
def feed_request(slug: str | None, route_kind: str, user_agent: str, cache_result: str) -> None:
    kind = route_kind if route_kind in FEED_KINDS else _FEED_KIND_OF_ROUTE.get(route_kind)
    result = _enum(cache_result, CACHE_RESULTS)
    if kind is None or result is None:
        return
    family = classify_agent_family(user_agent)
    FEED_REQUESTS.labels(_slug(slug), kind, family, result).inc()
    _push("sw_shop_feed", {"feed_kind": kind, "agent_family": family, "cache_result": result})


@_safe
def agent_action(slug: str | None, channel: str, action: str) -> None:
    ch, ac = _enum(channel, CHANNELS), _enum(action, ACTIONS)
    if ch is None or ac is None:
        return
    AGENT_ACTIONS.labels(_slug(slug), ch, ac).inc()
    _push("sw_shop_agent", {"channel": ch, "action": ac})


@_safe
def checkout_plan(slug: str | None, action_type: str) -> None:
    at = _enum(action_type, CHECKOUT_ACTIONS)  # a disabled/unknown type is not counted, not relabelled
    if at is None:
        return
    CHECKOUT_PLANS.labels(_slug(slug), at).inc()
    _push("sw_shop_checkout", {"action_type": at})


@_safe
def conversion(slug: str | None) -> None:
    CONVERSIONS.labels(_slug(slug)).inc()
    _push("sw_shop_conversion", {"kind": "attributed"})


@_safe
def security_event(slug: str | None, reason: str) -> None:
    rs = _enum(reason, SECURITY_REASONS)
    if rs is None:
        return
    SECURITY_EVENTS.labels(_slug(slug), rs).inc()
    _push("sw_shop_security", {"reason": rs})


@_safe
def native_order(slug: str | None, provider: str, status: str) -> None:
    pv, st = _enum(provider, ORDER_PROVIDERS), _enum(status, ORDER_STATUSES)
    if pv is None or st is None:
        return
    NATIVE_ORDERS.labels(_slug(slug), pv, st).inc()
    _push("sw_shop_order", {"provider": pv, "status": st})


SHIPMENT_REGIONS = frozenset({"US", "EU", "UK", "AE_MAINLAND", "AE_FREEZONE", "NONE"})
SHIPMENT_PROVIDERS = frozenset({"shipbob", "quiqup", "custom_3pl", "none"})
SHIPMENT_STATES = frozenset({"UNROUTED", "QUEUED", "SUBMITTED", "PICKING", "ON_HOLD", "EXCEPTION", "SHIPPED",
                             "OUT_FOR_DELIVERY", "DELIVERED", "CANCELED", "RETURN_INITIATED",
                             "RETURN_COMPLETED"})


@_safe
def shipment(region: str, provider: str, state: str) -> None:
    if region in SHIPMENT_REGIONS and provider in SHIPMENT_PROVIDERS and state in SHIPMENT_STATES:
        SHIPMENTS.labels(region, provider, state).inc()


@_safe
def tsdr_lookup(result: str) -> None:
    rs = _enum(result, TSDR_RESULTS)
    if rs is None:
        return
    TSDR_LOOKUPS.labels(rs).inc()
    _push("sw_shop_tsdr", {"result": rs})


@_safe
def tsdr_cached(cached: dict[str, Any]) -> None:
    """Classify a cache answer: process memory means Redis was out; a cached miss is a negative hit."""
    if cached.get("cache_source") == "PROCESS_CACHE_12H":
        tsdr_lookup("redis_fallback")
    elif cached.get("status") == "not_found":
        tsdr_lookup("negative_cache")
    else:
        tsdr_lookup("cache_hit")


def slug_of_store(store_id: str) -> str | None:
    """The slug of a stored store, for call sites that only hold its id. None when it is gone."""
    try:
        from warden.m2m_store import ai_feeds
        with ai_feeds._db_lock, ai_feeds._conn() as con:
            r = con.execute("SELECT slug FROM m2m_stores WHERE id=? AND deleted_at=''", (store_id,)).fetchone()
        return str(r["slug"]) if r else None
    except Exception:
        return None


class _Timer:
    def __init__(self, surface: str, slug: str | None) -> None:
        self.surface, self.slug = surface, slug

    def store(self, slug: str | None) -> None:
        self.slug = slug


@contextmanager
def timed(surface: str, slug: str | None = None) -> Iterator[_Timer]:
    """Observe a request's duration; call ``.store(slug)`` once the store is confirmed to exist."""
    t = _Timer(surface, slug)
    start = time.perf_counter()
    try:
        yield t
    finally:
        try:
            if t.surface in SURFACES:
                REQUEST_SECONDS.labels(_slug(t.slug), t.surface).observe(time.perf_counter() - start)
        except Exception:
            log.debug("shop timing skipped", exc_info=True)


# ── Grafana Live push (optional, fire-and-forget) ─────────────────────────────

MAX_LIVE_LINE_BYTES = 1024
_PUSH_TIMEOUT_S = 1.0
_push_pool: ThreadPoolExecutor | None = None
_push_inflight = threading.BoundedSemaphore(8)
_push_warned_at = 0.0
_push_lock = threading.Lock()


def _live_target() -> tuple[str, str] | None:
    from warden.config import settings
    url = settings.grafana_live_push_url
    return (url, settings.grafana_live_token) if url else None


def _warn_push_failed() -> None:
    """One warning a minute; carries no URL, no token and no payload."""
    global _push_warned_at
    now = time.time()
    with _push_lock:
        if now - _push_warned_at < 60:
            return
        _push_warned_at = now
    log.warning("grafana live push failed (dropped, buyer traffic unaffected)")


def _send(url: str, token: str, line: str) -> None:
    try:
        import httpx
        headers = {"Content-Type": "text/plain; charset=utf-8"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        r = httpx.post(url, content=line.encode(), headers=headers, timeout=_PUSH_TIMEOUT_S)
        if r.status_code >= 300:
            _warn_push_failed()
    except Exception:
        _warn_push_failed()
    finally:
        _push_inflight.release()


def _push(measurement: str, tags: dict[str, str]) -> None:
    """Queue one count of an event. Disabled unless ``GRAFANA_LIVE_PUSH_URL`` is set; bounded tags only."""
    target = _live_target()
    if target is None:
        return
    global _push_pool
    line = format_grafana_live_influx_line(measurement, tags, {"count": 1})
    if len(line.encode()) >= MAX_LIVE_LINE_BYTES:
        return
    if not _push_inflight.acquire(blocking=False):  # the pusher is behind: drop, never wait
        return
    try:
        if _push_pool is None:
            _push_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sw-live-push")
        _push_pool.submit(_send, target[0], target[1], line)
    except Exception:
        _push_inflight.release()


# ── Scrape endpoint ───────────────────────────────────────────────────────────

def authorize(authorization: str | None) -> int:
    """HTTP status for a scrape: 200 allowed, 401 no or wrong token, 503 not configured.

    No Authorization header is always 401, so an anonymous caller learns nothing about whether
    the gateway is configured (and the anonymous-read probe sees a plain refusal). With a bearer
    sent and no ``METRICS_SCRAPE_TOKEN`` set the answer is 503: closed, never open.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        return 401
    from warden.config import settings
    expected = settings.metrics_scrape_token
    if not expected:
        return 503
    presented = authorization[7:].strip()
    return 200 if hmac.compare_digest(presented.encode(), expected.encode()) else 401


GAUGE_TTL_S = 15.0
MAX_GAUGE_STORES = 200
_gauge_lock = threading.Lock()
_gauge_cache: tuple[float, dict[str, Any]] | None = None


def _compute_gauges() -> dict[str, Any]:
    from warden.m2m_store import ai_feeds
    from warden.m2m_store import connected_sites as csites

    eligible: dict[tuple[str, str], int] = {}
    sites: dict[tuple[str, str], int] = {}
    with ai_feeds._db_lock, ai_feeds._conn() as con:
        stores = con.execute(
            "SELECT s.id, s.tenant_id, s.slug, s.name, s.description, s.default_currency FROM m2m_stores s"
            " JOIN m2m_ai_feeds f ON f.store_id=s.id WHERE s.active=1 AND s.deleted_at='' AND f.enabled=1"
            " ORDER BY s.slug LIMIT ?", (MAX_GAUGE_STORES,)).fetchall()
    for r in stores:
        slug = normalize_metric_slug(r["slug"], True)
        try:
            _items, counts = ai_feeds._eligible(dict(r))
        except Exception:
            log.debug("shop gauges: store skipped", exc_info=True)
            continue
        eligible[(slug, "native")] = int(counts.get("eligible_native", 0))
        eligible[(slug, "connected_site")] = int(counts.get("eligible_external", 0))
    with ai_feeds._db_lock, csites._conn() as con:
        rows = con.execute(
            "SELECT s.slug AS slug, c.status AS status, COUNT(*) AS n FROM m2m_connected_sites c"
            " JOIN m2m_stores s ON s.id=c.store_id WHERE s.active=1 AND s.deleted_at=''"
            " GROUP BY s.slug, c.status LIMIT ?", (MAX_GAUGE_STORES * len(SITE_STATUSES),)).fetchall()
    for r in rows:
        if r["status"] in SITE_STATUSES:
            sites[(normalize_metric_slug(r["slug"], True), r["status"])] = int(r["n"])
    return {"eligible": eligible, "sites": sites}


def _gauges() -> dict[str, Any]:
    global _gauge_cache
    now = time.monotonic()
    with _gauge_lock:
        if _gauge_cache is not None and now - _gauge_cache[0] < GAUGE_TTL_S:
            return _gauge_cache[1]
        try:
            data = _compute_gauges()
        except Exception:
            log.warning("shop gauges unavailable; serving the last reading")
            data = _gauge_cache[1] if _gauge_cache else {"eligible": {}, "sites": {}}
        _gauge_cache = (now, data)
        return data


def reset_gauge_cache() -> None:
    global _gauge_cache
    with _gauge_lock:
        _gauge_cache = None


class _GaugeCollector:
    def collect(self) -> Iterator[GaugeMetricFamily]:
        data = _gauges()
        g1 = GaugeMetricFamily("sw_store_eligible_skus", "Products eligible for the AI feeds.",
                               labels=["store_slug", "source_type"])
        for (slug, source), n in sorted(data["eligible"].items()):
            g1.add_metric([slug, source], n)
        g2 = GaugeMetricFamily("sw_connected_sites_total", "Connected client sites by status.",
                               labels=["store_slug", "status"])
        for (slug, status), n in sorted(data["sites"].items()):
            g2.add_metric([slug, status], n)
        yield g1
        yield g2


def render_exposition() -> bytes:
    """Prometheus text format of the ``sw_*`` series only (the other warden_* series stay on /metrics)."""
    source = CollectorRegistry()
    from warden.config import settings
    if settings.prometheus_multiproc_dir:
        multiprocess.MultiProcessCollector(source)
    else:
        source = REGISTRY
    names = {
        "sw_ai_feed_requests", "sw_ai_feed_requests_total", "sw_agent_actions", "sw_agent_actions_total",
        "sw_agent_checkout_plans", "sw_agent_checkout_plans_total", "sw_agent_attributed_conversions",
        "sw_agent_attributed_conversions_total", "sw_security_events", "sw_security_events_total",
        "sw_tsdr_lookups", "sw_tsdr_lookups_total", "sw_shop_request_duration_seconds",
    }
    out = CollectorRegistry()
    out.register(_Restricted(source, names))
    out.register(_GaugeCollector())
    return generate_latest(out)


async def internal_metrics(request: Request) -> Response:
    """``GET /internal/metrics``: bearer ``METRICS_SCRAPE_TOKEN`` (401 wrong or none, 503 unset)."""
    status = authorize(request.headers.get("authorization"))
    if status == 401:
        return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    if status == 503:
        return Response(status_code=503)
    body = await asyncio.to_thread(render_exposition)
    return Response(body, media_type=CONTENT_TYPE, headers={"Cache-Control": "no-store"})


class _Restricted:
    def __init__(self, source: Any, names: set[str]) -> None:
        self.source, self.names = source, names

    def collect(self) -> Iterator[Any]:
        for family in self.source.collect():
            if family.name in self.names or family.name + "_total" in self.names:
                yield family
