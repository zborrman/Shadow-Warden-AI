"""
warden/m2m_store/connected_sites.py
───────────────────────────────────
Task 10: a seller connects a client's own web shop, proves they control its domain,
and reads its public product feed so each product can be checked with the Task 09
readiness score.

What this is, and what it is not
* **Read-only and domain-locked.** The platform fetches one feed the seller names on
  a domain whose ownership was proven (a token in ``/.well-known`` or a DNS TXT
  record). It never logs in to a shop, never writes to it, never fetches a page of
  another domain (SP-01 spirit: files and public feeds only, no sessions).
* **No money moves.** "Handoff" only builds a link to the *client's own* product or cart
  page, signed so the link's origin can be audited. Checkout, payment and the
  customer relationship stay on the client's site; this module is not a payment path.
* **Everything fetched is hostile text.** Every request is HTTPS on port 443 to the
  verified host, DNS-resolved addresses are checked against private, loopback,
  link-local, CGNAT, benchmarking and metadata ranges, the connection is pinned to the
  validated address, redirects to another host are refused, and a response is cut off
  at 2 MiB. Titles and descriptions go through the injection screen; an off-domain
  link or an injected payload **quarantines** the source and nothing from that fetch
  is kept.
* **Zero-content logging.** Feed text is never logged; only counts and reason codes.
* The score is the seller's own checklist (see ``agentic_profile``); it is an
  estimate, not a promise that any agent will find or buy anything.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import logging
import re
import secrets
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Literal
from urllib.parse import urljoin, urlparse

from warden import net_guard
from warden.db.ddl_registry import register

from . import agentic_profile as ap
from . import attribution, slack_connect, telemetry
from . import gtin as gtin_mod
from . import security as _security
from . import storefront as sf
from .inventory import _conn as _base_conn
from .inventory import _db_lock
from .models import EXTERNAL_MINOR_DIGITS

log = logging.getLogger("warden.m2m_store.connected_sites")
# httpx logs "HTTP Request: GET <url>" at INFO, and a feed URL may carry a token in its query.
logging.getLogger("httpx").setLevel(logging.WARNING)

CONNECTOR_TYPES = ("MERCHANT_XML", "SHOPIFY_JSON", "SCHEMA_JSONLD")
VERIFICATION_METHODS = ("WELL_KNOWN_FILE", "DNS_TXT")
HANDOFF_MODES = ("PRODUCT_LINK", "SHOPIFY_CART_PERMALINK", "WOOCOMMERCE_QUERY")
STATUSES = ("PENDING_VERIFICATION", "ACTIVE", "QUARANTINED", "PAUSED")

MAX_BYTES = 2 * 1024 * 1024
MAX_HOPS = 3
MAX_ITEMS = 2_000
MAX_SITES_PER_STORE = 10
FETCH_TIMEOUT_S = 8.0
WELL_KNOWN_PATH = "/.well-known/shadow-warden-verify.txt"
DNS_PREFIX = "_shadow-warden-verify."
HANDOFF_TTL = timedelta(minutes=30)

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_connected_sites (
        id                    TEXT PRIMARY KEY,
        tenant_id             TEXT NOT NULL,
        store_id              TEXT NOT NULL,
        domain                TEXT NOT NULL,
        connector_type        TEXT NOT NULL,
        feed_url              TEXT NOT NULL,
        verification_method   TEXT NOT NULL,
        verification_token    TEXT NOT NULL,
        handoff_mode          TEXT NOT NULL,
        sync_interval_minutes INTEGER NOT NULL,
        status                TEXT NOT NULL,
        quarantine_reason     TEXT,
        items_eligible        INTEGER NOT NULL DEFAULT 0,
        imported_sku_count    INTEGER NOT NULL DEFAULT 0,
        ai_ready_sku_count    INTEGER NOT NULL DEFAULT 0,
        last_synced_at        TEXT,
        verified_at           TEXT,
        created_at            TEXT NOT NULL,
        default_currency      TEXT NOT NULL DEFAULT 'USD',
        currency_confirmed    INTEGER NOT NULL DEFAULT 0,
        UNIQUE(store_id, domain)
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_connected_sites_store
        ON m2m_connected_sites(tenant_id, store_id);
    CREATE TABLE IF NOT EXISTS m2m_connected_items (
        site_id     TEXT NOT NULL,
        ext_id      TEXT NOT NULL,
        tenant_id   TEXT NOT NULL,
        store_id    TEXT NOT NULL,
        title       TEXT NOT NULL,
        description TEXT NOT NULL,
        brand       TEXT NOT NULL,
        gtin        TEXT NOT NULL,
        url         TEXT NOT NULL,
        image_url   TEXT NOT NULL,
        cart_ref    TEXT NOT NULL,
        score       INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
        tier        TEXT NOT NULL,
        price_amount TEXT,
        currency    TEXT NOT NULL DEFAULT 'USD',
        in_stock    INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (site_id, ext_id)
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_connected_items_tenant
        ON m2m_connected_items(tenant_id, store_id);
"""
register("m2m_store", "connected_sites", _DDL)

PURGE_SQL = {
    "connected_items": "DELETE FROM m2m_connected_items WHERE tenant_id=?",
    "connected_sites": "DELETE FROM m2m_connected_sites WHERE tenant_id=?",
}


_ADDED_COLUMNS = (
    ("m2m_connected_items", (("price_amount", "TEXT"), ("currency", "TEXT NOT NULL DEFAULT 'USD'"),
                             ("in_stock", "INTEGER NOT NULL DEFAULT 1"))),
    ("m2m_connected_sites", (("default_currency", "TEXT NOT NULL DEFAULT 'USD'"),
                             ("currency_confirmed", "INTEGER NOT NULL DEFAULT 0"))),
)


@contextmanager
def _conn() -> Generator[Any, None, None]:
    """The shared connection, plus the additive Task 12/13 columns on a database that predates them.

    ``ALTER TABLE ADD COLUMN`` is not idempotent, so it cannot sit in the registered DDL; the
    column list is read first and only what is missing is added.
    """
    with _base_conn() as con:
        for table, columns in _ADDED_COLUMNS:
            have = {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
            for name, decl in columns:
                if name in have:
                    continue
                try:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
                except Exception:
                    # Usually another worker added it between the read and the ALTER. A locked or
                    # read-only database lands here too, so look again before calling it harmless.
                    now = {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
                    if name not in now:
                        log.warning("connected sites column %s could not be added", name, exc_info=True)
        yield con


class SiteUnavailableError(Exception):
    """A capability this module needs (DNS lookups, the handoff key) is not available. HTTP 503."""


class QuarantineError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# ── Input rules ───────────────────────────────────────────────────────────────

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def clean_domain(raw: str) -> str:
    """A bare lower-case ASCII hostname with at least one dot: no scheme, port, path or IP."""
    d = (raw or "").strip().lower().rstrip(".")
    if not d or len(d) > 253 or any(c in d for c in "/:@?#\\ \t\r\n%") or not d.isascii():
        raise sf.StoreInvalidError("the domain must be a bare hostname such as shop.example.com")
    labels = d.split(".")
    if len(labels) < 2 or not all(_LABEL.match(x) for x in labels) or labels[-1].isdigit():
        raise sf.StoreInvalidError("the domain must be a public hostname such as shop.example.com")
    if d == "localhost" or d.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        raise sf.StoreInvalidError("the domain must be a public hostname")
    return d


def clean_feed_url(raw: str, domain: str) -> str:
    """https, default port only, the verified host itself, no credentials or fragment."""
    u = (raw or "").strip()
    if len(u) > 500 or any(c in u for c in " \t\r\n\\") or not u.isascii():
        raise sf.StoreInvalidError("the feed address is not a valid https:// URL")
    try:
        p = urlparse(u)
        port = p.port
    except ValueError as exc:
        raise sf.StoreInvalidError("the feed address is not a valid https:// URL") from exc
    if p.scheme != "https" or p.username or p.password or p.fragment or port not in (None, 443):
        raise sf.StoreInvalidError("the feed must be an https:// address on port 443 with no login or fragment")
    if (p.hostname or "").lower() != domain:
        raise sf.StoreInvalidError("the feed must be on the same domain you are connecting")
    return p.geturl()


# ── Outbound fetch ────────────────────────────────────────────────────────────

_TRANSPORT: Any = None          # tests inject an httpx.MockTransport
_VERIFY: Any = True             # tests inject a CA bundle for a local TLS server
_EXTRA_BLOCKED = tuple(ipaddress.ip_network(n) for n in (
    "100.64.0.0/10",    # carrier-grade NAT
    "198.18.0.0/15",    # benchmarking
    "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "169.254.0.0/16", "fc00::/7", "fe80::/10", "64:ff9b::/96",
))


def _assert_public_ip(ip_text: str) -> None:
    ip = ipaddress.ip_address(ip_text)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise net_guard.SSRFError("IPv4-mapped addresses are refused")
    if any(ip in net for net in _EXTRA_BLOCKED) or net_guard._ip_is_blocked(ip):
        raise net_guard.SSRFError("the address is not on the public internet")


def _check_hop(url: str, domain: str) -> None:
    p = urlparse(url)
    try:
        port = p.port
    except ValueError as exc:
        raise sf.StoreInvalidError("the address is not valid") from exc
    if p.scheme != "https" or port not in (None, 443) or p.username or p.password:
        raise sf.StoreInvalidError("only https on port 443 is fetched")
    if (p.hostname or "").lower() != domain:
        raise sf.StoreInvalidError("a redirect to another domain was refused")


def fetch(url: str, domain: str, *, accept: str = "*/*") -> bytes:
    """GET *url* (the verified domain only) and return at most MAX_BYTES of body."""
    import httpx

    for _hop in range(MAX_HOPS + 1):
        _check_hop(url, domain)
        try:
            connect_url, host_header, sni = net_guard.build_pinned_url(url)
            _assert_public_ip(urlparse(connect_url).hostname or "")
        except (net_guard.SSRFError, ValueError) as exc:
            raise sf.StoreInvalidError("the address resolves to a network that is not allowed") from exc
        headers = {"Host": host_header, "Accept": accept, "User-Agent": "ShadowWardenSiteCheck/1.0"}
        try:
            with httpx.Client(timeout=FETCH_TIMEOUT_S, follow_redirects=False,
                              transport=_TRANSPORT, verify=_VERIFY) as client, \
                    client.stream("GET", connect_url, headers=headers,
                                  extensions={"sni_hostname": sni}) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    nxt = resp.headers.get("location", "")
                    if not nxt:
                        raise sf.StoreInvalidError("the site answered with an empty redirect")
                    url = urljoin(url, nxt)
                    continue
                if resp.status_code != 200:
                    raise sf.StoreInvalidError(f"the site answered HTTP {resp.status_code}")
                declared = resp.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > MAX_BYTES:
                    raise sf.StoreInvalidError("the response is larger than 2 MiB")
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise sf.StoreInvalidError("the response is larger than 2 MiB")
                return bytes(body)
        except httpx.HTTPError as exc:
            raise sf.StoreInvalidError("the site could not be reached over https") from exc
    raise sf.StoreInvalidError("too many redirects")


def _dns_txt(name: str) -> list[str]:
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:                       # pragma: no cover - dependency present in the image
        raise SiteUnavailableError("DNS verification is not available on this server") from exc
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    try:
        answers = resolver.resolve(name, "TXT")
    except dns.exception.DNSException:
        return []
    return ["".join(part.decode("utf-8", "replace") for part in rdata.strings) for rdata in answers]


# ── Feed parsing → items ──────────────────────────────────────────────────────

_TAG = re.compile(r"<[^>]*>")
_WS = re.compile(r"\s+")
_SPACE_BEFORE_PUNCT = re.compile(r"\s+([,.;:!?])")


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    text = _WS.sub(" ", html.unescape(_TAG.sub(" ", value))).strip()
    return _SPACE_BEFORE_PUNCT.sub(lambda m: m.group(1), text)[:limit]


BAD_CHARS = (" ", chr(9), chr(10), chr(13), chr(92))


def clean_image_url(raw: str) -> str:
    """A product image may sit on any public HTTPS CDN (cdn.shopify.com and the like).

    Unlike a product or checkout link, an image is never fetched by this module and never
    quarantines a source; it is kept only when it is a plain https address on the default
    port with no credentials, and its host is not an IP literal in a blocked range. A bad
    image is dropped (the product then scores without a photo), not an error.
    """
    if not raw or any(c in raw for c in BAD_CHARS) or not raw.isascii():
        return ""
    try:
        p = urlparse(raw)
        port = p.port
    except ValueError:
        return ""
    host = (p.hostname or "").lower()
    if p.scheme != "https" or not host or p.username or p.password or port not in (None, 443):
        return ""
    try:
        _assert_public_ip(host)
    except net_guard.SSRFError:
        return ""
    except ValueError:
        pass                      # a name, not an IP literal
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return ""
    return raw


MAX_ATTRS = 12


def _attrs(raw: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            key, val = _text(str(k), 60), _text(v if isinstance(v, str) else str(v or ""), 200)
            if key and val and key not in out:
                out[key] = val
            if len(out) >= MAX_ATTRS:
                break
    return out


MAX_PRICE = Decimal("9999999999.99")
_CENT = Decimal("0.01")


def clean_price(amount: Any, currency: Any) -> tuple[str | None, str]:
    """A feed price as ("19.99" | None, "USD"). A price with no known currency is no price.

    The amount is parsed as a decimal (never a float), must be finite and above zero, and is kept
    with two places. A currency the store cannot name is dropped together with the amount: a number
    in an unknown currency would be a claim nobody can check.
    """
    cur = str(currency or "").strip().upper()
    if cur not in EXTERNAL_MINOR_DIGITS:
        return None, "USD"
    raw = str(amount if amount is not None else "").strip()
    if len(raw) > 20:
        return None, cur
    # A comma is a thousands separator only in the US grouping "1,299.50". "19,99" and "1.299,50"
    # are decimal commas: read as US they would be 100x too high or too low, so they are no price.
    if re.fullmatch(r"\d{1,3}(,\d{3})+(\.\d+)?", raw):
        raw = raw.replace(",", "")
    if not re.fullmatch(r"\d+(\.\d+)?", raw):
        return None, cur
    try:
        value = Decimal(raw)
    except InvalidOperation:
        return None, cur
    if not value.is_finite() or value <= 0 or value > MAX_PRICE:
        return None, cur
    value = value.quantize(_CENT, rounding=ROUND_HALF_UP)
    return (str(value) if value > 0 else None), cur


def _stock_flag(raw: Any) -> bool:
    """A missing value counts as in stock; a stated one must be a known in-stock word.

    Pre-order, back-order, sold-out and any word we do not know are not "in stock": a wrong yes
    puts a price on something nobody can buy now.
    """
    word = re.sub(r"[^a-z]", "", str(raw or "").rsplit("/", 1)[-1].lower())
    return word in ("", "instock", "available", "limitedavailability", "onlineonly")


def _item(ext_id: Any, title: Any, description: Any, brand: Any, gtin: Any, url: Any,
          image: Any, cart_ref: Any, attrs: Any = None, *, price: Any = None, currency: Any = None,
          in_stock: bool = True) -> dict[str, Any] | None:
    ext = _text(str(ext_id) if ext_id not in (None, "") else "", 100)
    name = _text(title, 200)
    if not ext or not name:
        return None
    g = ""
    if isinstance(gtin, str | int) and str(gtin).strip():
        try:
            g = gtin_mod.normalize(str(gtin))
        except gtin_mod.GtinError:
            g = ""
    img = clean_image_url(_text(image, 500))
    amount, cur = clean_price(price, currency)
    return {"ext_id": ext, "title": name, "description": _text(description, 2000),
            "brand": _text(brand, 120), "gtin": g, "url": _text(url, 500),
            "image_url": img,
            "cart_ref": _text(str(cart_ref) if cart_ref not in (None, "") else "", 40),
            "attrs": _attrs(attrs), "price_amount": amount, "currency": cur, "in_stock": bool(in_stock)}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


XML_ATTRS = ("color", "material", "size", "pattern", "gender", "age_group", "condition", "product_type", "mpn")


def parse_merchant_xml(data: bytes) -> list[dict[str, Any]]:
    from defusedxml.common import DefusedXmlException
    from defusedxml.ElementTree import ParseError
    from defusedxml.ElementTree import fromstring as safe_fromstring
    try:
        root = safe_fromstring(data, forbid_dtd=True)
    except (DefusedXmlException, ParseError, ValueError) as exc:
        raise sf.StoreInvalidError("the feed is not valid XML (DTDs and entities are refused)") from exc
    out = []
    for node in root.iter():
        if _local(node.tag) not in ("item", "entry"):
            continue
        f = {_local(c.tag): (c.text or "") for c in node}
        link = f.get("link", "") or next((c.get("href", "") for c in node if _local(c.tag) == "link"), "")
        amount, _, cur = f.get("price", "").strip().partition(" ")  # Google format: "19.99 USD"
        it = _item(f.get("id"), f.get("title"), f.get("description") or f.get("summary"),
                   f.get("brand"), f.get("gtin"), link, f.get("image_link"), f.get("id"),
                   {k: f[k] for k in XML_ATTRS if f.get(k)},
                   price=amount, currency=cur, in_stock=_stock_flag(f.get("availability")))
        if it:
            out.append(it)
        if len(out) >= MAX_ITEMS:
            break
    return out


def parse_shopify_json(data: bytes, domain: str, currency: str | None = None) -> list[dict[str, Any]]:
    """``currency`` is the seller-confirmed one. products.json carries no currency, so without it no price is read."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise sf.StoreInvalidError("the feed is not valid JSON") from exc
    products = doc.get("products") if isinstance(doc, dict) else None
    if not isinstance(products, list):
        raise sf.StoreInvalidError('a Shopify feed must look like {"products": [...]}')
    out = []
    for p in products[:MAX_ITEMS]:
        if not isinstance(p, dict):
            continue
        variants = [v for v in (p.get("variants") or []) if isinstance(v, dict)]
        v0 = variants[0] if variants else {}
        images = [i for i in (p.get("images") or []) if isinstance(i, dict)]
        handle = _text(p.get("handle"), 200)
        link = f"https://{domain}/products/{handle}" if handle else ""
        attrs: dict[str, Any] = {"product_type": p.get("product_type")}
        options = p.get("options")
        for opt in (options if isinstance(options, list) else [])[:6]:
            if isinstance(opt, dict) and isinstance(opt.get("values"), list):
                vals = [str(v) for v in opt["values"][:6] if v not in (None, "")]
                if vals and str(opt.get("name", "")).lower() != "title":
                    attrs[str(opt.get("name", ""))] = ", ".join(vals)
        # The price and the stock are those of the variant the cart link adds (the first one).
        price = v0.get("price") if currency else None
        # Stock is the first variant's with or without a currency: the cart link adds that variant.
        in_stock = bool(v0.get("available", True))
        it = _item(p.get("id"), p.get("title"), p.get("body_html"), p.get("vendor"),
                   v0.get("barcode"), link, (images[0].get("src") if images else ""), v0.get("id"), attrs,
                   price=price, currency=currency, in_stock=in_stock)
        if it:
            out.append(it)
    return out


_LD = re.compile(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', re.S | re.I)


def _walk_products(node: Any, found: list[dict]) -> None:
    if isinstance(node, list):
        for n in node:
            _walk_products(n, found)
    elif isinstance(node, dict):
        kind = node.get("@type")
        kinds = kind if isinstance(kind, list) else [kind]
        if "Product" in kinds:
            found.append(node)
        _walk_products(node.get("@graph"), found)
        _walk_products(node.get("itemListElement"), found)
        _walk_products(node.get("item"), found)


def parse_jsonld(data: bytes) -> list[dict[str, Any]]:
    page = data.decode("utf-8", "replace")
    nodes: list[dict] = []
    blocks = _LD.findall(page)
    parsed = 0
    for block in blocks:
        try:
            _walk_products(json.loads(block), nodes)
            parsed += 1
        except ValueError:
            continue
    if parsed == 0:
        # An unreadable page is a failed read, never an empty catalog: the old snapshot is kept.
        raise sf.StoreInvalidError("no readable Schema.org JSON-LD was found on the page")
    # A page may declare its price currency once, in a meta tag, instead of in each offer.
    page_currency = attribution.extract_meta_currency(page)
    out = []
    for n in nodes[:MAX_ITEMS]:
        brand = n.get("brand")
        brand = brand.get("name") if isinstance(brand, dict) else brand
        img = n.get("image")
        img = img[0] if isinstance(img, list) and img else img
        img = img.get("url") if isinstance(img, dict) else img
        gtin = next((n[k] for k in ("gtin", "gtin13", "gtin14", "gtin12", "gtin8") if n.get(k)), "")
        ext = n.get("sku") or n.get("productID") or n.get("url")
        cond = n.get("itemCondition")
        attrs = {k: n.get(k) for k in ("color", "material", "size", "pattern", "category", "model")}
        attrs["condition"] = cond.rsplit("/", 1)[-1] if isinstance(cond, str) else None
        offers = n.get("offers")
        offer = next((o for o in (offers if isinstance(offers, list) else [offers])
                      if isinstance(o, dict)), {})
        it = _item(ext, n.get("name"), n.get("description"), brand, gtin, n.get("url"), img,
                   n.get("sku"), attrs, price=offer.get("price"), currency=offer.get("priceCurrency") or page_currency,
                   in_stock=_stock_flag(offer.get("availability")))
        if it:
            out.append(it)
    return out


def parse_feed(connector: str, data: bytes, domain: str, currency: str | None = None) -> list[dict[str, Any]]:
    if connector == "MERCHANT_XML":
        return parse_merchant_xml(data)
    if connector == "SHOPIFY_JSON":
        return parse_shopify_json(data, domain, currency)
    return parse_jsonld(data)


# ── Screening and scoring ─────────────────────────────────────────────────────

# The shared screen mixes prompt-injection and SQL-keyword patterns. Feed text is never put into SQL
# (every query here is parameterised), and the bare "SELECT " / "UPDATE " pattern fires on ordinary
# shop words ("Select Size", "Update your cart"), so it is left out; instruction, script, template
# and statement-chaining payloads are still refused. Patterns run over the WHOLE text: the shared
# 500-character limit and any windowing would let a payload straddle a boundary.
_FEED_PATTERNS = tuple(p for p in _security._INJECTION_PATTERNS
                       if not p.pattern.startswith("(DROP|DELETE|INSERT|UPDATE|SELECT)"))


def _injected(text: str) -> bool:
    return any(p.search(text) for p in _FEED_PATTERNS)


def screen_items(items: list[dict[str, Any]], domain: str) -> None:
    """Quarantine (raise) on an off-domain link or an injected payload. Never keeps content."""
    for it in items:
        if it["url"]:
            p = urlparse(it["url"])
            if p.scheme != "https" or (p.hostname or "").lower() != domain or p.username or p.password:
                raise QuarantineError("off_domain_link")
        texts = [it["title"], it["description"], it["brand"], *it["attrs"], *it["attrs"].values()]
        if any(_injected(t) for t in texts):
            raise QuarantineError("prompt_injection")


def score_item(it: dict[str, Any]) -> dict[str, Any]:
    """The Task 09 readiness score for one imported product (the shop's own text, one photo if any)."""
    kind: Literal["GTIN", "SKU"] = "GTIN" if it["gtin"] else "SKU"
    value = it["gtin"] or it["ext_id"][:64]
    profile = ap.ProfileIn(brand_name=it["brand"], identifier_type=kind, identifier_value=value,
                           plain_description=it["description"], technical_attributes=it["attrs"])
    return ap.evaluate(it["title"], it["description"], profile, 1 if it["image_url"] else 0)


# ── Persistence ───────────────────────────────────────────────────────────────

def _view(row: Any) -> dict[str, Any]:
    d = dict(row)
    d.pop("tenant_id", None)
    # MERCHANT_XML and JSON-LD name the currency in every price; only a Shopify feed needs the seller.
    d["currency_confirmed"] = bool(d.get("currency_confirmed")) or d.get("connector_type") != "SHOPIFY_JSON"
    return d


def _owned(site_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        row = con.execute("SELECT * FROM m2m_connected_sites WHERE id=? AND store_id=? AND tenant_id=?",
                          (site_id, store_id, tenant_id)).fetchone()
    if row is None:
        raise sf.StoreNotFoundError("connected site")
    return dict(row)


def create_site(store_id: str, tenant_id: str, *, domain: str, connector_type: str, feed_url: str,
                verification_method: str, handoff_mode: str, sync_interval_minutes: int) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    d = clean_domain(domain)
    url = clean_feed_url(feed_url, d)
    sid = uuid.uuid4().hex
    token = "sw-verify-" + secrets.token_urlsafe(24)
    with _db_lock, _conn() as con:
        cur = con.execute(
            "INSERT INTO m2m_connected_sites(id, tenant_id, store_id, domain, connector_type, feed_url,"
            " verification_method, verification_token, handoff_mode, sync_interval_minutes, status,"
            " created_at) SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE"
            " (SELECT COUNT(*) FROM m2m_connected_sites WHERE tenant_id=? AND store_id=?) < ?"
            " AND NOT EXISTS (SELECT 1 FROM m2m_connected_sites WHERE store_id=? AND domain=?)",
            (sid, tenant_id, store_id, d, connector_type, url, verification_method, token, handoff_mode,
             sync_interval_minutes, "PENDING_VERIFICATION", _now(),
             tenant_id, store_id, MAX_SITES_PER_STORE, store_id, d))
        if cur.rowcount != 1:
            exists = con.execute("SELECT 1 FROM m2m_connected_sites WHERE store_id=? AND domain=?",
                                 (store_id, d)).fetchone()
            if exists:
                raise sf.StoreConflictError("this domain is already connected to the store")
            raise sf.StoreConflictError(f"a store can connect at most {MAX_SITES_PER_STORE} sites")
        row = con.execute("SELECT * FROM m2m_connected_sites WHERE id=?", (sid,)).fetchone()
    return _view(row)


def list_sites(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM m2m_connected_sites WHERE tenant_id=? AND store_id=?"
                           " ORDER BY created_at DESC", (tenant_id, store_id)).fetchall()
    return [_view(r) for r in rows]


def get_site(site_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    return _view(_owned(site_id, store_id, tenant_id))


def verify_site(site_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    site = _owned(site_id, store_id, tenant_id)
    if site["verified_at"]:
        return _view(site)
    expected = site["verification_token"]
    if site["verification_method"] == "WELL_KNOWN_FILE":
        body = fetch(f"https://{site['domain']}{WELL_KNOWN_PATH}", site["domain"], accept="text/plain")
        seen = [body.decode("utf-8", "replace").strip()]
    else:
        seen = [v.strip() for v in _dns_txt(DNS_PREFIX + site["domain"])]
    if not any(hmac.compare_digest(s.encode(), expected.encode()) for s in seen):
        raise sf.StoreInvalidError(
            "the verification token was not found; publish it exactly as shown, then try again")
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_connected_sites SET status='ACTIVE', verified_at=? WHERE id=?",
                    (_now(), site_id))
    return get_site(site_id, store_id, tenant_id)


def sync_site(site_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    site = _owned(site_id, store_id, tenant_id)
    if not site["verified_at"] or site["status"] == "PENDING_VERIFICATION":
        raise sf.StoreConflictError("verify the domain before syncing")
    if site["status"] == "PAUSED":
        raise sf.StoreConflictError("the source is paused; resume it first")
    accept = {"MERCHANT_XML": "application/xml,text/xml", "SHOPIFY_JSON": "application/json",
              "SCHEMA_JSONLD": "text/html"}[site["connector_type"]]
    data = fetch(site["feed_url"], site["domain"], accept=accept)
    try:
        confirmed = (site["connector_type"] == "SHOPIFY_JSON" and bool(site.get("currency_confirmed"))
                     and site.get("default_currency") in EXTERNAL_MINOR_DIGITS)
        items = parse_feed(site["connector_type"], data, site["domain"],
                           site["default_currency"] if confirmed else None)
        screen_items(items, site["domain"])
    except QuarantineError as exc:
        with _db_lock, _conn() as con:
            # An owner who paused or removed the source while it was being read keeps that decision.
            # The database decides the transition: two workers may both have read ACTIVE.
            entered = con.execute(
                "UPDATE m2m_connected_sites SET status='QUARANTINED' WHERE id=? AND tenant_id=?"
                " AND status NOT IN ('PAUSED', 'QUARANTINED')", (site_id, tenant_id)).rowcount
            con.execute(
                "UPDATE m2m_connected_sites SET quarantine_reason=?, items_eligible=0"
                " WHERE id=? AND tenant_id=? AND status='QUARANTINED'", (exc.reason, site_id, tenant_id))
        if entered:  # the transition, not every failed re-read
            slack_connect.notify(tenant_id, store_id, "site_quarantine")
        log.warning("connected site quarantined reason=%s", exc.reason)
        telemetry.security_event(telemetry.slug_of_store(store_id), "quarantine_tripped")
        return get_site(site_id, store_id, tenant_id)
    scored = [(it, score_item(it)) for it in items]
    ready = sum(1 for _, r in scored if r["tier"] == "READY")
    with _db_lock, _conn() as con:
        # The fetch above ran outside this transaction. The conditional UPDATE comes first so it takes
        # SQLite's write lock: a pause or delete committed by another worker either landed before it
        # (zero rows match, nothing is written) or waits behind this transaction.
        # The currency the feed was read under must still be the seller's answer: a change made
        # while the fetch was in flight would otherwise be undone by this write.
        cur = con.execute(
            "UPDATE m2m_connected_sites SET status='ACTIVE', quarantine_reason=NULL, items_eligible=1,"
            " imported_sku_count=?, ai_ready_sku_count=?, last_synced_at=?"
            " WHERE id=? AND tenant_id=? AND status!='PAUSED' AND verified_at IS NOT NULL"
            " AND default_currency=? AND currency_confirmed=?",
            (len(scored), ready, _now(), site_id, tenant_id, site["default_currency"],
             1 if site["currency_confirmed"] else 0))
        if cur.rowcount != 1:
            gone = con.execute("SELECT 1 FROM m2m_connected_sites WHERE id=? AND tenant_id=?",
                               (site_id, tenant_id)).fetchone() is None
            if gone:
                raise sf.StoreNotFoundError("connected site")
            raise sf.StoreConflictError(
                "the source was paused or its currency changed while it was being read; nothing was changed")
        con.execute("DELETE FROM m2m_connected_items WHERE site_id=?", (site_id,))
        con.executemany(
            "INSERT OR REPLACE INTO m2m_connected_items(site_id, ext_id, tenant_id, store_id, title,"
            " description, brand, gtin, url, image_url, cart_ref, score, tier, price_amount, currency,"
            " in_stock) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(site_id, it["ext_id"], tenant_id, store_id, it["title"], it["description"], it["brand"],
              it["gtin"], it["url"], it["image_url"], it["cart_ref"], r["readiness_score"], r["tier"],
              it["price_amount"], it["currency"], 1 if it["in_stock"] else 0)
             for it, r in scored])
    log.info("connected site synced items=%d ready=%d", len(scored), ready)
    return get_site(site_id, store_id, tenant_id)


def set_status(site_id: str, store_id: str, tenant_id: str, status: str) -> dict[str, Any]:
    site = _owned(site_id, store_id, tenant_id)
    if status not in ("ACTIVE", "PAUSED"):
        raise sf.StoreInvalidError("status can only be set to ACTIVE or PAUSED")
    if not site["verified_at"]:
        raise sf.StoreConflictError("verify the domain first")
    if site["status"] == "QUARANTINED":
        raise sf.StoreConflictError("a quarantined source clears only after a clean sync")
    with _db_lock, _conn() as con:
        # Pausing or resuming never makes old rows eligible: only a clean sync does that.
        con.execute("UPDATE m2m_connected_sites SET status=?, items_eligible=0 WHERE id=? AND tenant_id=?",
                    (status, site_id, tenant_id))
    return get_site(site_id, store_id, tenant_id)


def set_currency(site_id: str, store_id: str, tenant_id: str, currency: str, confirmed: bool) -> dict[str, Any]:
    """The seller names the currency of a Shopify feed. Prices already read stay unread until a sync.

    Changing or withdrawing the answer drops every stored price of the source (never reinterprets
    them), so a number read under one currency can never be shown under another.
    """
    site = _owned(site_id, store_id, tenant_id)
    if site["connector_type"] != "SHOPIFY_JSON":
        raise sf.StoreConflictError("this source names the currency in its own prices")
    cur = str(currency or "").strip().upper()
    if cur not in EXTERNAL_MINOR_DIGITS:
        raise sf.StoreInvalidError("unsupported currency")
    if site["default_currency"] == cur and bool(site["currency_confirmed"]) == confirmed:
        return get_site(site_id, store_id, tenant_id)  # the same answer again: keep what was read
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_connected_sites SET default_currency=?, currency_confirmed=?, items_eligible=0"
                    " WHERE id=? AND tenant_id=?", (cur, 1 if confirmed else 0, site_id, tenant_id))
        con.execute("UPDATE m2m_connected_items SET price_amount=NULL WHERE site_id=? AND tenant_id=?",
                    (site_id, tenant_id))
    return get_site(site_id, store_id, tenant_id)


def delete_site(site_id: str, store_id: str, tenant_id: str) -> None:
    _owned(site_id, store_id, tenant_id)
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM m2m_connected_items WHERE site_id=? AND tenant_id=?", (site_id, tenant_id))
        con.execute("DELETE FROM m2m_connected_sites WHERE id=? AND tenant_id=?", (site_id, tenant_id))


def list_items(site_id: str, store_id: str, tenant_id: str, *, limit: int = 100,
               offset: int = 0) -> dict[str, Any]:
    site = _owned(site_id, store_id, tenant_id)
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT ext_id, title, brand, gtin, url, score, tier, price_amount, currency, in_stock"
            " FROM m2m_connected_items"
            " WHERE site_id=? AND tenant_id=? ORDER BY ext_id LIMIT ? OFFSET ?",
            (site_id, tenant_id, limit, offset)).fetchall()
        total = con.execute("SELECT COUNT(*) AS n FROM m2m_connected_items WHERE site_id=? AND tenant_id=?",
                            (site_id, tenant_id)).fetchone()["n"]
    eligible = site["status"] == "ACTIVE" and bool(site["verified_at"]) and bool(site["items_eligible"])
    return {"items": [dict(r) | {"publish_eligible": eligible} for r in rows], "total": total,
            "source_status": site["status"]}


def eligible_items(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    """The only reader a future feed or storefront may use: items of ACTIVE, verified sources.

    A source that is QUARANTINED or PAUSED keeps its earlier rows (so the seller can see what
    was imported) but none of them is eligible until a clean sync: resuming a paused source does
    not make them eligible again, only a successful read does.
    """
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT i.site_id, i.ext_id, i.title, i.brand, i.gtin, i.url, i.image_url, i.score, i.tier,"
            " i.price_amount, i.currency, i.in_stock, i.cart_ref, i.description, s.domain, s.handoff_mode"
            " FROM m2m_connected_items i JOIN m2m_connected_sites s ON s.id = i.site_id"
            " WHERE i.tenant_id=? AND i.store_id=? AND s.tenant_id=? AND s.status='ACTIVE'"
            " AND s.verified_at IS NOT NULL AND s.items_eligible=1 ORDER BY i.site_id, i.ext_id",
            (tenant_id, store_id, tenant_id)).fetchall()
    return [dict(r) for r in rows]


def held_back_count(store_id: str, tenant_id: str) -> int:
    """How many retained items are not publishable (a count only; content stays with eligible_items)."""
    with _db_lock, _conn() as con:
        n = con.execute("SELECT COUNT(*) AS n FROM m2m_connected_items WHERE tenant_id=? AND store_id=?",
                        (tenant_id, store_id)).fetchone()["n"]
    return max(0, n - len(eligible_items(store_id, tenant_id)))


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        sites = con.execute("SELECT * FROM m2m_connected_sites WHERE tenant_id=? AND store_id=?",
                            (tenant_id, store_id)).fetchall()
        items = con.execute(
            "SELECT site_id, ext_id, title, description, brand, gtin, url, image_url, cart_ref, score, tier,"
            " price_amount, currency, in_stock FROM m2m_connected_items"
            " WHERE tenant_id=? AND store_id=? ORDER BY site_id, ext_id",
            (tenant_id, store_id)).fetchall()
    # Retained rows of paused and quarantined sources are included: export is not a publication feed.
    # The domain-proof token is left out: it is a credential of ours, not the seller's data.
    return {"connected_sites": [{k: v for k, v in _view(s).items() if k != "verification_token"} for s in sites],
            "connected_items": [dict(i) for i in items]}


# ── Signed handoff ────────────────────────────────────────────────────────────

def _handoff_key() -> bytes:
    from warden.secret_keys import InsecureKeyError, resolve_key
    try:
        return resolve_key("M2M_STORE_HANDOFF_KEY", purpose="m2m_store_handoff")
    except InsecureKeyError as exc:
        raise SiteUnavailableError("handoff links are unavailable: no signing key is configured") from exc


def _sign(site_id: str, ext_id: str, qty: int, expires: str, url: str) -> str:
    msg = f"{site_id}|{ext_id}|{qty}|{expires}|{url}".encode()
    return hmac.new(_handoff_key(), msg, hashlib.sha256).hexdigest()


def build_handoff(site_id: str, store_id: str, tenant_id: str, ext_id: str, qty: int) -> dict[str, Any]:
    """A link to the client's own product or cart page. Nothing is bought here."""
    site = _owned(site_id, store_id, tenant_id)
    if site["status"] != "ACTIVE" or not site["items_eligible"]:
        raise sf.StoreConflictError("the source must be ACTIVE and freshly read (press Read the feed now)")
    if not 1 <= qty <= 99:
        raise sf.StoreInvalidError("quantity must be between 1 and 99")
    with _db_lock, _conn() as con:
        row = con.execute("SELECT url, cart_ref FROM m2m_connected_items WHERE site_id=? AND ext_id=?"
                          " AND tenant_id=?", (site_id, ext_id, tenant_id)).fetchone()
    if row is None:
        raise sf.StoreNotFoundError("imported product")
    mode, domain = site["handoff_mode"], site["domain"]
    ref = row["cart_ref"]
    if mode == "SHOPIFY_CART_PERMALINK":
        if not ref.isdigit():
            raise sf.StoreInvalidError("this product has no numeric variant id for a cart link")
        url = f"https://{domain}/cart/{ref}:{qty}"
    elif mode == "WOOCOMMERCE_QUERY":
        if not ref.isdigit():
            raise sf.StoreInvalidError("this product has no numeric id for a cart link")
        url = f"https://{domain}/?add-to-cart={ref}&quantity={qty}"
    else:
        url = row["url"]
        if not url:
            raise sf.StoreInvalidError("this product has no page link")
    expires = (datetime.now(UTC) + HANDOFF_TTL).isoformat(timespec="seconds")
    return {"url": url, "quantity": qty, "expires_at": expires,
            "signature": _sign(site_id, ext_id, qty, expires, url),
            "note": "The purchase happens on the client's own site. No payment is taken here."}


def verify_handoff(site_id: str, ext_id: str, qty: int, expires_at: str, url: str, signature: str) -> bool:
    try:
        if datetime.fromisoformat(expires_at) < datetime.now(UTC):
            return False
    except ValueError:
        return False
    return hmac.compare_digest(_sign(site_id, ext_id, qty, expires_at, url), signature)
