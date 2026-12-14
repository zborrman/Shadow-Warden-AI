"""
warden/m2m_store/providers_3pl.py
─────────────────────────────────
HTTP calls to the seller's own 3PL (Task 20): ShipBob, Quiqup, or the seller's
own warehouse system. No SDK.

ShipBob and Quiqup hosts are constants. A custom endpoint is the seller's URL,
so it goes through the same address-pinned connection as a connected site:
https on 443, a public address only, no redirects.

Response bodies and credentials are never logged; a log line has a status code.
Request shapes follow the providers' published docs (read 2026-12-14). None of
this has been run against a real account.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from warden import net_guard

from . import connected_sites as csites

log = logging.getLogger("warden.m2m_store.3pl")

TIMEOUT_S = 10.0  # per network operation
DEADLINE_S = 15.0  # a whole answer
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_PAGES = 20
SHIPBOB_HOSTS = {False: "https://api.shipbob.com/2026-07", True: "https://sandbox-api.shipbob.com/2026-07"}
QUIQUP_HOSTS = {False: "https://platform-api.quiqup.com", True: "https://platform-api.staging.quiqup.com"}
QUIQUP_CANCELLABLE = ("pending", "problematic", "wms_on_hold")
_TRANSPORT: httpx.BaseTransport | None = None  # tests replace it


class ProviderError(Exception):
    """``transient`` means the same call may work later; ``code`` is safe to show the seller."""

    def __init__(self, code: str, *, transient: bool = False):
        super().__init__(code)
        self.code = code
        self.transient = transient


def clean_endpoint(raw: str) -> str:
    """The seller's custom 3PL base URL: https, port 443, a public host, no query."""
    url = (raw or "").strip().rstrip("/")
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError as exc:
        raise ProviderError("endpoint_invalid") from exc
    if (not url.isascii() or len(url) > 300 or p.scheme != "https" or port not in (None, 443)
            or p.username or p.password or p.query or p.fragment or not p.hostname or "\\" in url):
        raise ProviderError("endpoint_invalid")
    try:
        connect, _host, _sni = net_guard.build_pinned_url(url)
        csites._assert_public_ip(urlsplit(connect).hostname or "")
    except (net_guard.SSRFError, ValueError) as exc:
        raise ProviderError("endpoint_not_public") from exc
    return url


def _call(method: str, url: str, *, headers: dict[str, str], body: bytes | None = None,
          pin: bool = False) -> Any:
    """One request, no redirects. Returns the decoded JSON body ({} when empty)."""
    extensions: dict[str, Any] = {}
    if pin:
        try:
            connect, host, sni = net_guard.build_pinned_url(url)
            csites._assert_public_ip(urlsplit(connect).hostname or "")
        except (net_guard.SSRFError, ValueError) as exc:
            raise ProviderError("endpoint_not_public") from exc
        url, headers, extensions = connect, headers | {"Host": host}, {"sni_hostname": sni}
    started = time.monotonic()
    try:
        with httpx.Client(timeout=TIMEOUT_S, follow_redirects=False, transport=_TRANSPORT) as client, \
                client.stream(method, url, headers=headers, content=body, extensions=extensions) as res:
            raw = bytearray()
            for chunk in res.iter_bytes():
                raw += chunk
                if time.monotonic() - started > DEADLINE_S:
                    raise ProviderError("provider_unreachable", transient=True)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ProviderError("response_too_large")
            status = res.status_code
    except httpx.HTTPError as exc:
        log.warning("3pl call failed: %s", type(exc).__name__)
        raise ProviderError("provider_unreachable", transient=True) from exc
    if status == 429 or status >= 500:
        log.warning("3pl provider answered %s", status)
        raise ProviderError("provider_unavailable", transient=True)
    if status >= 300:
        log.warning("3pl provider answered %s", status)
        if status < 400:  # the request was sent and may have been taken
            raise ProviderError("provider_redirect")
        raise ProviderError("provider_auth" if status in (401, 403) else "provider_rejected")
    if not raw:
        return {}
    try:
        return json.loads(bytes(raw))
    except ValueError as exc:
        raise ProviderError("provider_bad_response", transient=True) from exc


def _json(data: Any) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode()


def _count(value: Any) -> int:
    return value if type(value) is int and 0 <= value <= 10_000_000 else 0


def _rows(res: Any, key: str) -> list[dict[str, Any]]:
    rows = res.get(key) if isinstance(res, dict) else None
    if not isinstance(rows, list):
        raise ProviderError("provider_bad_response")
    return [r for r in rows if isinstance(r, dict)]


# ── ShipBob ───────────────────────────────────────────────────────────────────

class ShipBob:
    def __init__(self, creds: dict[str, str], *, sandbox: bool, location_id: int | None = None,
                 origin: dict[str, str] | None = None):
        self.location = location_id
        self.base = SHIPBOB_HOSTS[bool(sandbox)]
        self.headers = {"Authorization": f"Bearer {creds['access_token']}", "Content-Type": "application/json"}
        self.channel = creds["channel_id"]

    def _req(self, method: str, path: str, payload: Any = None, *, channel: bool = False) -> Any:
        headers = self.headers | ({"shipbob_channel_id": self.channel} if channel else {})
        return _call(method, self.base + path, headers=headers,
                     body=None if payload is None else _json(payload))

    def find_order(self, ref: str) -> str:
        """ShipBob has no idempotency key, so a retry looks for its own reference first."""
        rows = self._req("GET", f"/order?ReferenceIds={quote(ref)}")
        rows = rows if isinstance(rows, list) else (rows.get("items") or [])
        for r in rows:
            if isinstance(r, dict) and r.get("reference_id") == ref and r.get("id") is not None:
                return str(r["id"])
        return ""

    def create_order(self, ref: str, lines: list[dict[str, Any]], address: dict[str, str],
                     *, service_level: str, duty_regime: str) -> str:
        if not self.location:
            raise ProviderError("location_required")
        found = self.find_order(ref)
        if found:
            return found
        addr = {"address1": address["address1"], "city": address["city"], "country": address["country"]}
        for src, dst in (("address2", "address2"), ("state", "state"), ("postal_code", "zip_code")):
            if address.get(src):
                addr[dst] = address[src]
        recipient: dict[str, Any] = {"name": address["name"], "address": addr}
        if address.get("phone"):
            recipient["phone_number"] = address["phone"]
        res = self._req("POST", "/order", {
            "type": "DTC", "reference_id": ref, "shipping_method": service_level or "Standard",
            "recipient": recipient,
            "location_id": self.location,
            "products": [{"reference_id": x["sku"], "name": x["title"], "quantity": x["qty"]} for x in lines],
        }, channel=True)
        if not isinstance(res, dict) or res.get("id") is None:
            raise ProviderError("provider_bad_response", transient=True)
        return str(res["id"])

    def cancel(self, external_id: str, address: dict[str, str] | None) -> None:
        res = self._req("POST", f"/order/{quote(external_id, safe='')}:cancel", channel=True)
        results = res.get("canceled_shipment_results") if isinstance(res, dict) else None
        if any(isinstance(r, dict) and r.get("is_success") is False for r in results or []):
            raise ProviderError("cancel_failed")

    def push_product(self, item: dict[str, Any]) -> bool:
        variant: dict[str, Any] = {"name": item["title"], "sku": item["sku"]}
        if item.get("gtin"):
            variant["gtin"] = item["gtin"]
        customs = {k: v for k, v in (("hs_tariff_code", item.get("hs_code")),
                                     ("country_code_of_origin", item.get("country_of_origin"))) if v}
        if customs:
            variant["customs"] = customs
        self._req("POST", "/product", {"name": item["title"], "variants": [variant]}, channel=True)
        return True

    def _at_location(self, inventory_id: Any) -> int:
        res = self._req("GET", f"/inventory-level/{quote(str(inventory_id), safe='')}/locations")
        rows = res if isinstance(res, list) else [res]
        for row in rows:
            for loc in (row.get("locations") or [] if isinstance(row, dict) else []):
                if isinstance(loc, dict) and loc.get("location_id") == self.location:
                    return _count(loc.get("fulfillable_quantity"))
        return 0

    def pull_inventory(self, skus: set[str]) -> dict[str, int]:
        if not self.location:  # the account-wide total is never a warehouse's stock
            raise ProviderError("location_required")
        out: dict[str, int] = {}
        url = self.base + "/inventory-level?PageSize=250"
        for _ in range(MAX_PAGES):
            page = _call("GET", url, headers=self.headers)
            for r in _rows(page, "items"):
                sku = str(r.get("sku") or "")
                if sku in skus:
                    out[sku] = self._at_location(r.get("inventory_id"))
            nxt = str(page.get("next") or "")
            if not nxt:
                break
            if nxt.startswith("/"):
                nxt = self.base.split("/2026-07")[0] + nxt
            if urlsplit(nxt).netloc != urlsplit(self.base).netloc or not nxt.startswith("https://"):
                raise ProviderError("provider_bad_response")  # the token stays on ShipBob's host
            url = nxt
        return out


# ── Quiqup (Fulfilment API) ───────────────────────────────────────────────────

class Quiqup:
    def __init__(self, creds: dict[str, str], *, sandbox: bool, location_id: int | None = None,
                 origin: dict[str, str] | None = None):
        self.origin = origin
        self.base = QUIQUP_HOSTS[bool(sandbox)] + "/api/fulfilment"
        self.headers = {"Authorization": f"Bearer {creds['access_token']}", "Content-Type": "application/json"}

    def _req(self, method: str, path: str, payload: Any = None) -> Any:
        return _call(method, self.base + path, headers=self.headers,
                     body=None if payload is None else _json(payload))

    @staticmethod
    def _address(address: dict[str, str]) -> dict[str, str]:
        out = {"first_name": address["name"][:50], "name": address["name"],
               "address1": address["address1"][:255], "city": address["city"][:50],
               "country_code": address["country"], "phone": address.get("phone", "").replace(" ", "")}
        # Quiqup requires an email for partner_export.
        for src, dst in (("address2", "address2"), ("state", "state"), ("postal_code", "postcode"),
                         ("email", "email")):
            if address.get(src):
                out[dst] = address[src]
        return out

    def create_order(self, ref: str, lines: list[dict[str, Any]], address: dict[str, str],
                     *, service_level: str, duty_regime: str) -> str:
        if not address.get("phone"):
            raise ProviderError("phone_required")
        if not self.origin:
            raise ProviderError("origin_required")
        res = self._req("POST", "/orders", {
            "uuid": ref, "partner_order_id": ref, "payment_mode": "pre_paid",
            "service_kind": service_level or "partner_next_day",
            "products": [{"sku": x["sku"], "quantity": x["qty"]} for x in lines],
            "shipping_address": self._address(address),
            "origin_address": self.origin | {"first_name": self.origin["name"]},
            "currency": "SAR" if address["country"] == "SA" else "AED",  # nothing is collected: pre_paid
        })
        order = res.get("order", res) if isinstance(res, dict) else {}
        if order.get("id") is None:
            raise ProviderError("provider_bad_response", transient=True)
        return str(order["id"])

    def cancel(self, external_id: str, address: dict[str, str] | None) -> None:
        """No cancel endpoint: a status PATCH, refused once the warehouse started picking."""
        path = f"/orders/{quote(external_id, safe='')}"
        res = self._req("GET", path)
        order = res.get("order", res) if isinstance(res, dict) else {}
        if order.get("status") not in QUIQUP_CANCELLABLE:
            raise ProviderError("cancel_locked")
        if address is None:
            raise ProviderError("address_unavailable")
        # Quiqup rejects an update without a complete billing address.
        self._req("PATCH", path, {"status": "cancelled", "billing_address": self._address(address)})

    def push_product(self, item: dict[str, Any]) -> bool:
        if item.get("price") is None or len(item["sku"]) < 3:
            return False  # Quiqup needs an AED or SAR selling price and a SKU of 3+ characters
        body: dict[str, Any] = {"sku": item["sku"], "name": item["title"][:255],
                                "selling_price": item["price"], "currency": item["currency"]}
        for src, dst in (("gtin", "barcode"), ("hs_code", "harmonized_system_code"),
                         ("country_of_origin", "country_code_of_origin")):
            if item.get(src):
                body[dst] = item[src]
        self._req("POST", "/products", body)
        return True

    def pull_inventory(self, skus: set[str]) -> dict[str, int]:
        out: dict[str, int] = {}
        for page in range(1, MAX_PAGES + 1):
            res = self._req("GET", f"/inventory?limit=100&page={page}")
            rows = res if isinstance(res, list) else _rows(res, "items" if "items" in res else "data") \
                if isinstance(res, dict) else _rows(res, "items")
            for r in rows:
                if isinstance(r, dict) and r.get("sku"):
                    out[str(r["sku"])] = _count(r.get("available"))  # never "total"
            if len(rows) < 100:
                break
        return out


# ── The seller's own system ───────────────────────────────────────────────────

class Custom3PL:
    """Signed JSON: the same HMAC scheme the system uses to call us back."""

    def __init__(self, creds: dict[str, str], *, sandbox: bool, location_id: int | None = None,
                 origin: dict[str, str] | None = None):
        self.base = creds["endpoint"]
        self.secret = creds["signing_secret"].encode()

    def _req(self, method: str, path: str, payload: Any = None) -> Any:
        body = b"" if payload is None else _json(payload)
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "X-3PL-Timestamp": ts,
                   "X-3PL-Event-Id": uuid.uuid4().hex,
                   "X-3PL-Signature": hmac.new(self.secret, f"{ts}.".encode() + body,
                                               hashlib.sha256).hexdigest()}
        return _call(method, self.base + path, headers=headers, body=body or None, pin=True)

    def create_order(self, ref: str, lines: list[dict[str, Any]], address: dict[str, str],
                     *, service_level: str, duty_regime: str) -> str:
        res = self._req("POST", "/orders", {
            "order_reference": ref, "service_level": service_level, "duty_regime": duty_regime,
            "items": [{"sku": x["sku"], "name": x["title"], "quantity": x["qty"]} for x in lines],
            "shipping_address": address})
        if not isinstance(res, dict) or not res.get("order_id"):
            raise ProviderError("provider_bad_response", transient=True)
        return str(res["order_id"])[:100]

    def cancel(self, external_id: str, address: dict[str, str] | None) -> None:
        self._req("POST", f"/orders/{quote(external_id, safe='')}/cancel")

    def push_product(self, item: dict[str, Any]) -> bool:
        self._req("POST", "/products", {k: v for k, v in item.items() if k != "price" and v})
        return True

    def pull_inventory(self, skus: set[str]) -> dict[str, int]:
        return {str(r["sku"]): _count(r.get("available"))
                for r in _rows(self._req("GET", "/inventory"), "items") if r.get("sku")}


ADAPTERS = {"shipbob": ShipBob, "quiqup": Quiqup, "custom_3pl": Custom3PL}


def adapter(provider: str, creds: dict[str, str], *, sandbox: bool, location_id: int | None = None,
            origin: dict[str, str] | None = None) -> Any:
    return ADAPTERS[provider](creds, sandbox=sandbox, location_id=location_id, origin=origin)
