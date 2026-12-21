"""Task 13: the embeddable widget, Shopify currency confirmation, signed-handoff attribution."""
# ruff: noqa: F811, F401
from __future__ import annotations

import hashlib
import hmac
import json
import time

import httpx
import pytest

from warden import net_guard
from warden.m2m_store import attribution, widget
from warden.m2m_store import connected_sites as cs
from warden.m2m_store.inventory import _conn, _db_lock

from .test_ai_feeds import _enable, _get, _product, _site, _store
from .test_sales_agent import (
    API,
    KEY,
    SESSION,
    _chat,
    _ext_item,
    _plan,
    client,
    fresh,
)

DOMAIN = "shop.client-brand.com"
IP = "93.184.216.34"


def _hex_site(sid, name="a", **kw):
    """A site whose id is the 32 hex characters the widget expects (the shared helper's is not)."""
    old = _site(sid, **kw)
    new = hashlib.sha256(name.encode()).hexdigest()[:32]
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_connected_sites SET id=? WHERE id=?", (new, old))
    return new


def _cfg(client, source, origin=None, slug="shop-a", **extra):
    headers = {"Origin": origin} if origin else {}
    headers |= extra
    return client.get(f"{API}/storefront/{slug}/widget/config.json", params={"source_id": source}, headers=headers)


# 1 ── gate ────────────────────────────────────────────────────────────────────

def test_config_is_open_only_for_an_active_source_of_an_open_store(client):
    sid = _store(client)
    _product(client, sid)
    src = _hex_site(sid, "a")
    assert _cfg(client, src).status_code == 404                     # feeds not switched on
    _enable(client, sid)
    r = _cfg(client, src)
    assert r.status_code == 200
    body = r.json()
    assert body["domain"] == DOMAIN and body["source_id"] == src and body["theme"] == "auto"
    assert body["endpoints"]["chat"] == "/s/shop-a/agent/chat" and body["endpoints"]["mcp"] == "/s/shop-a/mcp"
    client.patch(f"{API}/stores/{sid}", json={"active": False})     # hidden from buyers
    assert _cfg(client, src).status_code == 404
    client.patch(f"{API}/stores/{sid}", json={"active": True})
    assert _cfg(client, src).status_code == 200
    assert _cfg(client, "nope").status_code == 404
    assert _cfg(client, "0" * 32).status_code == 404                # no such source
    assert _cfg(client, src, slug="unknown").status_code == 404


@pytest.mark.parametrize("status", ["PENDING_VERIFICATION", "PAUSED", "QUARANTINED"])
def test_a_source_that_is_not_active_has_no_widget(client, status):
    sid = _store(client)
    _enable(client, sid)
    src = _hex_site(sid, status, status=status, domain=f"{status.lower()}.client-brand.com")
    assert _cfg(client, src).status_code == 404


def test_another_stores_source_is_a_404(client, monkeypatch):
    from warden.m2m_store import plans
    monkeypatch.setattr(plans, "DEFAULT_PLAN", "store_business")   # two stores (the mirror runs without the conftest)
    a, b = _store(client), _store(client, "shop-b")
    _enable(client, a)
    _enable(client, b)
    src_b = _hex_site(b, "b")
    assert _cfg(client, src_b, slug="shop-a").status_code == 404
    assert _cfg(client, src_b, slug="shop-b").status_code == 200


def test_origin_must_be_the_sources_domain(client):
    sid = _store(client)
    _enable(client, sid)
    src = _hex_site(sid, "a")
    for ok in (f"https://{DOMAIN}", f"https://www.{DOMAIN}", None):
        assert _cfg(client, src, ok).status_code == 200, ok
    for bad in ("https://evil.example", f"https://{DOMAIN}.evil.example", f"https://x.{DOMAIN}", "null"):
        r = _cfg(client, src, bad)
        assert r.status_code == 404 and DOMAIN not in r.text, bad
    assert _cfg(client, src, Referer=f"https://{DOMAIN}/page").status_code == 200
    assert _cfg(client, src, Referer="https://evil.example/page").status_code == 404
    good = _cfg(client, src, f"https://{DOMAIN}")
    assert good.headers["access-control-allow-origin"] == f"https://{DOMAIN}"


def test_widget_chat_is_scoped_to_its_source_and_origin(client):
    sid = _store(client)
    _product(client, sid, name="Paint")
    _enable(client, sid)
    src = _hex_site(sid, "a")
    other = _hex_site(sid, "b", domain="other.client-brand.com")
    _ext_item(src, sid, ext="1", title="Client lamp")
    _ext_item(other, sid, ext="2", title="Other lamp", url="https://other.client-brand.com/p/2")
    ok = client.post(
        f"{API}/storefront/shop-a/agent/chat", headers={"Origin": f"https://{DOMAIN}"},
        json={"session_id": SESSION, "message": "lamp", "source_id": src})
    assert ok.status_code == 200
    titles = [h["title"] for h in ok.json()["recommended_items"]]
    assert titles == ["Client lamp"]                                 # not the other source, not native Paint
    assert ok.headers["access-control-allow-origin"] == f"https://{DOMAIN}"
    bad = client.post(f"{API}/storefront/shop-a/agent/chat", headers={"Origin": "https://evil.example"},
                      json={"session_id": SESSION, "message": "lamp", "source_id": src})
    assert bad.status_code == 404
    bogus = client.post(f"{API}/storefront/shop-a/agent/chat",
                        json={"session_id": SESSION, "message": "lamp", "source_id": "f" * 32})
    assert bogus.status_code == 404
    assert client.post(f"{API}/storefront/shop-a/agent/chat",
                       json={"session_id": SESSION, "message": "lamp", "source_id": "zz"}).status_code == 422


def test_widget_checkout_and_mcp_are_gated_by_source_and_origin(client):
    sid = _store(client)
    _enable(client, sid)
    src = _hex_site(sid, "a")
    other = _hex_site(sid, "b", domain="other.client-brand.com")
    _ext_item(src, sid, ext="1")
    _ext_item(other, sid, ext="2", url="https://other.client-brand.com/p/2")
    good = {"Origin": f"https://{DOMAIN}"}
    plan = client.post(f"{API}/storefront/shop-a/agent/checkout-plan", headers=good,
                       json={"session_id": SESSION, "source_id": src, "items": [{"product_id": f"{src}:1", "quantity": 1}]})
    assert plan.status_code == 200 and plan.json()["action_type"] == "CLIENT_CART_HANDOFF"
    assert plan.headers["access-control-allow-origin"] == f"https://{DOMAIN}"
    cross = client.post(f"{API}/storefront/shop-a/agent/checkout-plan", headers=good,
                        json={"session_id": SESSION, "source_id": src, "items": [{"product_id": f"{other}:2", "quantity": 1}]})
    assert cross.status_code == 422                                  # another source's product
    evil = client.post(f"{API}/storefront/shop-a/agent/checkout-plan", headers={"Origin": "https://evil.example"},
                       json={"session_id": SESSION, "source_id": src, "items": [{"product_id": f"{src}:1", "quantity": 1}]})
    assert evil.status_code == 404
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert client.post(f"{API}/storefront/shop-a/mcp?source_id={src}", json=rpc, headers=good
                       ).headers["access-control-allow-origin"] == f"https://{DOMAIN}"
    assert client.post(f"{API}/storefront/shop-a/mcp?source_id={src}", json=rpc,
                       headers={"Origin": "https://evil.example"}).status_code == 404
    assert client.post(f"{API}/storefront/shop-a/mcp?source_id=zz", json=rpc).status_code == 422
    assert "access-control-allow-origin" not in client.post(f"{API}/storefront/shop-a/mcp", json=rpc, headers=good).headers


def test_widget_endpoints_are_60_per_minute_per_caller_and_store(client):
    sid = _store(client)
    _enable(client, sid)
    for _ in range(60):
        assert client.get(f"{API}/storefront/shop-a/widget.js").status_code == 200
    r = client.get(f"{API}/storefront/shop-a/widget.js")
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1


# 2 ── Shopify currency ────────────────────────────────────────────────────────

SHOP = json.dumps({"products": [
    {"id": 5, "title": "Mug", "handle": "mug", "body_html": "<p>A mug</p>", "vendor": "Acme",
     "variants": [{"id": 9001, "price": "29.00", "available": True, "barcode": ""}],
     "images": [{"src": f"https://{DOMAIN}/i/mug.jpg"}]},
    {"id": 6, "title": "Bowl", "handle": "bowl", "vendor": "Acme",
     "variants": [{"id": 9002, "price": "1,5", "available": True}]}]}).encode()


@pytest.fixture
def net(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, content=SHOP)

    monkeypatch.setattr(cs, "_TRANSPORT", httpx.MockTransport(handler))
    monkeypatch.setattr(net_guard, "_resolve_all", lambda host: [IP])
    return seen


def _prices(site):
    with _db_lock, _conn() as con:
        return {r["ext_id"]: (r["price_amount"], r["currency"]) for r in
                con.execute("SELECT ext_id, price_amount, currency FROM m2m_connected_items WHERE site_id=?",
                            (site,)).fetchall()}


def test_shopify_prices_wait_for_the_sellers_currency(client, net):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    site = _hex_site(sid, "shop")
    base = f"{API}/stores/{sid}/connected-sites/{site}"
    assert client.get(f"{API}/stores/{sid}/connected-sites").json()[0]["currency_confirmed"] is False
    assert client.post(f"{base}/sync").status_code == 200
    assert _prices(site)["5"][0] is None                             # a currency is never guessed
    feed = _get(client, "shop-a", "openai-products").json()["items"]
    assert not any(i.get("price") for i in feed if i["title"] == "Mug")

    r = client.patch(base, json={"default_currency": "ILS", "currency_confirmed": True})
    assert r.status_code == 200 and r.json()["default_currency"] == "ILS" and r.json()["currency_confirmed"] is True
    assert client.post(f"{base}/sync").status_code == 200
    assert _prices(site)["5"] == ("29.00", "ILS")
    assert _prices(site)["6"][0] is None                             # "1,5" is a decimal comma, not a price
    with _db_lock, _conn() as con:                                   # readiness scoring is not under test here
        con.execute("UPDATE m2m_connected_items SET score=90, tier='READY' WHERE site_id=?", (site,))
    mug = next(i for i in _get(client, "shop-a", "openai-products").json()["items"] if i["title"] == "Mug")
    assert mug["price"] == "29.00 ILS"
    ucp = _get(client, "shop-a", "ucp-catalog").text
    assert "29.00" in ucp and "ILS" in ucp

    plan = _plan(client, [{"product_id": f"{site}:5", "quantity": 2}])
    assert plan.status_code == 200, plan.text
    p = plan.json()
    assert p["action_type"] == "CLIENT_CART_HANDOFF" and p["currency"] == "ILS" and p["subtotal_amount"] == 58.0
    assert "sw_handoff=" in p["handoff_urls"][0]["handoff_url"]


def test_changing_or_withdrawing_the_currency_drops_stored_prices(client, net):
    sid = _store(client)
    _enable(client, sid)
    site = _hex_site(sid, "shop")
    base = f"{API}/stores/{sid}/connected-sites/{site}"
    client.patch(base, json={"default_currency": "EUR", "currency_confirmed": True})
    client.post(f"{base}/sync")
    assert _prices(site)["5"] == ("29.00", "EUR")
    client.patch(base, json={"default_currency": "USD", "currency_confirmed": True})
    assert _prices(site)["5"][0] is None                             # not reread as dollars
    client.post(f"{base}/sync")
    assert _prices(site)["5"] == ("29.00", "USD")
    client.patch(base, json={"default_currency": "USD", "currency_confirmed": False})
    client.post(f"{base}/sync")
    assert _prices(site)["5"][0] is None


def test_currency_patch_validation(client):
    sid = _store(client)
    site = _hex_site(sid, "shop")
    base = f"{API}/stores/{sid}/connected-sites/{site}"
    assert client.patch(base, json={"currency_confirmed": True}).status_code == 422
    assert client.patch(base, json={"default_currency": "usd", "currency_confirmed": True}).status_code == 422
    assert client.patch(base, json={"default_currency": "XXX", "currency_confirmed": True}).status_code == 422
    assert client.patch(base, json={"status": "PAUSED", "default_currency": "USD",
                                    "currency_confirmed": True}).status_code == 422
    assert client.patch(base, json={}).status_code == 422
    assert client.patch(base, json={"default_currency": "ILS", "currency_confirmed": True,
                                    "price": 1}).status_code == 422
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_connected_sites SET connector_type='MERCHANT_XML' WHERE id=?", (site,))
    r = client.patch(base, json={"default_currency": "ILS", "currency_confirmed": True})
    assert r.status_code == 409
    assert client.get(f"{API}/stores/{sid}/connected-sites").json()[0]["currency_confirmed"] is True


def test_a_meta_tag_currency_fills_a_json_ld_offer_without_one():
    page = ('<html><head><meta property="product:price:currency" content="ils">'
            '<script type="application/ld+json">{"@type":"Product","name":"Mug","sku":"1",'
            '"url":"https://shop.client-brand.com/p/1","offers":{"price":"12.50"}}</script></head></html>')
    assert attribution.extract_meta_currency(page) == "ILS"
    assert attribution.extract_meta_currency("<html></html>") is None
    item = cs.parse_jsonld(page.encode())[0]
    assert item["price_amount"] == "12.50" and item["currency"] == "ILS"


# 3 ── widget script ───────────────────────────────────────────────────────────

def test_widget_js_is_small_closed_shadow_dom_without_innerhtml(client):
    sid = _store(client)
    _enable(client, sid)
    r = client.get(f"{API}/storefront/shop-a/widget.js")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/javascript; charset=utf-8"
    assert r.headers["cache-control"] == "public, max-age=300" and r.headers["x-content-type-options"] == "nosniff"
    js = r.text
    assert len(js.encode()) < 12 * 1024
    assert "attachShadow({mode:'closed'})" in js
    assert "navigator.modelContext" in js and "provideContext" in js
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert banned not in js
    for name in ("search_site_catalog", "compare_site_products", "prepare_site_cart_handoff"):
        assert name in js
    assert "prefers-color-scheme:dark" in js and "data-source-id" not in js.replace("dataset.sourceId", "")
    assert 'const SLUG="shop-a"' in js
    assert client.get(f"{API}/storefront/nope/widget.js").status_code == 404


def test_widget_js_is_404_while_the_store_is_closed(client):
    sid = _store(client)
    assert client.get(f"{API}/storefront/shop-a/widget.js").status_code == 404
    _enable(client, sid)
    client.patch(f"{API}/stores/{sid}", json={"active": False})
    assert client.get(f"{API}/storefront/shop-a/widget.js").status_code == 404


# 4 ── attribution ─────────────────────────────────────────────────────────────

def _token(store_id, ext="1", qty=1, ts=None, session=SESSION, key=KEY):
    ts = int(time.time()) if ts is None else ts
    sig = hmac.new(key, f"{store_id}:{session}:{ext}:{qty}:{ts}".encode(), hashlib.sha256).hexdigest()[:32]
    return f"{ts}.{sig}"


def _confirm(client, token, **over):
    body = {"sw_handoff": token, "session_id": SESSION, "external_id": "1", "quantity": 1,
            "order_total": 19.99, "currency": "USD"}
    return client.post(f"{API}/storefront/shop-a/agent/attribution/confirm", json=body | over)


def _attr_setup(client):
    sid = _store(client)
    _enable(client, sid)
    src = _hex_site(sid, "a")
    _ext_item(src, sid, ext="1")
    return sid, src


def test_a_signed_handoff_counts_once_and_a_replay_does_not(client):
    sid, src = _attr_setup(client)
    tok = _token(sid)
    first = _confirm(client, tok)
    assert first.status_code == 200 and first.json() == {"recorded": True, "already_recorded": False}
    again = _confirm(client, tok)
    assert again.status_code == 200 and again.json()["already_recorded"] is True and again.json()["recorded"] is False
    s = client.get(f"{API}/stores/{sid}/agent-sales/summary").json()
    assert s["attributed_orders_24h"] == 1
    assert s["attributed_revenue_by_currency"] == {"USD": "19.99"} and s["reported_by_client"] is True
    _confirm(client, _token(sid, ts=int(time.time()) - 5), order_total=10, currency="EUR")
    s = client.get(f"{API}/stores/{sid}/agent-sales/summary").json()
    assert s["attributed_orders_24h"] == 2 and s["attributed_revenue_by_currency"]["EUR"] == "10.00"
    assert attribution.summary(sid, "tenant-a", src)["attributed_orders_24h"] == 2
    assert attribution.summary(sid, "tenant-a", "f" * 32)["attributed_orders_24h"] == 0


def test_the_live_series_covers_24_hours_of_this_store_only(client):
    sid, _ = _attr_setup(client)
    _confirm(client, _token(sid))
    s = client.get(f"{API}/stores/{sid}/agent-sales/summary").json()
    hours = [h["hour_start_unix"] for h in s["hourly"]]
    assert len(hours) == 25 and hours == sorted(hours) and hours[-1] - hours[0] == 24 * 3600
    assert sum(h["conversions"] for h in s["hourly"]) == 1
    assert s["order_requests_24h"] == 0 and s["orders_waiting"] == 0
    assert client.get(f"{API}/stores/{sid}/agent-sales/summary",
                      headers={"X-Test-Tenant": "tenant-b"}).status_code == 404


def test_tampered_expired_future_and_malformed_tokens_are_422(client):
    sid, _ = _attr_setup(client)
    now = int(time.time())
    good = _token(sid)
    ts, sig = good.split(".")
    flipped = ts + "." + ("0" if sig[0] != "0" else "1") + sig[1:]
    cases = {
        "tampered": flipped,
        "other key": _token(sid, key=b"z" * 32),
        "other store": _token("somebody-elses-store"),
        "expired": _token(sid, ts=now - 8 * 86400),
        "future": _token(sid, ts=now + 301 + 60),
        "malformed": "garbage",
        "no signature": f"{now}.",
    }
    for name, tok in cases.items():
        r = _confirm(client, tok)
        assert r.status_code == 422, name
    assert _confirm(client, _token(sid, qty=2)).status_code == 422   # signed for one, claims two
    assert _confirm(client, _token(sid, ext="9")).status_code == 422  # signed for another product
    assert client.get(f"{API}/stores/{sid}/agent-sales/summary").json()["attributed_orders_24h"] == 0


@pytest.mark.parametrize("over", [
    {"order_total": float("nan")}, {"order_total": 0}, {"order_total": -5}, {"quantity": 0}, {"quantity": 51},
    {"currency": "usd"}, {"currency": "XYZ"}, {"extra": 1}, {"session_id": "short"}, {"order_total": 1e12},
])
def test_attribution_body_is_validated(client, over):
    sid, _ = _attr_setup(client)
    if "order_total" in over and over["order_total"] != over["order_total"]:
        raw = (f'{{"sw_handoff":"{_token(sid)}","session_id":"{SESSION}","external_id":"1","quantity":1,'
               '"order_total":NaN,"currency":"USD"}')
        r = client.post(f"{API}/storefront/shop-a/agent/attribution/confirm", content=raw,
                        headers={"Content-Type": "application/json"})
    else:
        r = _confirm(client, _token(sid), **over)
    assert r.status_code == 422
    assert client.get(f"{API}/stores/{sid}/agent-sales/summary").json()["attributed_orders_24h"] == 0


def test_attribution_is_gated_and_origin_scoped(client):
    sid, _ = _attr_setup(client)
    tok = _token(sid)
    r = client.post(f"{API}/storefront/shop-a/agent/attribution/confirm", headers={"Origin": "https://evil.example"},
                    json={"sw_handoff": tok, "session_id": SESSION, "external_id": "1", "quantity": 1,
                          "order_total": 5, "currency": "USD"})
    assert r.status_code == 404
    ok = client.post(f"{API}/storefront/shop-a/agent/attribution/confirm", headers={"Origin": f"https://{DOMAIN}"},
                     json={"sw_handoff": tok, "session_id": SESSION, "external_id": "1", "quantity": 1,
                           "order_total": 5, "currency": "USD"})
    assert ok.status_code == 200 and ok.headers["access-control-allow-origin"] == f"https://{DOMAIN}"
    client.patch(f"{API}/stores/{sid}", json={"active": False})
    assert _confirm(client, _token(sid, ts=int(time.time()) - 1)).status_code == 404


def test_no_buyer_data_is_stored(client):
    sid, _ = _attr_setup(client)
    _confirm(client, _token(sid))
    with _db_lock, _conn() as con:
        cols = {r[1] for r in con.execute("PRAGMA table_info(m2m_attribution)").fetchall()}
        cols |= {r[1] for r in con.execute("PRAGMA table_info(m2m_attribution_seen)").fetchall()}
        rows = (con.execute("SELECT * FROM m2m_attribution").fetchall()
                + con.execute("SELECT * FROM m2m_attribution_seen").fetchall())
        dump = json.dumps([list(map(str, r)) for r in rows])
    assert not {"email", "name", "ip", "session", "session_id", "message", "address"} & cols
    assert SESSION not in dump and _token(sid).split(".")[1] not in dump  # not the token, only its hash


def test_reference_helper_matches_the_spec():
    ok, why = attribution.verify_signed_handoff_token(
        token=_token("s", ts=1000), store_id="s", session_id=SESSION, external_id="1", quantity=1,
        hmac_secret=KEY, now_unix=1000 + 60)
    assert (ok, why) == (True, "VALID")
    assert attribution.verify_signed_handoff_token(
        token=_token("s", ts=1000), store_id="s", session_id=SESSION, external_id="1", quantity=1,
        hmac_secret=KEY, now_unix=1000 + 7 * 86400 + 1)[1] == "TOKEN_EXPIRED"


def test_hosts():
    assert widget.request_host(None, None) is None
    assert widget.request_host("null", None) == ""
    assert widget.host_matches("a.com", "www.a.com") and not widget.host_matches("a.com", "b.a.com")


def test_seen_tokens_and_old_buckets_are_pruned(client):
    sid, _ = _attr_setup(client)
    store = {"id": sid, "tenant_id": "tenant-a"}
    now = 1_800_000_000 - (1_800_000_000 % 20)                       # a write on a pruning tick
    with _db_lock, _conn() as con:
        con.execute("INSERT INTO m2m_attribution_seen(token_hash, ts) VALUES('old', ?)", (now - 9 * 86400,))
        con.execute("INSERT INTO m2m_attribution_seen(token_hash, ts) VALUES('fresh', ?)", (now - 3600,))
        con.execute("INSERT INTO m2m_attribution VALUES(?,?,?,?,?,1,100)",
                    (sid, "tenant-a", "", (now - 32 * 86400) // 3600, "USD"))
    attribution.record(store, token=_token(sid, ts=now), session_id=SESSION, external_id="1", quantity=1,
                       order_total=5, currency="USD", secret=KEY, now_unix=now)
    with _db_lock, _conn() as con:
        seen = {r[0] for r in con.execute("SELECT token_hash FROM m2m_attribution_seen").fetchall()}
        buckets = con.execute("SELECT COUNT(*) FROM m2m_attribution").fetchone()[0]
    assert "old" not in seen and "fresh" in seen and buckets == 1


def test_the_landing_address_carries_what_the_callback_needs(client):
    sid, src = _attr_setup(client)
    plan = _plan(client, [{"product_id": f"{src}:1", "quantity": 2}]).json()
    from urllib.parse import parse_qs, urlsplit
    q = {k: v[0] for k, v in parse_qs(urlsplit(plan["handoff_urls"][0]["handoff_url"]).query).items()}
    assert (q["sw_session"], q["sw_item"], q["sw_qty"], q["sw_src"]) == (SESSION, "1", "2", src)
    r = _confirm(client, q["sw_handoff"], session_id=q["sw_session"], external_id=q["sw_item"],
                 quantity=int(q["sw_qty"]), source_id=q["sw_src"])
    assert r.status_code == 200 and r.json()["recorded"] is True
    assert attribution.summary(sid, "tenant-a", src)["attributed_orders_24h"] == 1


def test_two_sources_may_share_an_item_id_and_the_callback_names_its_source(client):
    sid = _store(client)
    _enable(client, sid)
    a, b = _hex_site(sid, "a"), _hex_site(sid, "b", domain="other.client-brand.com")
    _ext_item(a, sid, ext="1")
    _ext_item(b, sid, ext="1", url="https://other.client-brand.com/p/1")
    assert attribution.source_domain(sid, "1") is None               # ambiguous without a source
    r = _confirm(client, _token(sid), source_id=b)
    assert r.status_code == 200
    assert attribution.summary(sid, "tenant-a", b)["attributed_orders_24h"] == 1
    assert attribution.summary(sid, "tenant-a", a)["attributed_orders_24h"] == 0
    wrong = _confirm(client, _token(sid, ts=int(time.time()) - 3), source_id="f" * 32)
    assert wrong.status_code == 200
    with _db_lock, _conn() as con:                                   # unknown source: kept apart, not guessed
        n = con.execute("SELECT COALESCE(SUM(conversions),0) FROM m2m_attribution WHERE source_id=''").fetchone()[0]
    assert n == 1 and attribution.summary(sid, "tenant-a")["attributed_orders_24h"] == 2


def test_a_zero_padded_timestamp_is_not_a_second_spelling_of_the_same_token(client):
    sid, _ = _attr_setup(client)
    tok = _token(sid)
    ts, sig = tok.split(".")
    assert _confirm(client, tok).status_code == 200
    assert _confirm(client, "0" + ts + "." + sig).status_code == 422
    assert _confirm(client, ts + "." + sig.upper()).json()["already_recorded"] is True
    assert attribution.summary(sid, "tenant-a")["attributed_orders_24h"] == 1


def test_meta_currency_in_either_attribute_order():
    for tag in ('<meta content="ils" property="product:price:currency">',
                "<meta name='og:price:currency' content='ILS'/>",
                '<META PROPERTY="og:price:currency" CONTENT="ILS">'):
        assert attribution.extract_meta_currency(tag) == "ILS", tag
    assert attribution.extract_meta_currency('<meta property="og:title" content="ILS">') is None
    assert attribution.extract_meta_currency('<meta property="og:price:currency" content="shekel">') is None


def test_export_carries_the_retained_buckets(client):
    sid, src = _attr_setup(client)
    _confirm(client, _token(sid), source_id=src)
    ex = attribution.export_store(sid, "tenant-a")
    assert ex["attribution_buckets"] and ex["attribution_buckets"][0]["source_id"] == src
    assert ex["attribution_buckets"][0]["amount_minor"] == 1999


def test_confirming_the_same_currency_again_keeps_the_prices(client, net):
    sid = _store(client)
    _enable(client, sid)
    site = _hex_site(sid, "shop")
    base = f"{API}/stores/{sid}/connected-sites/{site}"
    client.patch(base, json={"default_currency": "CAD", "currency_confirmed": True})
    client.post(f"{base}/sync")
    assert _prices(site)["5"] == ("29.00", "CAD")
    assert client.patch(base, json={"default_currency": "CAD", "currency_confirmed": True}).status_code == 200
    assert _prices(site)["5"] == ("29.00", "CAD")                    # unchanged answer: nothing cleared


def test_a_currency_change_during_a_read_is_not_undone_by_it(client, net, monkeypatch):
    sid = _store(client)
    _enable(client, sid)
    site = _hex_site(sid, "shop")
    base = f"{API}/stores/{sid}/connected-sites/{site}"
    client.patch(base, json={"default_currency": "EUR", "currency_confirmed": True})
    real = cs.fetch_conditional    # the read a sync makes

    def withdraw_while_reading(*a, **k):
        data = real(*a, **k)
        cs.set_currency(site, sid, "tenant-a", "EUR", False)       # the seller withdraws mid-read
        return data
    monkeypatch.setattr(cs, "fetch_conditional", withdraw_while_reading)
    assert client.post(f"{base}/sync").status_code == 409
    assert all(v[0] is None for v in _prices(site).values())         # nothing priced under a withdrawn answer


def test_shopify_stock_is_the_first_variants_even_without_a_currency(client, monkeypatch):
    doc = {"products": [{"id": 7, "title": "Lamp", "handle": "lamp",
                         "variants": [{"id": 1, "available": False, "price": "5.00"},
                                      {"id": 2, "available": True, "price": "6.00"}]}]}
    item = cs.parse_shopify_json(json.dumps(doc).encode(), DOMAIN)[0]
    assert item["in_stock"] is False and item["price_amount"] is None


# 5 ── Task 16B: the 30-day totals are written by the real paths ───────────────

def test_chat_handoff_and_conversion_reach_the_30_day_totals(client):
    from warden.m2m_store import scoped_keys_and_billing as scoped

    sid, src = _attr_setup(client)
    before = scoped.activity_30d("tenant-a")
    assert client.post(f"{API}/storefront/shop-a/agent/chat",
                       json={"session_id": SESSION, "message": "lamp"}).status_code == 200
    plan = client.post(f"{API}/storefront/shop-a/agent/checkout-plan",
                       json={"session_id": SESSION, "items": [{"product_id": f"{src}:1", "quantity": 1}]})
    assert plan.status_code == 200 and plan.json()["action_type"] == "CLIENT_CART_HANDOFF"
    assert _confirm(client, _token(sid)).json()["recorded"] is True
    after = scoped.activity_30d("tenant-a")
    assert {k: after[k] - before[k] for k in after} == {
        "agent_searches": 1, "signed_handoffs": 1, "confirmed_conversions": 1}


def test_a_replayed_token_does_not_add_to_the_30_day_totals(client):
    from warden.m2m_store import scoped_keys_and_billing as scoped

    sid, _ = _attr_setup(client)
    before = scoped.activity_30d("tenant-a")["confirmed_conversions"]
    tok = _token(sid)
    assert _confirm(client, tok).json()["recorded"] is True
    assert _confirm(client, tok).json()["already_recorded"] is True
    assert scoped.activity_30d("tenant-a")["confirmed_conversions"] - before == 1


def test_a_failing_activity_counter_never_costs_the_conversion_or_the_event(client):
    from warden.m2m_store import scoped_keys_and_billing as scoped

    sid, src = _attr_setup(client)
    before = scoped.activity_30d("tenant-a")
    with _db_lock, _conn() as con:
        con.execute("CREATE TRIGGER no_activity BEFORE INSERT ON m2m_activity_daily"
                    " BEGIN SELECT RAISE(ABORT, 'broken'); END")
    try:
        assert client.post(f"{API}/storefront/shop-a/agent/chat",
                           json={"session_id": SESSION, "message": "lamp"}).status_code == 200
        assert _confirm(client, _token(sid)).json()["recorded"] is True
        summary = client.get(f"{API}/stores/{sid}/agent-sales/summary").json()
        assert summary["attributed_orders_24h"] == 1          # the conversion survived
        assert summary["searches_24h"] >= 1                   # and so did the event row
    finally:
        with _db_lock, _conn() as con:
            con.execute("DROP TRIGGER no_activity")
    assert scoped.activity_30d("tenant-a") == before          # only the counter was lost
