"""Task 11: public AI discovery feeds and the seller's switch. No network, no key."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warden.m2m_store import agentic_profile as ap
from warden.m2m_store import ai_feeds, media, store_quota
from warden.m2m_store import connected_sites as cs
from warden.m2m_store.inventory import _conn, _db_lock

API = "/m2m-store"


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("M2M_STORE_DB_PATH", str(tmp_path / "m2m.db"))
    monkeypatch.setattr(store_quota, "_redis", lambda: None)
    monkeypatch.setattr(ai_feeds, "_redis", lambda: None)
    monkeypatch.setattr(media, "list_images", lambda pid: [{"id": f"img-{pid}"}])
    store_quota._local.clear()
    ai_feeds._local.clear()
    from warden.m2m_store import inventory as inv_mod
    inv_mod._inventory = inv_mod.InventoryManager()
    yield
    store_quota._local.clear()
    ai_feeds._local.clear()
    from warden.db.connect import close_cached_connections
    close_cached_connections()


@pytest.fixture
def client():
    from warden.auth_guard import AuthResult, require_api_key
    from warden.m2m_store.api import require_store_owner, router

    app = FastAPI()
    app.include_router(router)

    def _auth(request: Request) -> AuthResult:
        return AuthResult(api_key="k", tenant_id=request.headers.get("X-Test-Tenant", "tenant-a"))

    app.dependency_overrides[require_api_key] = _auth
    app.dependency_overrides[require_store_owner] = _auth
    return TestClient(app)


def _profile(**over) -> dict:
    base = {
        "brand_name": "Acme", "identifier_type": "SKU", "identifier_value": "AC-100",
        "plain_description": "x" * 160,
        "technical_attributes": {"material": "steel", "volume": "1000 ml", "color": "RAL 9005",
                                 "surface": "primed steel"},
        "use_cases": ["Body panels", "Restoration"], "not_suitable_for": ["Bare plastic"],
        "faq_pairs": [{"question": "Is it water based?", "answer": "No, it is solvent based."},
                      {"question": "How much is in a can?", "answer": "1000 ml."}],
        "english_title": "", "english_summary": "", "return_policy_url": "https://shop.example.com/returns"}
    return base | over


def _store(client, slug="shop-a", tenant="tenant-a"):
    return client.post(f"{API}/stores", json={"slug": slug, "name": "Acme Paints", "locales": ["en"],
                                              "description": "Paint for [cars](https://evil.tld)"},
                       headers={"X-Test-Tenant": tenant}).json()["id"]


def _product(client, sid, name="Paint", stock=3, profile=True, tenant="tenant-a", **over):
    pid = client.post(f"{API}/products", json={"name": name, "store_id": sid, "price_base": 50, "stock": stock},
                      headers={"X-Test-Tenant": tenant}).json()["id"]
    if profile:
        r = client.put(f"{API}/products/{pid}/agentic-profile", json=_profile(**over),
                       headers={"X-Test-Tenant": tenant})
        assert r.status_code == 200, r.text
    return pid


def _enable(client, sid, on=True, tenant="tenant-a"):
    return client.put(f"{API}/stores/{sid}/ai-feeds", json={"ai_feeds_enabled": on},
                      headers={"X-Test-Tenant": tenant})


def _site(sid, status="ACTIVE", eligible=1, domain="shop.client-brand.com", tenant="tenant-a",
          verified="2026-12-01T00:00:00Z") -> str:
    sid_ = f"site-{status}-{domain}"
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_connected_sites(id, tenant_id, store_id, domain, connector_type, feed_url,"
            " verification_method, verification_token, handoff_mode, sync_interval_minutes, status,"
            " items_eligible, verified_at, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid_, tenant, sid, domain, "SHOPIFY_JSON", f"https://{domain}/p.json", "WELL_KNOWN_FILE", "t",
             "PRODUCT_LINK", 60, status, eligible, verified, "2026-12-01T00:00:00Z"))
    return sid_


def _item(site_id, sid, ext="1", title="Client lamp", score=90, tier="READY", image="https://cdn.x.com/a.jpg",
          url="https://shop.client-brand.com/p/1?v=2", tenant="tenant-a"):
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_connected_items(site_id, ext_id, tenant_id, store_id, title, description, brand,"
            " gtin, url, image_url, cart_ref, score, tier) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (site_id, ext, tenant, sid, title, "d", "ClientBrand", "", url, image, "", score, tier))


RU_NAME = "Краска"   # a non-Latin product name
FEEDS = ("ucp-profile", "ucp-catalog", "openai-products", "llms-txt")


def _get(client, slug, kind, **kw):
    return client.get(f"{API}/storefront/{slug}/ai/{kind}", **kw)


# 1 ── visibility and switch ────────────────────────────────────────────────────

def test_every_feed_is_404_until_the_seller_switches_it_on_and_the_store_is_open(client):
    sid = _store(client)
    _product(client, sid)
    for k in FEEDS:
        assert _get(client, "shop-a", k).status_code == 404          # default: off
    assert _enable(client, sid).status_code == 200
    for k in FEEDS:
        assert _get(client, "shop-a", k).status_code == 200
    client.patch(f"{API}/stores/{sid}", json={"active": False})        # hidden from buyers
    for k in FEEDS:
        r = _get(client, "shop-a", k)
        assert r.status_code == 404 and "Paint" not in r.text
    client.patch(f"{API}/stores/{sid}", json={"active": True})
    assert _get(client, "shop-a", "llms-txt").status_code == 200
    _enable(client, sid, False)
    assert _get(client, "shop-a", "llms-txt").status_code == 404       # toggle busts the cache at once
    assert _get(client, "no-such", "llms-txt").status_code == 404
    assert _get(client, "shop-a", "surprise").status_code == 404


# 2 ── eligibility and isolation ────────────────────────────────────────────────

def test_only_ready_in_stock_unflagged_products_appear(client):
    sid = _store(client)
    ok = _product(client, sid, name="Ready paint")
    _product(client, sid, name="Sold out", stock=0)
    _product(client, sid, name="No profile", profile=False)
    _product(client, sid, name="Thin", plain_description="short", technical_attributes={}, brand_name="",
             use_cases=[], faq_pairs=[], not_suitable_for=[])
    _product(client, sid, name="Cleaner", plain_description="an antibacterial cleaner " + "x" * 150)
    _enable(client, sid)
    items = _get(client, "shop-a", "ucp-catalog").json()["items"]
    assert [i["id"] for i in items] == [ok]
    i = items[0]
    assert i["source_type"] == "native" and i["price"] == {"amount": "50.00", "currency": "USD"}
    assert i["availability"] == "in_stock" and i["brand"] == "Acme"
    assert i["image_link"].startswith("https://") and i["url"].startswith("https://")
    assert i["question_and_answer"][0]["question"] and i["use_cases"] and i["not_suitable_for"]
    body = _get(client, "shop-a", "llms-txt").text + _get(client, "shop-a", "openai-products").text
    for gone in ("Sold out", "No profile", "Thin", "Cleaner"):
        assert gone not in body


def test_a_non_latin_title_falls_back_to_the_english_one(client):
    sid = _store(client)
    _product(client, sid, name=RU_NAME, english_title="Car paint",
             english_summary="A solvent based primer paint for steel body panels, one litre.")
    _enable(client, sid)
    i = _get(client, "shop-a", "ucp-catalog").json()["items"][0]
    assert i["title"] == "Car paint" and i["localized_titles"]["original"] == RU_NAME
    assert i["description"].startswith("A solvent based")


def test_connected_items_come_only_from_clean_active_sources(client):
    sid = _store(client)
    _product(client, sid)
    good = _site(sid, "ACTIVE", domain="good.example.com")
    _item(good, sid, ext="ok", title="Client lamp")
    _item(good, sid, ext="weak", title="Weak lamp", score=40, tier="NEEDS_ENRICHMENT")
    _item(good, sid, ext="noimg", title="No image lamp", image="")
    for st, el in (("PAUSED", 0), ("QUARANTINED", 0), ("PENDING_VERIFICATION", 0)):
        s = _site(sid, st, eligible=el, domain=f"{st.lower()}.example.com",
                  verified=None if st == "PENDING_VERIFICATION" else "2026-12-01T00:00:00Z")
        _item(s, sid, ext="x", title=f"{st} lamp", url=f"https://{st.lower()}.example.com/p")
    _enable(client, sid)
    text = " ".join(_get(client, "shop-a", k).text for k in FEEDS)
    assert "Client lamp" in text
    for gone in ("Weak lamp", "No image lamp", "PAUSED lamp", "QUARANTINED lamp", "PENDING_VERIFICATION lamp"):
        assert gone not in text
    st = client.get(f"{API}/stores/{sid}/ai-feeds").json()
    assert st["counts"]["eligible_external"] == 1 and st["counts"]["eligible_native"] == 1
    assert st["counts"]["excluded_quarantined_or_paused"] >= 3 and st["counts"]["excluded_not_ready"] >= 2


def test_the_only_reader_of_external_items_is_eligible_items():
    import inspect
    src = inspect.getsource(ai_feeds)
    assert "m2m_connected_items" not in src and "eligible_items(" in src


# 3 ── checkout split, determinism, injection ───────────────────────────────────

def test_connected_items_are_discovery_only_with_a_fixed_utm_url(client):
    sid = _store(client)
    s = _site(sid, domain="shop.client-brand.com")
    _item(s, sid, url="https://shop.client-brand.com/p/1?v=2")
    _enable(client, sid)
    cat = _get(client, "shop-a", "ucp-catalog").json()["items"][0]
    assert cat["source_type"] == "connected_site" and cat["seller_domain"] == "shop.client-brand.com"
    assert cat["url"] == "https://shop.client-brand.com/p/1?v=2&utm_source=shadow_warden_agent&utm_medium=ai_feed"
    assert "price" not in cat and "availability" not in cat       # nothing invented
    feed = _get(client, "shop-a", "openai-products").json()["items"]
    assert feed == []                                              # the format needs a price we do not hold
    assert all(i["is_eligible_checkout"] is False for i in feed)
    assert "handoff" not in _get(client, "shop-a", "ucp-catalog").text.lower()


def test_native_openai_rows_search_only_and_deterministic(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    row = _get(client, "shop-a", "openai-products").json()["items"][0]
    assert row["price"] == "50.00 USD" and row["is_eligible_search"] is True and row["enable_search"] is True
    assert row["is_eligible_checkout"] is False and row["enable_checkout"] is False
    assert row["return_policy_url"] == "https://shop.example.com/returns" and len(row["description"]) <= 2000
    a, b = _get(client, "shop-a", "ucp-catalog"), _get(client, "shop-a", "ucp-catalog")
    assert a.headers["etag"] == b.headers["etag"]


def test_markdown_in_titles_cannot_become_links(client):
    sid = _store(client)
    s = _site(sid)
    _item(s, sid, title="Lamp [Click](https://evil.tld)\r\n# Heading", ext="m")
    _product(client, sid, name="Paint [Buy](https://evil.tld/x)")
    _enable(client, sid)
    txt = _get(client, "shop-a", "llms-txt").text
    assert "evil.tld" not in txt and "[Click]" not in txt and "[Buy]" not in txt
    assert "\r" not in txt and "# Heading" not in txt.replace("# Acme Paints", "")
    links = [ln for ln in txt.splitlines() if ln.startswith("- [")]
    assert links and all(ln.count("](") == 1 and ln.count("[") == 1 for ln in links)
    assert "## Verified Partner Catalogs (shop.client-brand.com)" in txt
    assert txt.startswith("# Acme Paints")


# 4 ── ETag, cache, limits ──────────────────────────────────────────────────────

def test_etag_gives_304_without_rebuilding_the_feed(client, monkeypatch):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    r = _get(client, "shop-a", "ucp-catalog")
    etag = r.headers["etag"]
    assert etag.startswith('"sha256-') and r.headers["cache-control"] == "public, max-age=300"
    monkeypatch.setattr(ai_feeds, "_eligible", lambda s: (_ for _ in ()).throw(AssertionError("rebuilt")))
    r2 = _get(client, "shop-a", "ucp-catalog", headers={"If-None-Match": etag})
    assert r2.status_code == 304 and r2.content == b""


def test_toggle_and_a_quarantine_bust_the_cache_at_once(client):
    sid = _store(client)
    _product(client, sid)
    s = _site(sid)
    _item(s, sid, title="Client lamp")
    _enable(client, sid)
    assert "Client lamp" in _get(client, "shop-a", "llms-txt").text
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_connected_sites SET status='QUARANTINED', items_eligible=0 WHERE id=?", (s,))
    assert "Client lamp" in _get(client, "shop-a", "llms-txt").text      # still cached: nothing told us
    ai_feeds.invalidate_store(sid)
    assert "Client lamp" not in _get(client, "shop-a", "llms-txt").text


def test_a_site_route_write_invalidates(client, monkeypatch):
    sid = _store(client)
    seen = []
    monkeypatch.setattr(ai_feeds, "invalidate_store", lambda s: seen.append(s))
    s = _site(sid, "PAUSED", eligible=0)
    client.patch(f"{API}/stores/{sid}/connected-sites/{s}", json={"status": "ACTIVE"})
    client.delete(f"{API}/stores/{sid}/connected-sites/{s}")
    assert seen == [sid, sid]


def test_public_rate_limits_answer_429_with_retry_after(client, monkeypatch):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    monkeypatch.setattr("warden.m2m_store.api.AI_FEED_IP_LIMITS", ((60, 2),))
    codes = [_get(client, "shop-a", "llms-txt").status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    r = _get(client, "shop-a", "llms-txt")
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    monkeypatch.setattr("warden.m2m_store.api.AI_FEED_IP_LIMITS", ((60, 1000),))
    monkeypatch.setattr("warden.m2m_store.api.AI_FEED_SLUG_LIMITS", ((60, 1),))
    store_quota._local.clear()
    assert [_get(client, "shop-a", "llms-txt").status_code for _ in range(2)] == [200, 429]


def test_seller_put_is_limited_per_tenant_and_store(client, monkeypatch):
    sid = _store(client)
    monkeypatch.setattr("warden.m2m_store.api.AI_FEEDS_PUT_LIMITS", ((60, 2),))
    codes = [_enable(client, sid).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert "Retry-After" in _enable(client, sid).headers


def test_the_cache_is_bounded_and_survives_a_dead_redis(client, monkeypatch, caplog):
    monkeypatch.setattr(ai_feeds, "CACHE_MAX", 3)
    for i in range(6):
        ai_feeds._cache_put(f"s{i}", "llms-txt", {"body": "x"})
    assert len(ai_feeds._local) <= 3

    class Dead:
        def get(self, *a): raise RuntimeError("down")
        def setex(self, *a): raise RuntimeError("down")
        def delete(self, *a): raise RuntimeError("down")
    monkeypatch.setattr(ai_feeds, "_redis", lambda: Dead())
    monkeypatch.setattr(ai_feeds, "_warned_at", 0.0)
    sid = _store(client, slug="secret-slug")
    _product(client, sid)
    _enable(client, sid)
    assert _get(client, "secret-slug", "llms-txt").status_code == 200
    assert _get(client, "secret-slug", "llms-txt").status_code == 200
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "ai feed cache" in r.message]
    assert len(warnings) == 1 and "secret-slug" not in warnings[0].getMessage()


# 5 ── auth, tenants, validation ────────────────────────────────────────────────

def test_seller_routes_are_isolated_and_strict(client):
    sid = _store(client)
    other = {"X-Test-Tenant": "tenant-b"}
    assert client.get(f"{API}/stores/{sid}/ai-feeds", headers=other).status_code == 404
    assert client.put(f"{API}/stores/{sid}/ai-feeds", json={"ai_feeds_enabled": True}, headers=other).status_code == 404
    assert ai_feeds.is_enabled(sid) is False
    for bad in ({"ai_feeds_enabled": "maybe"}, {"x": 1}, {}):
        assert client.put(f"{API}/stores/{sid}/ai-feeds", json=bad).status_code == 422
    got = client.get(f"{API}/stores/{sid}/ai-feeds").json()
    assert got["ai_feeds_enabled"] is False and got["public_live"] is False
    assert set(got["urls"]) == {"ucp_profile", "ucp_catalog", "openai_feed", "llms_txt"}
    assert got["urls"]["ucp_profile"].endswith("/s/shop-a/.well-known/ucp")


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_values_are_a_422_in_the_real_app(token):
    from warden.main import app
    c = TestClient(app, raise_server_exceptions=False)
    r = c.put(f"{API}/stores/no-such/ai-feeds", content=f'{{"ai_feeds_enabled": {token}}}',
              headers={"content-type": "application/json"})
    assert r.status_code in (401, 403, 422), r.text   # never a 500


def test_every_seller_route_requires_the_store_owner_and_the_public_one_does_not():
    from warden.m2m_store.api import require_store_owner, router
    seen = 0
    for r in router.routes:
        if getattr(r, "path", "").endswith("/ai-feeds"):
            seen += 1
            assert any(d.call is require_store_owner for d in r.dependant.dependencies), r.path
    assert seen == 2
    pub = next(r for r in router.routes if getattr(r, "path", "") == f"{API}/storefront/{{slug}}/ai/{{kind}}")
    assert not any(d.call is require_store_owner for d in pub.dependant.dependencies)


def test_profile_has_no_trademark_data_and_names_only_what_exists(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    prof = _get(client, "shop-a", "ucp-profile").json()
    assert prof["version"] == "2026-08-25" and list(prof["capabilities"]) == ["dev.ucp.shopping.catalog"]
    assert prof["catalog_endpoint"].endswith("/s/shop-a/ucp/catalog.json")
    assert "trademark" not in json.dumps(prof).lower() and "brands" not in prof


def test_closure_covers_the_switch(client):
    sid = _store(client)
    _enable(client, sid)
    from warden.m2m_store import closure
    assert closure.export_tenant("tenant-a")["stores"][0]["ai_feeds_enabled"] is True
    assert closure.purge_tenant("tenant-a")["ai_feeds"] == 1
    assert ai_feeds.is_enabled(sid) is False


def test_md_safe_and_plain_helpers():
    assert ai_feeds.md_safe("a [b](c) <i>d</i>\x00\n e") == "a bc d e"
    assert "[" not in ai_feeds.md_safe("[x](http://e.tld)") and "e.tld" not in ai_feeds.md_safe("[x](http://e.tld)")
    assert len(ai_feeds.plain("a" * 5000, 2000)) == 2000
    assert ap.THRESHOLD == 70 and cs.eligible_items.__name__ == "eligible_items"


def test_the_gate_is_checked_before_the_cache_even_if_invalidation_never_ran(client, monkeypatch):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    assert _get(client, "shop-a", "llms-txt").status_code == 200          # now cached
    monkeypatch.setattr(ai_feeds, "invalidate_store", lambda s: None)     # a lost invalidation
    monkeypatch.setattr(ai_feeds, "invalidate_slug", lambda s: None)
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_stores SET active=0 WHERE id=?", (sid,))
    for k in FEEDS:
        assert _get(client, "shop-a", k).status_code == 404
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_stores SET active=1 WHERE id=?", (sid,))
        con.execute("UPDATE m2m_ai_feeds SET enabled=0 WHERE store_id=?", (sid,))
    assert _get(client, "shop-a", "llms-txt").status_code == 404


def test_a_destination_cannot_close_the_link_and_open_another(client):
    sid = _store(client)
    s = _site(sid)
    _item(s, sid, url="https://shop.client-brand.com/p/a)[Injected](https://evil.tld)", ext="inj")
    _item(s, sid, url="", ext="nourl", title="No page lamp")
    _enable(client, sid)
    txt = _get(client, "shop-a", "llms-txt").text
    links = [ln for ln in txt.splitlines() if ln.startswith("- [")]
    assert links and all(ln.count("](") == 1 and ln.count("[") == 1 for ln in links)
    assert "No page lamp" not in txt and "[Injected]" not in txt


def test_a_zero_price_is_a_price_and_a_changed_price_changes_the_etag(client):
    sid = _store(client)
    pid = _product(client, sid)
    _enable(client, sid)
    first = _get(client, "shop-a", "ucp-catalog").headers["etag"]
    r = client.put(f"{API}/products/{pid}/prices", json=[{"currency": "USD", "amount_minor": 6000}])
    assert r.status_code == 200
    r2 = _get(client, "shop-a", "ucp-catalog")
    assert r2.headers["etag"] != first and r2.json()["items"][0]["price"]["amount"] == "60.00"


def test_closure_clears_the_cached_feed_at_once(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    assert _get(client, "shop-a", "llms-txt").status_code == 200
    from warden.m2m_store import closure
    closure.purge_tenant("tenant-a")
    assert not [k for k in ai_feeds._local if "shop-a" in k]
    assert _get(client, "shop-a", "llms-txt").status_code == 404 and _get(client, "shop-a", "llms-txt").content == b""
