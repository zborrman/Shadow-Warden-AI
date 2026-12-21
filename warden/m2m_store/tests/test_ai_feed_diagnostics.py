"""Catalog Pro PR-C: AI Feeds diagnostics, readiness checks and crawler counters. No network, no key."""
from __future__ import annotations

import time

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warden.m2m_store import ai_feed_diagnostics as dx
from warden.m2m_store import ai_feeds, closure, media, store_quota
from warden.m2m_store.inventory import _conn, _db_lock

from .test_ai_feeds import API, _enable, _get, _product, _store


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("M2M_STORE_DB_PATH", str(tmp_path / "m2m.db"))
    monkeypatch.setattr(store_quota, "_redis", lambda: None)
    monkeypatch.setattr(ai_feeds, "_redis", lambda: None)
    monkeypatch.setattr(media, "list_images", lambda pid: [{"id": f"img-{pid}"}])
    monkeypatch.setattr(dx, "_pruned_hour", 0)
    store_quota._local.clear()
    ai_feeds._local.clear()
    from warden.m2m_store import inventory as inv_mod
    inv_mod._inventory = inv_mod.InventoryManager()
    yield
    store_quota._local.clear()
    ai_feeds._local.clear()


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

H = {"X-Test-Tenant": "tenant-a"}
OTHER = {"X-Test-Tenant": "tenant-b"}


def _diag(client, sid, headers=H, **q):
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    return client.get(f"{API}/stores/{sid}/ai-feeds/diagnostics" + (f"?{qs}" if qs else ""), headers=headers)


def _rows(sql="SELECT * FROM ai_feed_crawler_hits_hourly", *args):
    with _db_lock, _conn() as con:
        return [dict(r) for r in con.execute(sql, args).fetchall()]


# ── the excluded-SKU inspector ───────────────────────────────────────────────

def test_excluded_skus_name_their_reasons_and_match_what_the_feed_leaves_out(client):
    sid = _store(client)
    ready = _product(client, sid, name="Ready paint")
    weak = _product(client, sid, name="Weak paint", brand_name="", technical_attributes={},
                    plain_description="short", use_cases=[])
    thin = _product(client, sid, name="Thin but ready", brand_name="", technical_attributes={"a": "b"},
                    plain_description="short")      # scores 72: published, so never listed here
    empty = _product(client, sid, name="Empty shelf", stock=0)
    bare = _product(client, sid, name="No profile", profile=False)
    _enable(client, sid)

    got = _diag(client, sid).json()["excluded"]
    by_id = {r["product_id"]: r for r in got["items"]}
    assert set(by_id) == {weak, empty, bare} and not {ready, thin} & set(by_id)
    assert any(x.startswith("AI Score") and "< 70" in x for x in by_id[weak]["missing_reasons"])
    assert "Missing brand" in by_id[weak]["missing_reasons"]
    assert "Missing 4 technical attributes (4 needed)" in by_id[weak]["missing_reasons"]
    assert "Out of stock" in by_id[empty]["missing_reasons"] and by_id[empty]["stock_qty"] == 0
    assert by_id[bare]["ai_score"] is None and "No AI readiness profile saved yet" in by_id[bare]["missing_reasons"]
    # Same gate as the feed: what is listed here is exactly what the public catalog omits.
    in_feed = {i["id"] for i in _get(client, "shop-a", "ucp-catalog").json()["items"]}
    assert in_feed == {ready, thin} and in_feed.isdisjoint(by_id)


def test_the_excluded_list_is_paginated_and_the_page_size_is_bounded(client):
    sid = _store(client)
    for n in range(5):
        _product(client, sid, name=f"Bare {n}", profile=False)
    page = _diag(client, sid, page=2, page_size=2).json()["excluded"]
    assert page["total"] == 5 and page["pages"] == 3 and len(page["items"]) == 2 and page["page"] == 2
    assert _diag(client, sid, page_size=500).status_code == 422
    assert _diag(client, sid, page=0).status_code == 422


def test_the_report_has_sizes_counts_and_no_secrets(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    body = _diag(client, sid).json()
    assert {f["kind"] for f in body["feeds"]} == set(ai_feeds.KINDS)
    cat = next(f for f in body["feeds"] if f["kind"] == "ucp-catalog")
    assert cat["items"] == 1 and cat["bytes"] > 100 and cat["url"].endswith("/ucp/catalog.json")
    assert body["counts"]["eligible_native"] == 1 and "not a review by OpenAI or Google" in body["note"]


# ── readiness checks ─────────────────────────────────────────────────────────

GOOD_ROW = {"item_id": "p1", "id": "p1", "title": "Paint", "description": "Solvent paint for steel.",
            "url": "https://portal.example.com/s/a/p/p1/", "image_link": "https://portal.example.com/i.jpg",
            "price": "50.00 USD", "availability": "in_stock", "brand": "Acme", "seller_name": "Acme Paints"}
GOOD_FACTS = {"seller_url": "https://portal.example.com/s/a/", "target_countries": ["US"], "store_country": "US",
              "seller_privacy_policy": "https://x.example.com/p/", "seller_tos": "https://x.example.com/t/",
              "return_policy_url": "https://x.example.com/r/", "checkout_enabled": False}


def _by_id(checks):
    return {c["id"]: c for c in checks}


def test_openai_checks_pass_on_a_complete_row():
    got = _by_id(dx.validate_openai([GOOD_ROW], GOOD_FACTS))
    assert {c["status"] for c in got.values()} == {"pass"}


@pytest.mark.parametrize("field,value,check", [
    ("brand", "n/a", "brand"), ("brand", "  TBD ", "brand"), ("seller_name", "unknown", "seller_name"),
    ("description", "", "description"), ("url", "http://shop.example.com/p", "url"),
    ("image_link", "n/a", "image"), ("price", "50", "price"), ("price", "50.00 usd", "price"),
    ("availability", "unknown", "availability"), ("availability", "", "availability")])
def test_openai_checks_reject_placeholders_and_malformed_values(field, value, check):
    got = _by_id(dx.validate_openai([GOOD_ROW | {field: value}, GOOD_ROW | {"item_id": "p2", "id": "p2"}], GOOD_FACTS))
    assert got[check]["status"] == "fail" and got[check]["count"] == 1
    assert got[check]["examples"] == ["p1"]
    assert got[check].get("fix", {}).get("tab") in {"products", "settings"}


def test_openai_seller_facts_warn_or_fail_with_a_link_to_the_fix():
    facts = GOOD_FACTS | {"seller_privacy_policy": "", "seller_tos": "", "target_countries": ["FR"],
                          "store_country": "", "return_policy_url": ""}
    got = _by_id(dx.validate_openai([GOOD_ROW], facts))
    assert got["privacy"]["status"] == got["tos"]["status"] == "warn" and got["privacy"]["fix"]["tab"] == "documents"
    assert got["target_countries"]["status"] == "warn" and got["store_country"]["status"] == "warn"
    assert got["return_policy"]["status"] == "warn" and got["return_policy"]["fix"] == {"tab": "documents", "label": "Documents"}
    # With hosted checkout on, the two policy links stop being optional.
    got = _by_id(dx.validate_openai([GOOD_ROW], facts | {"checkout_enabled": True}))
    assert got["privacy"]["status"] == got["tos"]["status"] == "fail"
    assert _by_id(dx.validate_openai([], GOOD_FACTS))["rows"]["status"] == "fail"
    assert dx.validate_openai([GOOD_ROW | {"seller_name": 7}], GOOD_FACTS)  # a non-string never raises


PROFILE = {"version": "2026-08-25", "name": "Acme", "url": "https://p.example.com/s/a/",
           "capabilities": {"dev.ucp.shopping.catalog": {"endpoint": "https://p.example.com/s/a/ucp/catalog.json"}},
           "catalog_endpoint": "https://p.example.com/s/a/ucp/catalog.json"}
CATALOG = {"ucp_version": "2026-08-25", "store_slug": "a",
           "items": [{"id": "p1", "title": "Paint", "url": "https://p.example.com/p1", "image_link": "https://p.example.com/i.jpg",
                      "price": {"amount": "50.00", "currency": "USD"}}]}
UCP_FACTS = {"slug": "a", "catalog_url": "https://p.example.com/s/a/ucp/catalog.json", "checkout_mode": "QUOTE_ONLY",
             "checkout_enabled": False, "mcp_url": "https://p.example.com/s/a/mcp"}


def test_ucp_checks_pass_and_fail():
    assert {c["status"] for c in dx.validate_ucp(PROFILE, CATALOG, UCP_FACTS)} == {"pass"}
    broken = PROFILE | {"catalog_endpoint": "https://elsewhere.example.com/c.json"}
    assert _by_id(dx.validate_ucp(broken, CATALOG, UCP_FACTS))["catalog_link"]["status"] == "fail"
    assert _by_id(dx.validate_ucp(PROFILE, CATALOG | {"ucp_version": "1999"}, UCP_FACTS))["version_parity"]["status"] == "fail"
    assert _by_id(dx.validate_ucp(PROFILE | {"name": "n/a"}, CATALOG, UCP_FACTS))["profile"]["status"] == "fail"
    bad_item = CATALOG | {"items": [CATALOG["items"][0] | {"image_link": "http://x/i.jpg"}]}
    assert _by_id(dx.validate_ucp(PROFILE, bad_item, UCP_FACTS))["catalog_items"]["status"] == "fail"
    assert _by_id(dx.validate_ucp(PROFILE, CATALOG | {"items": []}, UCP_FACTS))["catalog_items"]["status"] == "fail"
    # A profile that advertises checkout for a store that has none, and the reverse.
    claims = PROFILE | {"checkout": {"supported": True, "mode": "HYBRID", "merchant_of_record": True}}
    assert _by_id(dx.validate_ucp(claims, CATALOG, UCP_FACTS))["checkout_parity"]["status"] == "fail"
    paying = UCP_FACTS | {"checkout_mode": "HYBRID", "checkout_enabled": True}
    assert _by_id(dx.validate_ucp(PROFILE, CATALOG, paying))["checkout_parity"]["status"] == "fail"
    assert _by_id(dx.validate_ucp(claims, CATALOG, paying))["checkout_parity"]["status"] == "pass"


def test_the_live_report_runs_both_checklists_on_the_real_feeds(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    checks = _diag(client, sid).json()["checks"]
    ucp = _by_id(checks["google_ucp"])
    assert ucp["catalog_link"]["status"] == "pass" and ucp["checkout_parity"]["status"] == "pass"
    assert ucp["mcp"]["status"] == "pass"
    oa = _by_id(checks["openai_acp"])
    assert oa["rows"]["status"] == "pass" and oa["brand"]["status"] == "pass" and oa["seller_name"]["status"] == "pass"
    # Every item-level key the checker reads is a key the generator really writes.
    for cid in ("item_id", "title", "description", "url", "image", "price", "availability", "seller_url"):
        assert oa[cid]["status"] == "pass", cid
    row = _get(client, "shop-a", "openai-products").json()["items"][0]
    assert row["seller_url"] == f"{ai_feeds.origin()}/s/shop-a/"        # the public storefront address
    assert oa["privacy"]["status"] == "warn" and oa["privacy"]["fix"]["tab"] == "documents"
    assert checks["summary"]["openai_acp"]["warn"] >= 1


def test_the_feed_names_the_seller_and_only_links_published_policies(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    row = _get(client, "shop-a", "openai-products").json()["items"][0]
    assert row["seller_name"] == "Acme Paints" and row["seller_url"].endswith("/s/shop-a/")
    assert "seller_privacy_policy" not in row and "seller_tos" not in row and "target_countries" not in row
    for ptype in ("PRIVACY_POLICY", "TERMS_OF_SERVICE"):
        r = client.put(f"{API}/stores/{sid}/documents/policies/{ptype}", headers=H,
                       json={"body_markdown": "# Policy\nText.", "published": True})
        assert r.status_code == 200, r.text
    client.post(f"{API}/stores/{sid}/shipping-zones", headers=H,
                json={"name": "US", "countries": ["US", "FR"], "currency": "USD", "rate_minor": 500,
                      "min_days": 2, "max_days": 5})
    client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H)
    row = _get(client, "shop-a", "openai-products").json()["items"][0]
    assert row["seller_privacy_policy"].endswith("/policies/privacy/") and row["seller_tos"].endswith("/policies/terms/")
    assert row["target_countries"] == ["FR", "US"]


# ── crawler counters ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("ua,family", [
    ("Mozilla/5.0 AppleWebKit/537.36 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", "OAI_SEARCHBOT"),
    ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot", "GPTBOT"),
    ("Mozilla/5.0 (compatible; Google-Extended)", "GOOGLE_EXTENDED"),
    ("Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "CLAUDEBOT"),
    ("Mozilla/5.0 (compatible; PerplexityBot/1.0)", "PERPLEXITYBOT"),
    ("python-requests/2.32", "OTHER_AGENT"), ("curl/8.5.0", "OTHER_AGENT"), ("SomeCrawler/2", "OTHER_AGENT"),
    ("Mozilla/5.0 (Windows NT 10.0) Chrome/130 Safari/537.36", "BROWSER_OR_UNKNOWN"), ("", "BROWSER_OR_UNKNOWN")])
def test_the_user_agent_falls_into_a_bounded_family(ua, family):
    assert dx.crawler_family(ua) == family and family in dx.BOT_FAMILIES


def test_public_requests_are_counted_by_family_and_class_and_keep_no_identity(client):
    sid = _store(client)
    _product(client, sid)
    secret_ua = "Mozilla/5.0 (compatible; GPTBot/1.1) private-token-abc123"
    assert _get(client, "shop-a", "openai-products", headers={"user-agent": secret_ua}).status_code == 404
    assert _get(client, "shop-a", "llms-txt", headers={"user-agent": secret_ua}).status_code == 404   # feeds still off
    _enable(client, sid)
    for _ in range(2):
        assert _get(client, "shop-a", "openai-products?utm=secret-q", headers={"user-agent": "ClaudeBot/1.0"}).status_code in (200, 404)
    assert _get(client, "shop-a", "ucp-profile").status_code == 200
    assert _get(client, "nosuchshop", "ucp-profile").status_code == 404

    dump = repr(_rows())
    assert "abc123" not in dump and "secret-q" not in dump and "testclient" not in dump.lower() and "127.0.0.1" not in dump
    cols = {k for r in _rows() for k in r}
    assert cols <= {"store_id", "tenant_id", "hour", "bot_family", "feed_kind", "status_class", "n", "last_seen"}
    assert {r["bot_family"] for r in _rows()} <= set(dx.BOT_FAMILIES)
    assert all(r["store_id"] == sid for r in _rows())                                  # the unknown slug counted nowhere

    s = _diag(client, sid).json()["crawlers"]
    gpt = next(f for f in s["24h"] if f["bot_family"] == "GPTBOT")
    assert gpt["requests"] == 2 and gpt["status_4xx"] == 2 and gpt["status_2xx"] == 0 and gpt["last_seen_at"]
    claude = next(f for f in s["7d"] if f["bot_family"] == "CLAUDEBOT")
    assert claude["requests"] == 2 and claude["status_2xx"] == 2
    assert s["counting_since"] and "any client can write" in s["note"]


def test_a_failing_counter_is_rolled_back_and_never_touches_the_response(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    assert _get(client, "shop-a", "ucp-profile", headers={"user-agent": "GPTBot/1"}).status_code == 200
    before = _rows()
    with _db_lock, _conn() as con:
        con.execute("CREATE TRIGGER boom BEFORE UPDATE ON ai_feed_crawler_hits_hourly "
                    "BEGIN SELECT RAISE(ABORT, 'no'); END")
    try:
        r = _get(client, "shop-a", "ucp-profile", headers={"user-agent": "GPTBot/1"})
        assert r.status_code == 200 and r.json()["version"]          # the feed answered anyway
        assert _rows() == before                                      # nothing half-written
    finally:
        with _db_lock, _conn() as con:
            con.execute("DROP TRIGGER boom")
    # The connection was left usable: the next hit counts normally.
    _get(client, "shop-a", "ucp-profile", headers={"user-agent": "GPTBot/1"})
    assert sum(r["n"] for r in _rows() if r["bot_family"] == "GPTBOT") == 2


def test_old_counters_are_pruned_hidden_from_reads_and_the_export(client):
    sid = _store(client)
    now = 1_800_000_000 - 1_800_000_000 % 50
    long_ago = now - dx.KEEP_SECONDS - 7200
    with _db_lock, _conn() as con:
        con.execute("INSERT INTO ai_feed_crawler_hits_hourly VALUES(?,?,?,?,?,?,?,?)",
                    (sid, "tenant-a", long_ago // 3600, "GPTBOT", "llms-txt", "2xx", 4, long_ago))
    # Expired rows are invisible before anything deletes them (an idle store, no write since).
    assert dx.export_store(sid, "tenant-a", now=now)["ai_feed_crawler_hits_hourly"] == []
    assert dx.crawler_summary(sid, "tenant-a", now=now)["counting_since"] is None
    assert len(_rows()) == 1
    # The next hit anywhere, at any second, prunes: no "divisible by 50" luck needed.
    dx.record_hit("shop-a", "llms-txt", "GPTBot", 200, now=now + 7)
    assert all(r["hour"] > long_ago // 3600 for r in _rows()) and len(_rows()) == 1


def test_the_export_is_not_capped(client):
    sid = _store(client)
    now = int(time.time())
    with _db_lock, _conn() as con:
        con.executemany("INSERT INTO ai_feed_crawler_hits_hourly VALUES(?,?,?,?,?,?,?,?)",
                        [(sid, "tenant-a", now // 3600 - h, fam, kind, st, 1, now)
                         for h in range(700) for fam in dx.BOT_FAMILIES for kind in ai_feeds.KINDS
                         for st in dx.STATUS_CLASSES][:20832])
    assert len(dx.export_store(sid, "tenant-a")["ai_feed_crawler_hits_hourly"]) == 20832


def test_a_hit_that_arrives_after_the_store_was_closed_leaves_no_row(client):
    sid = _store(client)
    _enable(client, sid)
    closure.purge_tenant("tenant-a")
    dx.record_hit("shop-a", "ucp-profile", "GPTBot", 200)
    assert _rows() == [] and sid


# ── refresh, preview, export, isolation ──────────────────────────────────────

def test_refresh_rebuilds_the_files_and_is_limited_to_ten_a_minute(client):
    sid = _store(client)
    _product(client, sid)
    off = client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H).json()
    assert off["rebuilt"] is False and off["last_refreshed_at"] is None
    _enable(client, sid)
    got = client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H).json()
    assert got["rebuilt"] is True and got["last_refreshed_at"] and got["counts"]["eligible_native"] == 1
    assert got["feeds"]["openai-products"]["items"] == 1
    codes = [client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H).status_code for _ in range(10)]
    assert codes.count(429) >= 1 and codes[0] == 200


def test_preview_returns_the_file_the_public_url_would_serve_even_while_it_is_off(client):
    sid = _store(client)
    _product(client, sid)
    for kind in ai_feeds.KINDS:
        r = client.get(f"{API}/stores/{sid}/ai-feeds/preview/{kind}", headers=H)
        assert r.status_code == 200 and r.json()["bytes"] > 10 and r.json()["truncated"] is False, kind
    assert _get(client, "shop-a", "ucp-catalog").status_code == 404                  # still private
    assert client.get(f"{API}/stores/{sid}/ai-feeds/preview/robots-txt", headers=H).status_code == 404
    assert "Paint" in client.get(f"{API}/stores/{sid}/ai-feeds/preview/openai-products", headers=H).json()["body"]


def test_another_seller_reads_and_changes_nothing(client):
    sid = _store(client)
    _product(client, sid)
    for method, path in (("get", f"/stores/{sid}/ai-feeds/diagnostics"), ("post", f"/stores/{sid}/ai-feeds/refresh"),
                         ("get", f"/stores/{sid}/ai-feeds/preview/llms-txt")):
        assert getattr(client, method)(API + path, headers=OTHER).status_code == 404, path
    assert _diag(client, "no-such-store").status_code == 404


def test_every_new_seller_route_requires_the_store_owner():
    from warden.m2m_store.api import require_store_owner, router
    seen = 0
    for r in router.routes:
        p = getattr(r, "path", "")
        if "/ai-feeds/" in p:
            seen += 1
            assert any(d.call is require_store_owner for d in r.dependant.dependencies), p
    assert seen == 3


def test_the_counters_are_in_the_export_and_gone_after_closure(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    _get(client, "shop-a", "ucp-profile", headers={"user-agent": "PerplexityBot/1"})
    other = _store(client, slug="shop-b", tenant="tenant-b")
    _enable(client, other, tenant="tenant-b")
    _get(client, "shop-b", "ucp-profile", headers={"user-agent": "GPTBot/1"})
    export = closure.export_tenant("tenant-a")["stores"][0]["ai_feed_crawler_hits_hourly"]
    assert export and {e["bot_family"] for e in export} == {"PERPLEXITYBOT"}
    assert set(export[0]) == {"hour_utc", "bot_family", "feed_kind", "status_class", "requests"}
    assert closure.purge_tenant("tenant-a")["ai_feed_crawler_hits"] >= 1
    assert [r["store_id"] for r in _rows()] == [other]                                  # the other seller keeps theirs


def test_a_stranger_gets_404_before_the_refresh_limit_is_counted(client):
    sid = _store(client)
    _product(client, sid)
    for _ in range(15):
        assert client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=OTHER).status_code == 404
    # The owner's own budget was never touched by those calls.
    assert client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H).status_code == 200


def test_pruning_old_counters_uses_the_hour_index(client):
    _store(client)
    with _db_lock, _conn() as con:
        plan = " ".join(r[3] for r in con.execute(
            "EXPLAIN QUERY PLAN DELETE FROM ai_feed_crawler_hits_hourly WHERE hour < ?", (1,)))
    assert "ix_ai_crawler_hour" in plan and "SCAN" not in plan.replace("SEARCH", "")


def test_the_mcp_check_needs_both_the_visibility_and_the_feeds_switch_like_the_handler(client):
    sid = _store(client)
    _product(client, sid)
    def mcp() -> str:
        return _by_id(_diag(client, sid).json()["checks"]["google_ucp"])["mcp"]["status"]

    assert mcp() == "warn"                                           # feeds off
    _enable(client, sid)
    assert mcp() == "pass"                                           # both on: the handler answers
    assert client.post(f"{API}/storefront/shop-a/agent/chat", json={"session_id": "0123456789abcdef", "message": "paint"}).status_code == 200
    client.patch(f"{API}/stores/{sid}", json={"active": False}, headers=H)
    assert mcp() == "warn"                                           # hidden from buyers: the handler is a 404
    assert client.post(f"{API}/storefront/shop-a/agent/chat", json={"session_id": "0123456789abcdef", "message": "paint"}).status_code == 404


def test_a_product_cut_by_the_row_cap_is_listed_with_a_capacity_reason(client, monkeypatch):
    sid = _store(client)
    ids = [_product(client, sid, name=f"Ready {n}") for n in range(3)]
    _enable(client, sid)
    monkeypatch.setattr(ai_feeds, "MAX_ITEMS", 2)
    got = _diag(client, sid).json()["excluded"]
    assert got["total"] == 1
    assert "The feed is full (2 rows)" in got["items"][0]["missing_reasons"][0]
    in_feed = {i["id"] for i in _get(client, "shop-a", "ucp-catalog").json()["items"]}
    assert len(in_feed) == 2 and got["items"][0]["product_id"] not in in_feed and set(ids) == in_feed | {got["items"][0]["product_id"]}


def test_a_refresh_is_a_success_only_when_the_cache_holds_the_fresh_files(client, monkeypatch):
    sid = _store(client)
    _product(client, sid, name="First")
    _enable(client, sid)
    _get(client, "shop-a", "ucp-catalog")                                   # warm the cache
    _product(client, sid, name="Second")
    # Invalidation silently fails (as it can on a Redis error): the old files would be served.
    monkeypatch.setattr(ai_feeds, "invalidate_store", lambda _sid: None)
    ok = client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H).json()
    assert ok["rebuilt"] is True and ok["feeds"]["ucp-catalog"]["items"] == 2
    assert len(_get(client, "shop-a", "ucp-catalog").json()["items"]) == 2  # fresh bodies were put back
    # The cache refuses the new files: the report must not claim success.
    monkeypatch.setattr(ai_feeds, "_cache_put", lambda *a, **k: None)
    _product(client, sid, name="Third")
    monkeypatch.setattr(ai_feeds, "_cache_get", lambda slug, kind: {"etag": "stale"})
    assert client.post(f"{API}/stores/{sid}/ai-feeds/refresh", headers=H).json()["rebuilt"] is False
