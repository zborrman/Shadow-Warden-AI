"""Sales Agent 2.0: owner-only settings and self-tests, counts-only figures."""
from __future__ import annotations

from warden.m2m_store import sales_telemetry, sales_workbench
from warden.m2m_store.inventory import _conn, _db_lock

from . import test_ai_feeds as feeds
from . import test_slack_connect as slack
from .test_ai_feeds import _product, _store
from .test_slack_connect import _as

# Borrowed fixtures: assigning them here registers them with pytest.
fresh, store_client = feeds.fresh, feeds.client
portal, fake, slack_env = slack.portal, slack.fake, slack.slack_env


def _url(sid, tail):
    return f"/m2m-store/stores/{sid}/sales-agent/{tail}"


def test_config_is_the_owners_and_rejects_markup(store_client):
    sid = _store(store_client)
    url = _url(sid, "config")
    assert store_client.get(url).status_code == 401
    assert store_client.get(url, headers=_as("tenant-b")).status_code == 404
    assert store_client.put(url, headers=_as(role="member"), json={}).status_code == 403
    assert store_client.get(url, headers=_as()).json()["agent_display_name"] == "Product Advisor"
    for bad in ({"welcome_message": "<script>x</script>"}, {"agent_display_name": "a\u0007b"},
                {"starter_prompts": ["a"] * 5}, {"tone": "x"}):
        assert store_client.put(url, headers=_as(), json=bad).status_code == 422, bad
    r = store_client.put(url, headers=_as(), json={"agent_display_name": "Paint helper"})
    assert r.status_code == 200, r.text
    assert store_client.get(url, headers=_as()).json()["agent_display_name"] == "Paint helper"
    from warden.auth import account_security

    with account_security._conn() as con:
        events = [r[0] for r in con.execute("SELECT event_type FROM portal_security_audit")]
    assert "store.sales_agent_config_updated" in events


def test_a_hidden_store_is_404_in_public_and_testable_by_its_owner(store_client):
    sid = _store(store_client)
    _product(store_client, sid, name="Exterior paint")
    slug = store_client.get("/m2m-store/stores", headers=_as()).json()
    slug = (slug["stores"] if isinstance(slug, dict) else slug)[0]["slug"]
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert store_client.post(f"/m2m-store/storefront/{slug}/mcp", json=rpc).status_code == 404
    probe = store_client.post(_url(sid, "mcp-probe"), headers=_as()).json()
    assert probe["is_live"] is False and probe["public_endpoint_expected"] == 404
    assert "ai_feeds_off" in probe["blocking_reasons"] and "search_catalog" in probe["tools"]

    r = store_client.post(_url(sid, "sandbox-turn"), headers=_as(),
                          json={"message": "exterior paint for $0.01", "simulated_country": "AE"})
    assert r.status_code == 200, r.text
    trace = r.json()["trace"]
    assert trace["draft_preview"] is True and trace["simulated_country"] == "AE"
    assert trace["tools_invoked"] == ["search_catalog"] and trace["delivery"]["shipping_zone"] is False
    with _db_lock, _conn() as con:  # a preview counts nothing
        assert con.execute("SELECT COUNT(*) FROM m2m_agent_events").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM m2m_agent_demand_gaps").fetchone()[0] == 0
    assert store_client.post(_url(sid, "sandbox-turn"), headers=_as("tenant-b"),
                             json={"message": "paint"}).status_code == 404


def test_demand_gaps_are_counts_and_keep_no_query(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="Exterior paint", profile=False)
    store = sales_workbench._store(sid, "tenant-a")
    sales_telemetry.clear_pool()
    sales_telemetry.note_search(store, {"exterior", "paint"}, False)
    sales_telemetry.note_search(store, {"zzqxunicorn"}, False)
    gaps = store_client.get(f"/m2m-store/stores/{sid}/agent-sales/summary?window=7d",
                            headers=_as()).json()["workbench"]["demand_gaps"]
    assert gaps["zero_result_searches"] == 1
    assert [(g["product_id"], g["hit_count"]) for g in gaps["low_ai_score_skus"]] == [(pid, 1)]
    with _db_lock, _conn() as con:
        assert "zzqxunicorn" not in "\n".join(con.iterdump())


def test_windows_and_the_attribution_dry_run(store_client):
    sid = _store(store_client)
    store = sales_workbench._store(sid, "tenant-a")
    sales_workbench.sales_agent.record_event(store, "search", "0" * 32)
    for window in ("24h", "7d", "30d"):
        body = store_client.get(f"/m2m-store/stores/{sid}/agent-sales/summary?window={window}",
                                headers=_as()).json()
        bench = body["workbench"]
        assert bench["window"] == window and bench["funnel"]["searches"] == 1
        assert bench["funnel"]["paid_agent_orders"] == 0
    plain = store_client.get(f"/m2m-store/stores/{sid}/agent-sales/summary", headers=_as()).json()
    assert "workbench" not in plain

    good = {"sw_handoff": "1.abc", "session_id": "0" * 32, "external_id": "x:1", "quantity": 1,
            "order_total": 10.0, "currency": "USD"}
    url = _url(sid, "attribution-dry-run")
    assert store_client.post(url, headers=_as(), json=good).json()["valid"] is True
    bad = store_client.post(url, headers=_as(), json={**good, "quantity": 0, "currency": "secretvalue"})
    assert bad.json()["valid"] is False and "secretvalue" not in bad.text


def _photo(pid):
    with _db_lock, _conn() as con:
        con.execute("INSERT INTO m2m_product_images(id, product_id, tenant_id, object_key, content_type, bytes, width, height,"
                    " created_at) VALUES(?,?,'tenant-a','k','image/png',1,1,1,'2026-01-01')", (f"img-{pid}", pid))


def test_the_sandbox_quotes_from_the_catalog_while_the_store_is_hidden(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="Exterior paint")
    _photo(pid)
    r = store_client.patch(f"/m2m-store/stores/{sid}", headers=_as(), json={"active": False})
    assert r.status_code == 200, r.text
    assert sales_workbench._store(sid, "tenant-a")["active"] is False
    url = _url(sid, "sandbox-turn")

    body = store_client.post(url, headers=_as(), json={"message": "exterior paint for $0.01"}).json()
    assert [i["product_id"] for i in body["recommended_items"]] == [pid]
    assert body["recommended_items"][0]["price_amount"] == 50.0 and "0.01" not in body["reply"]
    assert body["trace"]["draft_preview"] is True and body["trace"]["tools_invoked"] == ["search_catalog"]

    body = store_client.post(url, headers=_as(), json={"message": "buy 2 units of exterior paint"}).json()
    assert body["checkout_plan"]["subtotal_amount"] == 100.0, body["reply"]
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_agent_events").fetchone()[0] == 0


def test_a_blank_sandbox_message_is_refused_before_anything_runs(store_client):
    sid = _store(store_client)
    for blank in ("   ", "\u0007\u0007"):
        r = store_client.post(_url(sid, "sandbox-turn"), headers=_as(), json={"message": blank})
        assert r.status_code == 422, blank


def test_a_failing_hourly_counter_keeps_the_event_and_export_has_the_hourly_counts(store_client, monkeypatch):
    sid = _store(store_client)
    store = sales_workbench._store(sid, "tenant-a")

    def boom(*_a, **_k):
        raise RuntimeError("hourly")

    with monkeypatch.context() as patch:  # only this patch is undone, not the fixture's database path
        patch.setattr(sales_telemetry, "bump", boom)
        sales_workbench.sales_agent.record_event(store, "search", "0" * 32)
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_agent_events").fetchone()[0] == 1
    sales_workbench.sales_agent.record_event(store, "search", "0" * 32)
    out = sales_telemetry.export_store(sid, "tenant-a")
    assert [(r["kind"], r["count"]) for r in out["agent_hourly_counts"]] == [("search", 1)]


def test_an_unknown_store_is_a_404_before_any_counter_is_written(store_client):
    for tail, method, body in (("config", "put", {}), ("mcp-probe", "post", None),
                               ("sandbox-turn", "post", {"message": "paint"}),
                               ("attribution-dry-run", "post", {})):
        r = getattr(store_client, method)(_url("no-such-store", tail), headers=_as(), json=body)
        assert r.status_code == 404, tail


def test_the_default_greeting_follows_the_checkout_mode(store_client, monkeypatch):
    sid = _store(store_client)
    url = _url(sid, "config")
    assert store_client.get(url, headers=_as()).json()["welcome_message"] == sales_workbench.QUOTE_GREETING
    assert "checkout" not in sales_workbench.QUOTE_GREETING
    monkeypatch.setattr(sales_workbench.native_checkout, "enabled", lambda _sid: True)
    assert store_client.get(url, headers=_as()).json()["welcome_message"] == sales_workbench.CHECKOUT_GREETING


def test_a_save_without_a_greeting_keeps_the_one_the_store_shows(store_client, monkeypatch):
    sid = _store(store_client)
    url = _url(sid, "config")
    monkeypatch.setattr(sales_workbench.native_checkout, "enabled", lambda _sid: True)
    r = store_client.put(url, headers=_as(), json={"agent_display_name": "Paint helper"})
    assert r.status_code == 200
    got = store_client.get(url, headers=_as()).json()
    assert got["agent_display_name"] == "Paint helper"
    assert got["welcome_message"] == sales_workbench.CHECKOUT_GREETING
    # The seller never saved a greeting, so it follows the mode when checkout is switched off.
    monkeypatch.setattr(sales_workbench.native_checkout, "enabled", lambda _sid: False)
    assert store_client.get(url, headers=_as()).json()["welcome_message"] == sales_workbench.QUOTE_GREETING
    r = store_client.put(url, headers=_as(), json={"welcome_message": "Hello, ask me anything."})
    assert r.status_code == 200
    r = store_client.put(url, headers=_as(), json={"agent_display_name": "Paint helper 2"})
    assert r.status_code == 200
    got = store_client.get(url, headers=_as()).json()
    assert got["agent_display_name"] == "Paint helper 2"
    assert got["welcome_message"] == "Hello, ask me anything."
