"""A database written before Task 13/14 must answer every public route without an OperationalError.

The schema is applied lazily on a connection (`ddl_registry.ensure_schema`) and the added
columns of the connected-sites tables by `connected_sites._conn()`. A reader that goes round
either would fail on a store nobody has opened the Documents or Connected sites tabs for.
"""
# ruff: noqa: F811, F401
from __future__ import annotations

import pytest

from warden.db import ddl_registry
from warden.db.connect import close_cached_connections, open_db_readonly, open_persistent_db
from warden.m2m_store import connected_sites as cs
from warden.m2m_store import shop_productivity
from warden.m2m_store.inventory import _get_db_path

from .test_ai_feeds import API, _enable, _get, _item, _product, _site, _store, client, fresh
from .test_sales_agent import SESSION

TASK14_TABLES = ("m2m_store_settings", "m2m_store_policy_documents", "m2m_store_private_documents")
TASK18_TABLES = ("store_payment_configs", "checkout_sessions", "checkout_webhook_events", "checkout_aftercare",
                 "checkout_stock_debits", "checkout_pending_reversals")
TASK19_TABLES = ("m2m_product_variants", "m2m_product_category_links")
TASK20_TABLES = ("warehouse_locations", "warehouse_inventory", "fulfillment_shipments",
                 "warehouse_inbounds", "fulfillment_webhook_events", "fulfillment_stock_restorations",
                 "fulfillment_dispute_holds", "fulfillment_dispatch_due", "fulfillment_cancel_intents")
TASK21_TABLES = ("m2m_product_unit_economics",)
PRC_TABLES = ("ai_feed_crawler_hits_hourly", "m2m_cargo_documents", "m2m_cargo_closed")
TASK13_COLUMNS = (("m2m_connected_items", ("price_amount", "currency", "in_stock")),
                  ("m2m_connected_sites", ("default_currency", "currency_confirmed",
                                           # Catalog Pro PR-D: schedule, validators, last-read summary
                                           "auto_sync_minutes", "next_sync_at", "last_etag",
                                           "last_modified_header", "last_sync_status", "last_checked_at",
                                           "last_confirmed_at", "last_full_read_at", "last_parsed_count",
                                           "last_rejected_count", "last_errors_json", "last_verify_result",
                                           "last_verify_at")))


@pytest.fixture(autouse=True)
def no_slowapi_and_wide_plan_cold(monkeypatch):
    """The per-address slowapi decorator needs Redis; the schema under test does not."""
    from warden.limiter import limiter
    monkeypatch.setattr(limiter, "enabled", False)
    from warden.m2m_store import plans
    monkeypatch.setattr(plans, "DEFAULT_PLAN", "store_business")


def _make_cold() -> None:
    """Put the file back to what production had before #901 and #902."""
    close_cached_connections()
    # open_persistent_db applies the schema on open; the tables are dropped after, so the file ends cold.
    con = open_persistent_db("m2m_store", _get_db_path())
    for table in TASK14_TABLES + TASK18_TABLES + TASK19_TABLES + TASK20_TABLES + TASK21_TABLES + PRC_TABLES:
        con.execute(f"DROP TABLE IF EXISTS {table}")
    con.execute("DROP INDEX IF EXISTS idx_m2m_connected_sites_due")   # an indexed column cannot be dropped
    for table, cols in TASK13_COLUMNS:
        for col in cols:
            con.execute(f"ALTER TABLE {table} DROP COLUMN {col}")
    con.execute("DELETE FROM _warden_ddl_applied WHERE module IN ('store_documents','native_checkout','product_variants','storefront','fulfillment_3pl','shop_productivity','ai_feed_crawler','cargo_documents')")
    con.commit()
    con.close()
    ddl_registry.reset_memo()
    close_cached_connections()


def _columns(table: str) -> set[str]:
    con = open_db_readonly(_get_db_path(), row_factory=False)
    try:
        return {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
    finally:
        con.close()


def test_public_routes_survive_a_database_older_than_tasks_13_and_14(client):
    sid = _store(client)
    _product(client, sid)
    _enable(client, sid)
    site = _site(sid)
    _item(site, sid)
    _make_cold()
    assert "default_currency" not in _columns("m2m_connected_sites")
    assert not set(TASK14_TABLES + TASK18_TABLES + TASK19_TABLES + TASK20_TABLES + TASK21_TABLES + PRC_TABLES) & set(_tables())

    for kind in ("ucp-profile", "ucp-catalog", "openai-products", "llms-txt"):
        assert _get(client, "shop-a", kind).status_code == 200, kind
    assert client.get(f"{API}/storefront/shop-a/policies/returns").status_code == 404   # nothing published
    chat = client.post(f"{API}/storefront/shop-a/agent/chat", json={"session_id": SESSION, "message": "paint"})
    assert chat.status_code == 200, chat.text
    assert client.get(f"{API}/storefront/shop-a").status_code == 200
    assert client.get(f"{API}/catalog").status_code == 200
    assert client.get(f"{API}/stores/{sid}/connected-sites").status_code == 200

    # The first connection recreated what was missing; nothing is left half-migrated.
    assert set(TASK14_TABLES + TASK18_TABLES + TASK19_TABLES + PRC_TABLES) <= set(_tables())
    # The public feeds were read with the counter table missing: the hit was counted, not lost.
    assert _count_hits() >= 1
    for table, cols in TASK13_COLUMNS:
        assert set(cols) <= _columns(table)
    assert "idx_m2m_connected_sites_due" in _indexes()
    # A legacy site was stored with sync_interval_minutes=60 and never read on a schedule: the new
    # schedule column starts empty, so no existing site is read automatically after the upgrade.
    assert client.get(f"{API}/stores/{sid}/connected-sites").json()[0]["sync_interval_minutes"] is None
    assert cs.due_sites() == []


def _indexes() -> set[str]:
    con = open_db_readonly(_get_db_path(), row_factory=False)
    try:
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    finally:
        con.close()


def test_unit_economics_creates_its_own_table_on_a_cold_database(client):
    sid = _store(client)
    _make_cold()
    assert shop_productivity.economics(sid, "tenant-a") == {}
    assert set(TASK21_TABLES) <= set(_tables())


def test_the_connected_sites_columns_are_added_once_and_a_second_pass_changes_nothing(client):
    sid = _store(client)
    _site(sid)
    _make_cold()
    for _ in range(2):
        with cs._conn():
            pass
    assert {"default_currency", "currency_confirmed"} <= _columns("m2m_connected_sites")
    assert client.get(f"{API}/stores/{sid}/shipments").status_code == 200
    assert set(TASK20_TABLES) <= set(_tables())


def _count_hits() -> int:
    con = open_db_readonly(_get_db_path(), row_factory=False)
    try:
        return con.execute("SELECT COALESCE(SUM(n),0) FROM ai_feed_crawler_hits_hourly").fetchone()[0]
    finally:
        con.close()


def _tables() -> list[str]:
    con = open_db_readonly(_get_db_path(), row_factory=False)
    try:
        return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    finally:
        con.close()


def test_an_old_category_table_gains_the_catalog_columns(tmp_path, monkeypatch):
    from warden.db.connect import open_db
    from warden.m2m_store import categories, inventory, storefront

    path = str(tmp_path / "old_categories.db")
    with open_db("test_old_categories", path) as con:
        con.execute("CREATE TABLE m2m_categories (id TEXT PRIMARY KEY, store_id TEXT NOT NULL, tenant_id TEXT NOT NULL,"
                " parent_id TEXT NOT NULL DEFAULT '', slug TEXT NOT NULL, name TEXT NOT NULL,"
                " position INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,"
                    " deleted_at TEXT NOT NULL DEFAULT '')")
        con.execute("INSERT INTO m2m_categories VALUES('c','s','t','','a','A',0,'now','')")
    monkeypatch.setattr(inventory, "_get_db_path", lambda: path)
    monkeypatch.setattr(storefront, "_get_db_path", lambda: path)
    row = categories.rows("s")[0]
    assert row["collection_mode"] == "MANUAL" and row["is_visible"] is True
    assert row["card_archetype"] == ""  # an old category inherits, and so resolves to the default
    assert categories.links("s") == []
