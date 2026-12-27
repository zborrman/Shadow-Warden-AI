"""
`/marketplace/analytics/query` returns only the caller's own rows (audit 2026-12-22, K3).

The text guard matched `col = '<own id>'` and then let the query through, so
`... WHERE buyer_agent = '<own id>' OR 1=1` returned every tenant's escrows; and
tables outside `_AGENT_SCOPED_TABLES` (credits, KYB records, messages) were read
with no filter at all. The statement now runs on an in-memory snapshot that holds
only the caller's rows from the agent-partitioned tables.
"""
from __future__ import annotations

import sqlite3
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import warden.auth_guard as ag
import warden.marketplace.actor_binding as ab
from warden.auth_guard import AuthResult

A = AuthResult(api_key="ka", tenant_id="tenant-a")
_OWNERS = {"did:a": "tenant-a", "did:b": "tenant-b"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    db = tmp_path / "mkt.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE marketplace_escrow (id TEXT, buyer_agent TEXT, seller_agent TEXT, amount REAL);
        INSERT INTO marketplace_escrow VALUES ('e1', 'did:a', 'did:x', 5),
                                              ('e2', 'did:b', 'did:x', 7),
                                              ('e3', 'did:y', 'did:a', 9);
        CREATE TABLE marketplace_credits (agent_id TEXT, balance REAL);
        INSERT INTO marketplace_credits VALUES ('did:b', 1000);
        """
    )
    con.commit()
    con.close()
    monkeypatch.setenv("MARKETPLACE_DB_PATH", str(db))
    monkeypatch.setattr(ab, "tier_header_trusted", lambda: False)
    monkeypatch.delenv("ADMIN_KEY", raising=False)
    monkeypatch.setattr(
        ab, "get_agent",
        lambda aid: SimpleNamespace(tenant_id=_OWNERS[aid]) if aid in _OWNERS else None,
    )
    monkeypatch.setattr(ab, "get_profile", lambda did: None)

    from warden.marketplace.api import router

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[ag.require_api_key] = lambda: A
    return TestClient(app, raise_server_exceptions=False)


def _query(client, sql, agent="did:a"):
    return client.post("/analytics/query", json={"sql": sql, "caller_agent_id": agent})


def test_or_1_eq_1_returns_only_own_rows(client):
    resp = _query(client, "SELECT id FROM marketplace_escrow WHERE buyer_agent = 'did:a' OR 1=1")
    assert resp.status_code == 200, resp.text
    assert sorted(r["id"] for r in resp.json()["rows"]) == ["e1", "e3"]


def test_unscoped_tables_are_not_reachable(client):
    body = _query(client, "SELECT * FROM marketplace_credits").json()
    assert body["rows"] == []
    assert "no such table" in body["error"]


def test_another_tenants_agent_is_refused(client):
    assert _query(client, "SELECT 1", agent="did:b").status_code == 403


def test_unknown_agent_is_refused(client):
    assert _query(client, "SELECT 1", agent="did:nobody").status_code == 404


def test_extensions_cannot_be_loaded(client):
    body = _query(client, "SELECT load_extension('x')").json()
    assert body["rows"] == []
    assert "error" in body
