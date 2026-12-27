"""
Routes that loaded another tenant's record by id (audit 2026-12-22, S6).

White-label settings, community posts, A2A tasks and agent approvals were read
or changed by id or by a ``tenant_id`` the caller typed. ``/api/stats`` and the
events stream summed or fanned out every tenant's traffic to any key. Each now
acts on the caller's own tenant; only the operator sees across tenants.
"""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import warden.auth_guard as ag
from warden.auth_guard import AuthResult

A = AuthResult(api_key="ka", tenant_id="tenant-a")


def _app(router, monkeypatch, prefix: str = "") -> TestClient:
    monkeypatch.delenv("ADMIN_KEY", raising=False)
    monkeypatch.setattr(ag, "tier_header_trusted", lambda: False)
    app = FastAPI()
    app.include_router(router, prefix=prefix)
    app.dependency_overrides[ag.require_api_key] = lambda: A
    return TestClient(app, raise_server_exceptions=False)


# ── white-label ───────────────────────────────────────────────────────────────

@pytest.fixture
def wl(monkeypatch):
    import warden.api.whitelabel as wl_mod

    return _app(wl_mod.router, monkeypatch)


@pytest.mark.parametrize("method,path", [
    ("get", "/whitelabel/tenant-b"),
    ("delete", "/whitelabel/tenant-b"),
    ("get", "/whitelabel/tenant-b/css"),
    ("get", "/whitelabel/tenant-b/caddy-snippet"),
])
def test_whitelabel_other_tenant_is_refused(wl, method, path):
    assert getattr(wl, method)(path).status_code == 403


def test_whitelabel_put_other_tenant_is_refused(wl):
    r = wl.put("/whitelabel/tenant-b", json={"brand_name": "x"})
    assert r.status_code == 403


@pytest.mark.parametrize("body", [
    {"domain": "evil.com\n  reverse_proxy attacker:80"},
    {"domain": "a b.com"},
    {"primary_color": "red; }"},
    {"custom_css": "</style><script>alert(1)</script>"},
    {"custom_css": "@import url(https://evil.example/x.css);"},
    {"logo_url": "javascript:alert(1)"},
    {"brand_name": "a\nb"},
])
def test_whitelabel_rejects_injection(wl, body):
    assert wl.put("/whitelabel/tenant-a", json=body).status_code == 422


# ── community posts ───────────────────────────────────────────────────────────

def test_community_post_tenant_comes_from_the_key(monkeypatch):
    import warden.api.community as com

    client = _app(com.router, monkeypatch)
    r = client.get("/community/posts/p1", params={"tenant_id": "tenant-b"})
    assert r.status_code == 403
    r = client.post("/community/posts/p1/comment", params={"tenant_id": "tenant-b"},
                    json={"author_id": "u1", "content": "hi"})
    assert r.status_code == 403


# ── A2A tasks ─────────────────────────────────────────────────────────────────

@pytest.fixture
def a2a(monkeypatch):
    import warden.protocols.a2a.api as a2a_mod

    tasks = {
        "t-own": {"task_id": "t-own", "tenant_id": "tenant-a", "state": "input-required"},
        "t-foreign": {"task_id": "t-foreign", "tenant_id": "tenant-b", "state": "input-required"},
    }
    monkeypatch.setattr(a2a_mod, "get_task", lambda tid: tasks.get(tid))
    monkeypatch.setattr(a2a_mod, "cancel_task", lambda tid: {**tasks[tid], "state": "canceled"})
    monkeypatch.setattr(a2a_mod, "append_message", lambda *a: True)
    return _app(a2a_mod.router, monkeypatch)


def test_a2a_foreign_task_reads_as_missing(a2a):
    assert a2a.get("/a2a/tasks/t-foreign").status_code == 404
    assert a2a.delete("/a2a/tasks/t-foreign").status_code == 404
    assert a2a.post("/a2a/tasks/t-foreign/resume",
                    json={"additional_input": {}}).status_code == 404
    assert a2a.post("/a2a/tasks/t-foreign/messages",
                    json={"role": "user", "content": "x"}).status_code == 404


def test_a2a_own_task_still_works(a2a):
    assert a2a.get("/a2a/tasks/t-own").status_code == 200
    assert a2a.delete("/a2a/tasks/t-own").status_code == 200


# ── agent approvals ───────────────────────────────────────────────────────────

@pytest.fixture
def approvals(monkeypatch):
    import warden.agent.approval as appr
    import warden.agent.master as master
    import warden.api.agent as agent_api

    records = {"tok-own": {"tenant_id": "tenant-a", "action": "rotate"},
               "tok-foreign": {"tenant_id": "tenant-b", "action": "rotate"},
               "tok-orphan": {"action": "rotate"}}
    resolved: list[str] = []
    monkeypatch.setattr(appr, "get_pending", lambda t: records.get(t))
    monkeypatch.setattr(master, "get_pending_approval", lambda t: records.get(t))
    monkeypatch.setattr(appr, "resolve", lambda t, ok: resolved.append(t) or True)
    monkeypatch.setattr(master, "resolve_approval", lambda t, ok: resolved.append(t) or True)
    client = _app(agent_api.router, monkeypatch)
    return client, resolved


@pytest.mark.parametrize("token", ["tok-foreign", "tok-orphan"])
def test_foreign_approval_cannot_be_resolved_or_read(approvals, token):
    client, resolved = approvals
    assert client.post(f"/agent/approve/{token}", params={"action": "approve"}).status_code == 404
    assert client.get(f"/agent/approve/{token}").status_code == 404
    assert resolved == []


def test_own_approval_resolves(approvals):
    client, resolved = approvals
    assert client.post("/agent/approve/tok-own", params={"action": "approve"}).status_code == 200
    assert resolved == ["tok-own"]


# ── /api/stats ────────────────────────────────────────────────────────────────

@pytest.fixture
def stats(monkeypatch):
    import warden.api.system as system

    monkeypatch.setattr(system, "tier_header_trusted", lambda: False)
    return _app(system.router, monkeypatch)


def test_stats_is_operator_only(stats):
    assert stats.get("/api/stats").status_code == 403


def test_stats_window_is_bounded(monkeypatch):
    import warden.api.system as system

    monkeypatch.setattr(system, "tier_header_trusted", lambda: True)
    client = _app(system.router, monkeypatch)
    monkeypatch.setattr(system, "tier_header_trusted", lambda: True)
    assert client.get("/api/stats", params={"hours": 100000}).status_code == 422
