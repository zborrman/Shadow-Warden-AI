"""
Plan-gated routes act on the caller's own data (audit 2026-12-22, S8).

The routers below had a plan gate and nothing else: any key on the right plan
could read or change another tenant's on-chain mandates, budget approvals and
incidents, or another community's training records, prompts and supplier
assessments, by naming their id.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import warden.api.communities_v2 as cv2
import warden.auth_guard as ag
from warden.auth_guard import AuthResult

A = AuthResult(api_key="ka", tenant_id="tenant-a")
_ROLES = {("c-own", "tenant-a"): "admin"}


def _client(monkeypatch, *routers) -> TestClient:
    monkeypatch.delenv("ADMIN_KEY", raising=False)
    monkeypatch.setattr(ag, "tier_header_trusted", lambda: False)
    monkeypatch.setattr(
        cv2, "_caller_role",
        lambda cid, tid: (_ROLES.get((cid, tid)), SimpleNamespace(visibility="private")),
    )
    app = FastAPI()
    for r in routers:
        app.include_router(r)
        for route in r.routes:
            for dep in getattr(route, "dependencies", []):
                if dep.dependency is not ag.require_api_key:
                    app.dependency_overrides[dep.dependency] = lambda: None
    app.dependency_overrides[ag.require_api_key] = lambda: A
    return TestClient(app, raise_server_exceptions=False)


def test_foreign_onchain_mandate_reads_as_missing(monkeypatch):
    import warden.blockchain.api as web3
    import warden.blockchain.mandate_contract as mc

    calls: list[str] = []

    class _Contract:
        def get(self, mid):
            return {"tenant_id": "tenant-b"} if mid == "m-foreign" else {"tenant_id": "tenant-a"}

        def execute_payment(self, **kw):
            calls.append("pay")
            return {"success": True}

        def revoke(self, mid):
            calls.append("revoke")
            return {"success": True}

    monkeypatch.setattr(mc, "MandateContract", _Contract)
    c = _client(monkeypatch, web3.router)
    assert c.get("/web3/mandates/m-foreign").status_code == 404
    assert c.post("/web3/mandates/m-foreign/execute",
                  json={"amount_usd": 5, "merchant": "x"}).status_code == 404
    assert c.delete("/web3/mandates/m-foreign").status_code == 404
    assert calls == []
    assert c.get("/web3/mandates/m-own").status_code == 200
    r = c.post("/web3/mandates/create", json={"mandate_id": "m", "tenant_id": "tenant-b",
                                              "max_amount_usd": 1})
    assert r.status_code == 403


def test_budget_approval_tenant_and_self_approval(monkeypatch, tmp_path):
    import warden.api.budget as budget_api
    import warden.financial.budget as fb

    recs = {"ap-foreign": {"tenant_id": "tenant-b", "requested_by": "bob"},
            "ap-own": {"tenant_id": "tenant-a", "requested_by": "alice"}}
    resolved: list[str] = []
    monkeypatch.setattr(fb, "get_approval", lambda aid, *a, **k: recs.get(aid))
    monkeypatch.setattr(fb, "resolve_approval",
                        lambda aid, by, ok, *a, **k: resolved.append(aid) or True)
    c = _client(monkeypatch, budget_api.router)
    body = {"reviewed_by": "carol", "approve": True}
    assert c.put("/financial/budget/approvals/ap-foreign", json=body).status_code == 404
    assert c.put("/financial/budget/approvals/ap-own",
                 json={"reviewed_by": "Alice", "approve": True}).status_code == 403
    assert resolved == []
    assert c.put("/financial/budget/approvals/ap-own", json=body).status_code == 200
    assert resolved == ["ap-own"]


def test_foreign_incident_reads_as_missing(monkeypatch):
    import warden.api.incident_register as inc_api
    import warden.communities.incident_register as inc

    monkeypatch.setattr(inc, "get_incident", lambda iid, *a, **k: {"tenant_id": "tenant-b"})
    seen: dict = {}
    monkeypatch.setattr(inc, "update_status",
                        lambda iid, st, **kw: seen.update(kw) or False)
    c = _client(monkeypatch, inc_api.router)
    assert c.get("/incidents/i1").status_code == 404
    c.put("/incidents/i1/status", json={"status": "resolved"})
    assert seen.get("tenant_id") == "tenant-a"


@pytest.mark.parametrize("method,path,kw", [
    ("get", "/training/programs", {"params": {"community_id": "c-foreign"}}),
    ("get", "/training/compliance-report", {"params": {"community_id": "c-foreign"}}),
    ("get", "/training/employees/e1", {"params": {"community_id": "c-foreign"}}),
    ("post", "/training/completions", {"json": {"program_id": "p", "community_id": "c-foreign",
                                                "employee_id": "e", "score": 1.0}}),
    ("get", "/prompt-library", {"params": {"community_id": "c-foreign"}}),
    ("get", "/prompt-library/stats", {"params": {"community_id": "c-foreign"}}),
    ("get", "/prompt-library/pr-foreign", {}),
    ("post", "/prompt-library/pr-foreign/use", {}),
    ("get", "/supplier-risk/assessments", {"params": {"community_id": "c-foreign"}}),
    ("get", "/supplier-risk/report/c-foreign", {}),
])
def test_foreign_community_records_are_refused(monkeypatch, method, path, kw):
    import warden.api.prompt_library as pl_api
    import warden.api.supplier_risk as sr_api
    import warden.api.training_records as tr_api
    import warden.communities.prompt_library as pl

    monkeypatch.setattr(pl, "get_prompt", lambda pid: {"community_id": "c-foreign"})
    c = _client(monkeypatch, tr_api.router, pl_api.router, sr_api.router)
    assert getattr(c, method)(path, **kw).status_code == 403
