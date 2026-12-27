"""
SEP routes check the caller's role in the community (audit 2026-12-22, S7).

Every /sep route acted on whatever community, peering, pod or transfer the
caller named, so any API key could read another community's document index,
revoke its peerings or decommission its pods. Obsidian share/feed took the
community from the request body the same way.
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

# tenant-a is admin of c-own, a plain member of c-member, nothing in c-foreign.
_ROLES = {("c-own", "tenant-a"): "admin", ("c-member", "tenant-a"): "member"}


@pytest.fixture
def client(monkeypatch):
    import warden.api.obsidian as obs
    import warden.api.sep as sep
    import warden.communities.data_pod as pods
    import warden.communities.knock as knock
    import warden.communities.peering as peering
    import warden.communities.sep as sepmod

    monkeypatch.delenv("ADMIN_KEY", raising=False)
    monkeypatch.setattr(ag, "tier_header_trusted", lambda: False)
    monkeypatch.setattr(
        cv2, "_caller_role",
        lambda cid, tid: (_ROLES.get((cid, tid)), SimpleNamespace(visibility="private")),
    )

    peerings = {
        "p-foreign": SimpleNamespace(initiator_community="c-foreign", target_community="c-other"),
        "p-own": SimpleNamespace(initiator_community="c-own", target_community="c-foreign"),
    }
    monkeypatch.setattr(peering, "get_peering", lambda pid: peerings.get(pid))
    monkeypatch.setattr(peering, "revoke_peering", lambda pid: True)
    monkeypatch.setattr(peering, "list_peerings", lambda **kw: [])
    monkeypatch.setattr(peering, "list_transfers", lambda **kw: [])
    monkeypatch.setattr(
        pods, "get_pod",
        lambda pid: {"pod-foreign": SimpleNamespace(community_id="c-foreign"),
                     "pod-own": SimpleNamespace(community_id="c-own")}.get(pid),
    )
    monkeypatch.setattr(pods, "decommission_pod", lambda pid: True)
    monkeypatch.setattr(pods, "list_pods", lambda cid: [])
    monkeypatch.setattr(knock, "get_knock", lambda t: SimpleNamespace(community_id="c-foreign"))
    monkeypatch.setattr(knock, "revoke_knock", lambda t: True)
    monkeypatch.setattr(sepmod, "list_ueciids", lambda **kw: [])
    monkeypatch.setattr(
        sepmod, "lookup_ueciid",
        lambda u: SimpleNamespace(community_id="c-foreign", ueciid=u, snowflake_id=1, entity_id="e",
                                  display_name="d", content_type="t", byte_size=1, created_at=""),
    )

    app = FastAPI()
    app.include_router(sep.router)
    app.include_router(obs.router, prefix="/obsidian")
    app.dependency_overrides[ag.require_api_key] = lambda: A
    # The Pro gate is a plan check, not what is under test here.
    for route in sep.router.routes:
        for dep in getattr(route, "dependencies", []):
            app.dependency_overrides[dep.dependency] = lambda: None
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize("method,path,kw", [
    ("get", "/sep/list", {"params": {"community_id": "c-foreign"}}),
    ("get", "/sep/search", {"params": {"community_id": "c-foreign", "q": "x"}}),
    ("get", "/sep/ueciid/SEP-1", {}),
    ("get", "/sep/pods", {"params": {"community_id": "c-foreign"}}),
    ("delete", "/sep/pods/pod-foreign", {}),
    ("post", "/sep/pods/pod-foreign/probe", {}),
    ("get", "/sep/peerings", {"params": {"community_id": "c-foreign"}}),
    ("get", "/sep/peerings/p-foreign", {}),
    ("delete", "/sep/peerings/p-foreign", {}),
    ("get", "/sep/peerings/p-foreign/transfers", {}),
    ("delete", "/sep/knock/tok", {}),
    ("get", "/sep/knock/pending", {"params": {"community_id": "c-foreign"}}),
    ("get", "/sep/audit-chain/c-foreign", {}),
    ("get", "/sep/audit-chain/c-foreign/export", {}),
    ("post", "/sep/pod-tag", {"json": {"entity_id": "e", "community_id": "c-foreign",
                                        "jurisdiction": "EU", "data_class": "GENERAL"}}),
    ("get", "/obsidian/feed", {"params": {"community_id": "c-foreign"}}),
])
def test_foreign_community_is_refused(client, method, path, kw):
    assert getattr(client, method)(path, **kw).status_code == 403


def test_member_cannot_do_admin_actions(client):
    assert client.get("/sep/pods", params={"community_id": "c-member"}).status_code == 403
    assert client.get("/sep/knock/pending", params={"community_id": "c-member"}).status_code == 403


def test_own_community_still_works(client):
    assert client.get("/sep/list", params={"community_id": "c-member"}).status_code == 200
    assert client.get("/sep/pods", params={"community_id": "c-own"}).status_code == 200
    assert client.delete("/sep/pods/pod-own").status_code == 200
    # A peering this community is a party to can be revoked by its admin.
    assert client.delete("/sep/peerings/p-own").status_code == 204


def test_obsidian_share_needs_membership(client):
    r = client.post("/obsidian/share", json={"content": "hello", "display_name": "n",
                                            "community_id": "c-foreign"})
    assert r.status_code == 403
