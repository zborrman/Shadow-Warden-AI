"""
/secrets/* acts on the caller's own tenant (audit 2026-12-22, B1).

The tenant came from an ``x_tenant_id`` query parameter that defaulted to
``"default"`` (the operator), so any key could list, sync, rotate or delete
another tenant's vaults. The HashiCorp connector also dialled any address a
tenant registered, and the ``env`` type listed the gateway's own variables.
"""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import warden.api.secrets as sec
import warden.auth_guard as ag
from warden.auth_guard import AuthResult

A = AuthResult(api_key="ka", tenant_id="tenant-a")


@pytest.fixture
def client(monkeypatch, tmp_path):
    from cryptography.fernet import Fernet

    monkeypatch.setenv("SECRETS_DB_PATH", str(tmp_path / "secrets.db"))
    monkeypatch.setenv("VAULT_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("ADMIN_KEY", raising=False)
    monkeypatch.setattr(sec, "tier_header_trusted", lambda: False)
    app = FastAPI()
    app.include_router(sec.router, prefix="/secrets")
    app.dependency_overrides[ag.require_api_key] = lambda: A
    return TestClient(app, raise_server_exceptions=False)


def test_another_tenant_cannot_be_named(client):
    assert client.get("/secrets/vaults", params={"x_tenant_id": "tenant-b"}).status_code == 403
    assert client.get("/secrets/vaults", params={"x_tenant_id": "default"}).status_code == 403


def test_own_tenant_is_used_without_a_parameter(client):
    vid = client.post(
        "/secrets/vaults",
        json={"vault_type": "hashicorp", "display_name": "v",
              "config": {"addr": "https://vault.example.com", "token": "t"}},
    ).json()["vault_id"]
    listed = client.get("/secrets/vaults").json()
    assert any(v["vault_id"] == vid for v in listed)


def test_env_vault_is_operator_only(client):
    resp = client.post("/secrets/vaults", json={"vault_type": "env", "display_name": "e"})
    assert resp.status_code == 403


@pytest.mark.parametrize("addr", ["http://127.0.0.1:8200", "http://169.254.169.254", "http://10.0.0.5"])
def test_vault_address_must_be_public(addr, monkeypatch):
    monkeypatch.setenv("NET_GUARD_ALLOW_PRIVATE", "false")
    from warden.net_guard import SSRFError
    from warden.secrets_gov.vault_connector import build_connector

    with pytest.raises(SSRFError):
        build_connector({"vault_id": "v", "vault_type": "hashicorp", "addr": addr, "token": "t"})


def test_no_master_key_refuses_instead_of_sealing_with_a_random_key(client, monkeypatch):
    monkeypatch.delenv("VAULT_MASTER_KEY", raising=False)
    resp = client.post(
        "/secrets/vaults",
        json={"vault_type": "hashicorp", "display_name": "v",
              "config": {"addr": "https://vault.example.com", "token": "t"}},
    )
    assert resp.status_code == 503
