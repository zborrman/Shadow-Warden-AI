"""
Gateway-wide settings are operator-only (audit 2026-12-22, K2).

`POST /api/config` and `POST /api/settings` rebind process-wide state: the
semantic threshold, strict mode and the default rate limit apply to every
tenant at once. Both used to accept any tenant API key, so one customer could
switch detection down for all of them. They now also require `X-Admin-Key`.
"""

from __future__ import annotations

import pytest

TENANT = {"X-API-Key": "tenant-key"}
GATEWAY = {"X-API-Key": "gateway-key"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    import hashlib
    import json

    import warden.auth_guard as ag

    # A customer key from the multi-key store (tenant "tenant-a"), and the
    # gateway's own single key (tenant "default", the operator).
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"keys": [{
        "key_hash": hashlib.sha256(b"tenant-key").hexdigest(),
        "tenant_id": "tenant-a",
    }]}))
    monkeypatch.setattr(ag, "_VALID_KEY", "gateway-key", raising=False)
    monkeypatch.setattr(ag, "_KEYS_PATH", str(keys), raising=False)
    monkeypatch.setattr(ag, "_key_store", [], raising=False)
    monkeypatch.setattr(ag, "_key_store_loaded", False, raising=False)
    monkeypatch.setenv("ADMIN_KEY", "operator-secret")

    from fastapi.testclient import TestClient

    import warden.main as m

    return TestClient(m.app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def _restore_gateway_state():
    import os

    from warden.gateway_state import gateway_state

    saved = {k: os.environ.get(k) for k in ("SEMANTIC_THRESHOLD", "STRICT_MODE")}
    yield
    gateway_state.reset()
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


@pytest.mark.parametrize(
    "path,body",
    [
        ("/api/config", {"semantic_threshold": 1.0, "strict_mode": False}),
        ("/api/config", {"rate_limit_per_minute": 1}),
        ("/api/settings", {"changes": {"semantic_threshold": 0.99}}),
        ("/api/settings", {"changes": {"strict_mode": False}}),
    ],
)
def test_tenant_key_cannot_change_global_settings(client, path, body):
    import os

    before = os.environ.get("SEMANTIC_THRESHOLD")
    resp = client.post(path, json=body, headers=TENANT)
    assert resp.status_code == 403, f"{path} accepted a tenant key: {resp.status_code}"
    assert os.environ.get("SEMANTIC_THRESHOLD") == before


def test_wrong_admin_key_is_refused(client):
    resp = client.post(
        "/api/config",
        json={"strict_mode": False},
        headers={**TENANT, "X-Admin-Key": "guess"},
    )
    assert resp.status_code == 403


def test_operator_can_still_change_settings(client):
    headers = {**TENANT, "X-Admin-Key": "operator-secret"}
    assert client.post("/api/config", json={}, headers=headers).status_code == 200
    assert (
        client.post("/api/settings", json={"changes": {}}, headers=headers).status_code
        == 200
    )


def test_reads_stay_available_to_tenants(client):
    assert client.get("/api/config", headers=TENANT).status_code == 200


def test_the_gateway_key_is_the_operator(client):
    """SOVA's update_config tool and the internal Settings page call with the
    gateway's own key and no X-Admin-Key; they must keep working."""
    assert client.post("/api/config", json={}, headers=GATEWAY).status_code == 200
    assert (
        client.post("/api/settings", json={"changes": {}}, headers=GATEWAY).status_code
        == 200
    )
