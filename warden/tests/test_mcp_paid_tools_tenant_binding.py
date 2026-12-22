"""
warden/tests/test_mcp_paid_tools_tenant_binding.py

Every paid MCP tool reads or writes per-tenant rows keyed by a ``tenant_id``
keyword, and the gateway passed the caller's ``arguments`` to the handler as
``**kwargs``. A caller holding a valid key for tenant A could add
``"tenant_id": "tenant-b"`` and read or change tenant B's leads, tickets and
SAR drafts; a caller who named no tenant landed in ``"default"``, the
gateway's own rows.

The tenant now comes only from who the caller is: the API key (only the
operator may name another tenant), or, for a keyless caller who paid with a
signed identity, that identity. These tests run with authentication ON and
several tenants' keys, which the rest of the MCP suite does not.
"""
from __future__ import annotations

import hashlib
import os

import pytest

os.environ.setdefault("ALLOW_UNAUTHENTICATED", "true")
os.environ.setdefault("WARDEN_API_KEY", "")
os.environ.setdefault("REDIS_URL", "memory://")

from fastapi.testclient import TestClient  # noqa: E402

from warden.mcp.pricing import MCP_EXPOSED_TOOLS  # noqa: E402

_OPERATOR_KEY = "operator-" + "x" * 24
_KEY_A = "tenant-a-" + "a" * 24
_KEY_B = "tenant-b-" + "b" * 24
_DID = "did:shadow:" + "Q" * 32


def _kh(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _rpc(tool: str, arguments: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


@pytest.fixture()
def handler_spy(monkeypatch):
    """Every paid tool records the tenant it was asked to act on."""
    from warden.staff import tools as staff_tools

    calls: list[tuple[str, str | None]] = []
    for name in MCP_EXPOSED_TOOLS:
        async def _spy(_name=name, **kwargs):
            calls.append((_name, kwargs.get("tenant_id")))
            return {"ok": True}

        monkeypatch.setitem(staff_tools.STAFF_TOOL_HANDLERS, name, _spy)
    return calls


@pytest.fixture()
def client(monkeypatch, tmp_path):
    """Two customer keys and the operator key; payment gate off (production)."""
    from warden import auth_guard as ag
    from warden.main import app

    store = [
        ag._KeyEntry(key_hash=_kh(_KEY_A), tenant_id="tenant-a", label="", active=True),
        ag._KeyEntry(key_hash=_kh(_KEY_B), tenant_id="tenant-b", label="", active=True),
    ]
    monkeypatch.setattr(ag, "_VALID_KEY", _OPERATOR_KEY)
    monkeypatch.setattr(ag, "_KEYS_PATH", str(tmp_path / "keys.json"), raising=False)
    monkeypatch.setattr(ag, "_key_store", store, raising=False)
    monkeypatch.setattr(ag, "_key_store_loaded", True, raising=False)
    monkeypatch.setenv("X402_GATE_ENABLED", "false")
    return TestClient(app, raise_server_exceptions=False)


# ── A key holder ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("tool", sorted(MCP_EXPOSED_TOOLS))
def test_a_customer_cannot_read_another_tenants_records(client, handler_spy, tool):
    r = client.post(
        "/mcp/",
        json=_rpc(tool, {"tenant_id": "tenant-b"}),
        headers={"X-API-Key": _KEY_A},
    )
    body = r.json()
    assert "result" not in body
    assert body["error"]["code"] == -32602
    assert body["id"] == 11
    assert handler_spy == []


@pytest.mark.parametrize("arguments", [["x"], "tenant-b", 7])
def test_non_object_arguments_are_invalid_params_not_a_500(client, handler_spy, arguments):
    r = client.post(
        "/mcp/",
        json={"jsonrpc": "2.0", "id": 11, "method": "tools/call",
              "params": {"name": "crm_search", "arguments": arguments}},
        headers={"X-API-Key": _KEY_A},
    )
    assert r.status_code == 200
    assert r.json()["error"]["code"] == -32602
    assert handler_spy == []


def test_a_customer_who_names_no_tenant_acts_on_its_own(client, handler_spy):
    """Not on "default": that is the gateway's own rows."""
    r = client.post(
        "/mcp/", json=_rpc("crm_search", {"query": "acme"}), headers={"X-API-Key": _KEY_A}
    )
    assert r.json()["result"]["isError"] is False
    assert handler_spy == [("crm_search", "tenant-a")]


def test_a_customer_may_name_its_own_tenant(client, handler_spy):
    r = client.post(
        "/mcp/",
        json=_rpc("get_ticket", {"tenant_id": "tenant-b", "ticket_id": 1}),
        headers={"X-API-Key": _KEY_B},
    )
    assert r.json()["result"]["isError"] is False
    assert handler_spy == [("get_ticket", "tenant-b")]


def test_a_refused_claim_charges_nothing(client, handler_spy, monkeypatch):
    """The key decides before the payment gate runs."""
    from warden.mcp import gateway

    charged: list[str] = []

    async def _never(request, tool_name, version=None):
        charged.append(tool_name)
        return "agent", None

    monkeypatch.setattr(gateway, "_check_payment", _never)
    client.post(
        "/mcp/",
        json=_rpc("crm_upsert_lead", {"tenant_id": "tenant-b", "lead_id": 1, "notes": "x"}),
        headers={"X-API-Key": _KEY_A},
    )
    assert charged == []
    assert handler_spy == []


def test_the_operator_may_still_act_for_a_named_tenant(client, handler_spy):
    r = client.post(
        "/mcp/",
        json=_rpc("get_ticket", {"tenant_id": "tenant-b"}),
        headers={"X-API-Key": _OPERATOR_KEY},
    )
    assert r.json()["result"]["isError"] is False
    assert handler_spy == [("get_ticket", "tenant-b")]


# ── A keyless payer (payment gate on) ────────────────────────────────────────


@pytest.fixture()
def paid_as(monkeypatch, client):
    """Gate on; the payment gate reports the given identity as the payer."""
    from warden.mcp import gateway

    monkeypatch.setenv("X402_GATE_ENABLED", "true")

    def _set(agent_id: str | None):
        async def _paid(request, tool_name, version=None):
            return agent_id, None

        monkeypatch.setattr(gateway, "_check_payment", _paid)
        return client

    return _set


def test_a_signed_payer_acts_on_its_own_identity(paid_as, handler_spy):
    r = paid_as(_DID).post("/mcp/", json=_rpc("crm_search", {}))
    assert r.json()["result"]["isError"] is False
    assert handler_spy == [("crm_search", _DID)]


def test_a_signed_payer_cannot_name_another_tenant(paid_as, handler_spy):
    r = paid_as(_DID).post("/mcp/", json=_rpc("crm_search", {"tenant_id": "tenant-a"}))
    assert r.json()["error"]["code"] == -32602
    assert handler_spy == []


@pytest.mark.parametrize("payer", ["unknown", "l402", "anon", None])
def test_a_payer_without_an_identity_reaches_no_records(paid_as, handler_spy, payer):
    """The fail-open payment path must not run against "default"."""
    r = paid_as(payer).post("/mcp/", json=_rpc("get_ticket", {}))
    assert r.json()["error"]["code"] == -32602
    assert handler_spy == []


@pytest.fixture()
def payment_spy(monkeypatch, client):
    """Gate on; records each charge and reports the payer as _DID."""
    from warden.mcp import gateway

    monkeypatch.setenv("X402_GATE_ENABLED", "true")
    charged: list[str] = []

    async def _paid(request, tool_name, version=None):
        charged.append(tool_name)
        return _DID, None

    monkeypatch.setattr(gateway, "_check_payment", _paid)
    return charged


def test_a_payer_naming_another_tenant_is_not_charged(client, payment_spy, handler_spy):
    r = client.post("/mcp/", json=_rpc("crm_search", {"tenant_id": "tenant-a"}))
    assert r.json()["error"]["code"] == -32602
    assert payment_spy == []
    assert handler_spy == []


@pytest.fixture()
def signed_payer(monkeypatch, client):
    """Gate on; a real Ed25519-signed PAYMENT-SIGNATURE and a charge recorder.

    Only the payment gate is stubbed: the claim precheck runs the production
    signature extractor on the real header.
    """
    import base64
    import json
    import time
    import uuid

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from warden.marketplace.agent import pubkey_to_agent_id
    from warden.marketplace.x402_gate import _canonical_payment_msg
    from warden.mcp import gateway

    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
    did = pubkey_to_agent_id(pub_b64)
    nonce, issued_at = str(uuid.uuid4()), int(time.time())
    header = base64.b64encode(json.dumps({
        "agent_id": did,
        "public_key": pub_b64,
        "signature": base64.b64encode(
            priv.sign(_canonical_payment_msg(did, nonce, issued_at))
        ).decode(),
        "nonce": nonce,
        "issued_at": issued_at,
    }).encode()).decode()

    monkeypatch.setenv("X402_GATE_ENABLED", "true")
    charged: list[str] = []

    async def _paid(request, tool_name, version=None):
        charged.append(tool_name)
        return did, None

    monkeypatch.setattr(gateway, "_check_payment", _paid)
    return {"did": did, "header": header, "charged": charged}


def test_a_signed_payer_naming_its_own_did_is_charged_once(
    client, signed_payer, handler_spy
):
    r = client.post(
        "/mcp/",
        json=_rpc("crm_search", {"tenant_id": signed_payer["did"]}),
        headers={"PAYMENT-SIGNATURE": signed_payer["header"]},
    )
    assert r.json()["result"]["isError"] is False
    assert signed_payer["charged"] == ["crm_search"]
    assert handler_spy == [("crm_search", signed_payer["did"])]


def test_a_signed_payer_naming_another_tenant_is_refused_uncharged(
    client, signed_payer, handler_spy
):
    r = client.post(
        "/mcp/",
        json=_rpc("crm_search", {"tenant_id": "tenant-a"}),
        headers={"PAYMENT-SIGNATURE": signed_payer["header"]},
    )
    assert r.json()["error"]["code"] == -32602
    assert signed_payer["charged"] == []
    assert handler_spy == []
