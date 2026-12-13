"""Task 16B: scoped API keys on the store routes, billing details, usage meters.

Keys are minted at runtime; no key-shaped literal appears here.
"""
from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import warden.auth_guard as guard
import warden.portal_router as pr
from warden.db.connection import get_db
from warden.m2m_store import api
from warden.m2m_store import scoped_keys_and_billing as sk
from warden.m2m_store import storefront as sf


class _NoRows:
    def mappings(self):
        return self

    def all(self):
        return []

    def first(self):
        return None


class _DB:
    async def execute(self, *_a, **_k):
        return _NoRows()

    async def commit(self):
        return None


@pytest.fixture(autouse=True)
def store_env_16b(monkeypatch):
    from warden.m2m_store import plans

    monkeypatch.setenv("VAULT_MASTER_KEY", Fernet.generate_key().decode())
    # The mirror under warden/tests does not get the store-tests conftest.
    monkeypatch.setattr(plans, "DEFAULT_PLAN", "store_business")


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(api.router)
    app.include_router(pr.router, prefix="/portal")
    app.dependency_overrides[get_db] = lambda: _DB()
    return TestClient(app)


def _tenant() -> str:
    return "t16b-" + secrets.token_hex(6)


def _session(tenant: str, role: str = "owner") -> dict[str, str]:
    return {"Authorization": f"Bearer {pr._issue_access_token('u-' + tenant, tenant, role, '')}"}


def _key(tenant: str, **kw) -> dict[str, str]:
    made = sk.create_key(tenant, sk.CreateScopedApiKeyRequest(name="ci key", **kw))
    return {"X-API-Key": made["key"]}


def _store(client, tenant: str) -> str:
    slug = "s-" + secrets.token_hex(5)
    r = client.post("/m2m-store/stores", headers=_session(tenant), json={"name": "Shop", "slug": slug})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


# ── scopes ────────────────────────────────────────────────────────────────────

def test_every_store_route_has_a_scope_or_is_portal_only():
    def uses(dependant):
        return any(d.call is api.require_store_owner or uses(d) for d in dependant.dependencies)

    have = {f"{m} {r.path.partition('/m2m-store')[2]}"
            for r in api.router.routes if isinstance(r, APIRoute) and uses(r.dependant)
            for m in r.methods}
    assert have - set(sk.ROUTE_SCOPES) - set(sk.PORTAL_ONLY) == set()
    assert set(sk.ROUTE_SCOPES) - have == set()


def test_a_read_key_reads_its_own_tenant_and_cannot_write(client):
    tenant = _tenant()
    store = _store(client, tenant)
    other = _store(client, _tenant())
    key = _key(tenant, scopes=["catalog:read"])
    listed = client.get("/m2m-store/stores", headers=key)
    assert listed.status_code == 200
    ids = {s["id"] for s in listed.json()}
    assert store in ids and other not in ids
    denied = client.patch(f"/m2m-store/stores/{store}", headers=key, json={"name": "x2"})
    assert (denied.status_code, denied.json()["detail"]) == (403, "INSUFFICIENT_SCOPE")


def test_a_catalog_key_cannot_read_buyers_details(client):
    tenant = _tenant()
    store = _store(client, tenant)
    key = _key(tenant, scopes=["catalog:read"])
    for path in ("customers", "order-requests", "documents/private"):
        assert client.get(f"/m2m-store/stores/{store}/{path}", headers=key).status_code == 403, path


def test_a_key_cannot_start_a_trial(client):
    r = client.post("/m2m-store/plan/trial", headers=_key(_tenant()))
    assert (r.status_code, r.json()["detail"]) == (403, "INSUFFICIENT_SCOPE")


def test_a_store_key_stays_in_its_store(client):
    tenant = _tenant()
    a = _store(client, tenant)
    b = _store(client, tenant)
    key = _key(tenant, restricted_store_id=a)
    assert client.get(f"/m2m-store/stores/{a}/categories", headers=key).status_code == 200
    # another store, a tenant-wide list, and a route that names no store at all
    for path in (f"/m2m-store/stores/{b}/categories", "/m2m-store/stores", "/m2m-store/plan"):
        r = client.get(path, headers=key)
        assert (r.status_code, r.json()["detail"]) == (403, "STORE_SCOPE_MISMATCH"), path
    r = client.delete("/m2m-store/products/anything", headers=key)
    assert r.json()["detail"] == "STORE_SCOPE_MISMATCH"


def test_another_sellers_store_cannot_be_named(client):
    theirs = _store(client, _tenant())
    r = client.post("/portal/keys", headers=_session(_tenant()),
                    json={"name": "nope", "restricted_store_id": theirs})
    assert r.status_code == 404, r.text


# ── authentication ────────────────────────────────────────────────────────────

def test_a_wrong_secret_never_falls_through_to_the_gateway_guard(client):
    """With no master key the gateway guard accepts anything; a scoped key must not get there."""
    forged, _, _ = sk.generate_scoped_api_key("live")
    r = client.get("/m2m-store/stores", headers={"X-API-Key": forged})
    assert (r.status_code, r.json()["detail"]) == (401, "INVALID_KEY")


def test_the_gateway_key_still_works_on_store_routes(client, monkeypatch):
    master = secrets.token_hex(24)
    monkeypatch.setattr(guard, "_VALID_KEY", master)
    assert client.get("/m2m-store/stores", headers={"X-API-Key": master}).status_code == 200
    assert client.get("/m2m-store/stores", headers={"X-API-Key": "x" * 20}).status_code == 401


def _set(key_id: str, column: str, value: str) -> None:
    sql = {"expires_at": "UPDATE m2m_api_keys SET expires_at=? WHERE id=?",
           "grace_expires_at": "UPDATE m2m_api_keys SET grace_expires_at=? WHERE id=?"}[column]
    with sk._db_lock, sk._conn() as con:
        con.execute(sql, (value, key_id))


def _ago() -> str:
    return (datetime.now(UTC) - timedelta(seconds=1)).isoformat()


def test_an_expired_key_is_refused(client):
    tenant = _tenant()
    made = sk.create_key(tenant, sk.CreateScopedApiKeyRequest(name="short", expires_in_days=30))
    _set(made["id"], "expires_at", _ago())
    r = client.get("/m2m-store/stores", headers={"X-API-Key": made["key"]})
    assert (r.status_code, r.json()["detail"]) == (401, "KEY_EXPIRED")


def test_rolling_keeps_the_old_key_for_the_grace_window_only(client):
    tenant = _tenant()
    old = sk.create_key(tenant, sk.CreateScopedApiKeyRequest(name="roll me", scopes=["catalog:read"]))
    r = client.post(f"/portal/keys/{old['id']}/roll", headers=_session(tenant),
                    json={"grace_period_hours": 24})
    assert r.status_code == 201, r.text
    for k in (old["key"], r.json()["key"]):
        assert client.get("/m2m-store/stores", headers={"X-API-Key": k}).status_code == 200
    again = client.post(f"/portal/keys/{old['id']}/roll", headers=_session(tenant), json={})
    assert again.status_code == 409
    _set(old["id"], "grace_expires_at", _ago())
    gone = client.get("/m2m-store/stores", headers={"X-API-Key": old["key"]})
    assert (gone.status_code, gone.json()["detail"]) == (401, "KEY_REVOKED")


def test_rolling_with_no_grace_and_revoking_stop_at_once(client):
    tenant = _tenant()
    old = sk.create_key(tenant, sk.CreateScopedApiKeyRequest(name="now"))
    new = sk.roll_key(tenant, old["id"], 0)
    assert client.get("/m2m-store/stores", headers={"X-API-Key": old["key"]}).status_code == 401
    assert client.delete(f"/portal/keys/{new['id']}", headers=_session(tenant)).status_code == 204
    assert client.get("/m2m-store/stores", headers={"X-API-Key": new["key"]}).status_code == 401


def test_last_used_is_written_at_most_once_a_minute(client):
    tenant = _tenant()
    key = _key(tenant)
    client.get("/m2m-store/stores", headers=key)
    first = sk.list_keys(tenant)[0]["last_used_at"]
    client.get("/m2m-store/stores", headers=key)
    assert first and sk.list_keys(tenant)[0]["last_used_at"] == first


# ── management ────────────────────────────────────────────────────────────────

def test_key_management_needs_a_session_not_a_key(client):
    key = _key(_tenant())
    body = {"name": "escalate"}
    assert client.post("/portal/keys", headers=key, json=body).status_code == 401
    assert client.get("/m2m-store/billing/summary", headers=key).status_code == 401
    assert client.get("/m2m-store/billing/summary").status_code == 401
    assert client.put("/m2m-store/billing/tax-profile", json={}).status_code == 401
    member = _session(_tenant(), "member")
    assert client.post("/portal/keys", headers=member, json=body).status_code == 403


def test_another_sellers_key_is_not_found(client):
    theirs = sk.create_key(_tenant(), sk.CreateScopedApiKeyRequest(name="theirs"))
    me = _session(_tenant())
    assert client.post(f"/portal/keys/{theirs['id']}/roll", headers=me, json={}).status_code == 404
    assert client.delete(f"/portal/keys/{theirs['id']}", headers=me).status_code == 404


def test_the_list_never_returns_a_secret_and_the_log_keeps_only_the_prefix(client):
    from warden.auth import account_security as acct

    tenant = _tenant()
    made = client.post("/portal/keys", headers=_session(tenant), json={"name": "listed"}).json()
    listed = client.get("/portal/keys", headers=_session(tenant))
    assert made["key"] not in listed.text and "hmac" not in listed.text
    events = acct.list_events(tenant, "u-" + tenant, 5)
    assert events[0]["event_type"] == "apikey.created"
    assert events[0]["key_prefix"] == made["key_prefix"]
    assert made["key"] not in str(events)


def test_key_changes_are_rate_limited(client):
    head = _session(_tenant())
    codes = [client.post("/portal/keys", headers=head, json={"name": f"k{i}"}).status_code
             for i in range(21)]
    assert codes[:20] == [201] * 20 and codes[20] == 429


# ── billing ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("used", "limit", "level"), [
    (0, 10, "ok"), (7, 10, "ok"), (8, 10, "warning_80"), (10, 10, "exceeded_100"),
    (12, 10, "exceeded_100"), (5, None, "ok"),
])
def test_meter_levels(used, limit, level):
    meter = sk.build_quota_meter("m", "M", used, limit)
    assert meter.alert_level == level and 0 <= meter.percent <= 100


def test_the_summary_counts_the_tenants_own_things(client):
    tenant = _tenant()
    _store(client, tenant)
    with sk._db_lock, sk._conn() as con:
        sk.count_activity(con, tenant, "search")
        sk.count_activity(con, tenant, "search")
        sk.count_activity(con, tenant, "conversion")
    r = client.get("/m2m-store/billing/summary", headers=_session(tenant))
    assert r.status_code == 200, r.text
    body = r.json()
    meters = {m["key"]: m for m in body["meters"]}
    assert set(meters) == {"api_requests", "active_stores", "ai_ready_skus", "connected_sites",
                           "ip_lookups_today"}
    assert meters["active_stores"]["used"] == len(sf.list_stores(tenant)) == 1
    assert meters["ip_lookups_today"]["limit"] is None
    assert body["activity_30d"] == {"agent_searches": 2, "signed_handoffs": 0,
                                    "confirmed_conversions": 1}
    assert [p["id"] for p in body["plans"]] == ["starter", "individual", "community_business"]
    assert body["plan_id"] == "starter"


def test_the_tax_profile_is_normalized_and_validated(client):
    head = _session(_tenant())
    url = "/m2m-store/billing/tax-profile"
    ok = client.put(url, headers=head, json={"tax_id": " de 123456789 ", "country_code": "DE"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["tax_id"] == "DE 123456789"
    for bad in ({"tax_id": "!!"}, {"country_code": "ZZ"}, {"country_code": "deu"},
                {"billing_email": "not-an-email"}, {"unknown": 1}):
        assert client.put(url, headers=head, json=bad).status_code == 422, bad


def test_closing_removes_keys_and_billing_details(client):
    from warden.m2m_store import closure

    tenant = _tenant()
    made = sk.create_key(tenant, sk.CreateScopedApiKeyRequest(name="gone"))
    sk.save_profile(tenant, sk.BillingTaxProfileUpdate(legal_company_name="Acme"))
    exported = closure.export_tenant(tenant)
    assert exported["billing_profile"]["legal_company_name"] == "Acme"
    assert made["key"] not in str(exported) and "hmac" not in str(exported)
    closure.purge_tenant(tenant)
    assert sk.list_keys(tenant) == []
    assert client.get("/m2m-store/stores", headers={"X-API-Key": made["key"]}).status_code == 401


# ── follow-ups to review ──────────────────────────────────────────────────────

@pytest.mark.parametrize("bad", ["sw_" + "live_invalid", "SW_" + "TEST_" + "0" * 8, "sw_" + "live_" + "g" * 41])
def test_anything_shaped_like_our_key_but_malformed_is_a_401(client, bad):
    """With the gateway guard open (dev), a bad key must still not pass as the default tenant."""
    r = client.get("/m2m-store/stores", headers={"X-API-Key": bad})
    assert (r.status_code, r.json()["detail"]) == (401, "INVALID_KEY")


def test_the_grace_window_never_outlives_the_old_keys_expiry(client):
    tenant = _tenant()
    old = sk.create_key(tenant, sk.CreateScopedApiKeyRequest(name="short", expires_in_days=30))
    soon = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    _set(old["id"], "expires_at", soon)
    before = datetime.now(UTC)
    r = client.post(f"/portal/keys/{old['id']}/roll", headers=_session(tenant),
                    json={"grace_period_hours": 24})
    after = datetime.now(UTC)
    assert r.status_code == 201
    keys = {k["id"]: k for k in sk.list_keys(tenant)}
    assert keys[old["id"]]["grace_expires_at"] == soon
    # The replacement gets the old key's lifetime, counted from the roll.
    life = datetime.fromisoformat(soon) - datetime.fromisoformat(keys[old["id"]]["created_at"])
    assert before + life <= datetime.fromisoformat(keys[r.json()["id"]]["expires_at"]) <= after + life


def test_revoking_has_its_own_budget(client):
    head = _session(_tenant())
    made = [client.post("/portal/keys", headers=head, json={"name": f"k{i}"}) for i in range(21)]
    assert [m.status_code for m in made][-1] == 429             # issuing is exhausted
    ids = [m.json()["id"] for m in made if m.status_code == 201]
    assert client.delete(f"/portal/keys/{ids[0]}", headers=head).status_code == 204
    codes = [client.delete(f"/portal/keys/{i}", headers=head).status_code for i in ids[1:]]
    assert codes == [204] * 19                                  # 20 revokes in all, under 30


def test_a_catalog_key_gets_no_order_counts_from_the_summary(client):
    tenant = _tenant()
    url = f"/m2m-store/stores/{_store(client, tenant)}/agent-sales/summary"
    read = client.get(url, headers=_key(tenant, scopes=["catalog:read"]))
    assert read.status_code == 200, read.text
    assert not {"order_requests_24h", "orders_waiting"} & set(read.json())
    assert client.get(url, headers=_session(tenant)).json()["orders_waiting"] == 0
