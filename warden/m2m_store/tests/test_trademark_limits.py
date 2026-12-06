"""Production limits on the trademark module: bounded fallback cache, per-store quota on
live TSDR calls, a short negative cache, and a save limit on brand settings."""
from __future__ import annotations

import logging
import time

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warden.m2m_store import store_quota, tsdr

API = "/m2m-store"


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("M2M_STORE_DB_PATH", str(tmp_path / "m2m.db"))
    from warden import config
    monkeypatch.setattr(config.settings, "tsdr_api_key", "test-key", raising=False)
    monkeypatch.setattr(tsdr, "_redis", lambda: None)
    monkeypatch.setattr(store_quota, "_redis", lambda: None)
    tsdr._local.clear()
    store_quota._local.clear()
    from warden.m2m_store import inventory as inv_mod
    inv_mod._inventory = inv_mod.InventoryManager()
    yield
    tsdr._local.clear()
    store_quota._local.clear()
    from warden.db.connect import close_cached_connections
    close_cached_connections()


@pytest.fixture
def client():
    from warden.auth_guard import AuthResult, require_api_key
    from warden.m2m_store.api import require_store_owner, router

    app = FastAPI()
    app.include_router(router)

    def _auth(request: Request) -> AuthResult:
        return AuthResult(api_key="k", tenant_id=request.headers.get("X-Test-Tenant", "tenant-a"))

    app.dependency_overrides[require_api_key] = _auth
    app.dependency_overrides[require_store_owner] = _auth
    return TestClient(app)


def _store(client, tenant="tenant-a", slug="acme") -> str:
    r = client.post(f"{API}/stores", json={"slug": slug, "name": "Acme", "locales": ["en"]},
                    headers={"X-Test-Tenant": tenant})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _serial(i: int) -> str:
    return f"{97000000 + i:08d}"


# ── 1. the process fallback cache is bounded ──────────────────────────────────

def test_the_fallback_cache_cannot_outgrow_its_bound(caplog):
    caplog.set_level(logging.WARNING, logger="warden.m2m_store.tsdr")
    tsdr._last_fallback_warn = 0.0
    for i in range(tsdr.LOCAL_CACHE_MAX + 200):
        tsdr._cache_put(_serial(i), {"status": "found"}, 60)
    assert len(tsdr._local) <= tsdr.LOCAL_CACHE_MAX
    # The oldest entries were evicted; the newest are still served.
    assert tsdr._cache_get(_serial(0)) is None
    assert tsdr._cache_get(_serial(tsdr.LOCAL_CACHE_MAX + 199))["cache_source"] == "PROCESS_CACHE_12H"


def test_the_fallback_warns_once_without_a_serial(caplog):
    caplog.set_level(logging.WARNING, logger="warden.m2m_store.tsdr")
    tsdr._last_fallback_warn = 0.0
    for i in range(20):
        tsdr._cache_put(_serial(i), {"status": "found"}, 60)
    rows = [r for r in caplog.records if getattr(r, "tsdr_cache_fallback", False)]
    assert len(rows) == 1                                     # throttled, not one per call
    assert "tsdr_cache_fallback=true" in rows[0].getMessage()
    assert not any(_serial(i) in r.getMessage() for r in rows for i in range(20))


# ── 2. one store cannot spend the shared TSDR allowance ───────────────────────

def test_a_store_gets_ten_live_lookups_a_minute_then_429(client, monkeypatch):
    calls = []
    monkeypatch.setattr(tsdr, "_fetch", lambda s, c: calls.append(s) or {"status": "found", "record": {"mark": "X"}})
    sid = _store(client)
    for i in range(10):
        r = client.post(f"{API}/stores/{sid}/trademark-check",
                        json={"channel": "email", "serial_number": _serial(i)})
        assert r.status_code == 200, r.text
    r = client.post(f"{API}/stores/{sid}/trademark-check",
                    json={"channel": "email", "serial_number": _serial(10)})
    assert r.status_code == 429
    assert 1 <= int(r.headers["Retry-After"]) <= 60
    assert len(calls) == 10                                   # the refused one never reached TSDR
    # A serial answered from cache costs nothing, so it still works.
    again = client.post(f"{API}/stores/{sid}/trademark-check",
                        json={"channel": "email", "serial_number": _serial(0)})
    assert again.status_code == 200


def test_another_stores_quota_is_separate_and_cannot_be_burned_by_a_stranger(client, monkeypatch):
    monkeypatch.setattr(tsdr, "_fetch", lambda s, c: {"status": "found", "record": {}})
    a = _store(client, "tenant-a", "a")
    b = _store(client, "tenant-b", "b")
    for i in range(10):
        client.post(f"{API}/stores/{a}/trademark-check", json={"channel": "email", "serial_number": _serial(i)})
    assert client.post(f"{API}/stores/{a}/trademark-check",
                       json={"channel": "email", "serial_number": _serial(50)}).status_code == 429
    # tenant-b is not held back by tenant-a's use...
    assert client.post(f"{API}/stores/{b}/trademark-check", headers={"X-Test-Tenant": "tenant-b"},
                       json={"channel": "email", "serial_number": _serial(60)}).status_code == 200
    # ...and naming tenant-a's store as tenant-b is a 404 that spends nothing of tenant-a's.
    assert client.post(f"{API}/stores/{a}/trademark-check", headers={"X-Test-Tenant": "tenant-b"},
                       json={"channel": "email", "serial_number": _serial(70)}).status_code == 404


def test_the_watch_list_routes_are_limited_too(client, monkeypatch):
    monkeypatch.setattr(tsdr, "_fetch", lambda s, c: {"status": "found", "record": {"mark": "X"}})
    sid = _store(client)
    codes = [client.post(f"{API}/stores/{sid}/trademarks", json={"serial_number": _serial(i)}).status_code
             for i in range(11)]
    assert codes[:10] == [201] * 10 and codes[10] == 429


def test_the_hour_window_holds_after_the_minute_window_clears(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    for n in range(60):
        store_quota.enforce("tsdr", "t", "s", tsdr.STORE_LIMITS)
        if n % 10 == 9:
            now[0] += 61                                       # a minute passes every ten calls
    with pytest.raises(store_quota.StoreQuotaError) as exc:
        store_quota.enforce("tsdr", "t", "s", tsdr.STORE_LIMITS)
    assert exc.value.retry_after > 60                          # the hour, not the minute, is what blocks


class _FakeRedis:
    """Just the sorted-set calls store_quota makes."""

    def __init__(self):
        self.z: dict[str, dict[str, float]] = {}

    def zremrangebyscore(self, k, lo, hi):
        z = self.z.setdefault(k, {})
        for m in [m for m, s in z.items() if lo <= s <= hi]:
            del z[m]

    def zcard(self, k):
        return len(self.z.get(k, {}))

    def zrange(self, k, a, b, withscores=False):
        return sorted(self.z.get(k, {}).items(), key=lambda kv: kv[1])[a:b + 1]

    def zadd(self, k, mapping):
        self.z.setdefault(k, {}).update(mapping)

    def expire(self, k, s):
        pass


def test_the_redis_window_counts_and_refuses(monkeypatch):
    fake = _FakeRedis()
    monkeypatch.setattr(store_quota, "_redis", lambda: fake)
    for _ in range(10):
        store_quota.enforce("tsdr", "t", "s", tsdr.STORE_LIMITS)
    with pytest.raises(store_quota.StoreQuotaError) as exc:
        store_quota.enforce("tsdr", "t", "s", tsdr.STORE_LIMITS)
    assert 1 <= exc.value.retry_after <= 61
    assert fake.zcard("warden:storequota:tsdr:t:s:60") == 10   # the refused call was not recorded


def test_a_redis_fault_falls_back_to_the_process_window(monkeypatch):
    class Broken:
        def zremrangebyscore(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr(store_quota, "_redis", lambda: Broken())
    for _ in range(10):
        store_quota.enforce("tsdr", "t", "s", tsdr.STORE_LIMITS)
    with pytest.raises(store_quota.StoreQuotaError):
        store_quota.enforce("tsdr", "t", "s", tsdr.STORE_LIMITS)


# ── negative cache ────────────────────────────────────────────────────────────

def test_an_unknown_serial_is_remembered_for_ten_minutes(monkeypatch):
    calls = []
    monkeypatch.setattr(tsdr, "_fetch", lambda s, c: calls.append(s) or {"status": "not_found"})
    assert tsdr.NOT_FOUND_TTL_S == 600
    first = tsdr.lookup("97000001")
    second = tsdr.lookup("97000001")
    assert first["status"] == second["status"] == "not_found"
    assert second["cache_source"] == "PROCESS_CACHE_12H" and len(calls) == 1
    expires = tsdr._local["97000001"][0]
    assert 590 <= expires - time.time() <= 600
    # Past ten minutes it is asked again.
    tsdr._local["97000001"] = (time.time() - 1, tsdr._local["97000001"][1])
    tsdr.lookup("97000001")
    assert len(calls) == 2


def test_a_cached_404_does_not_spend_the_store_quota(monkeypatch):
    monkeypatch.setattr(tsdr, "_fetch", lambda s, c: {"status": "not_found"})
    for _ in range(30):
        tsdr.lookup("97000002", store_id="s", tenant_id="t")   # one live call, 29 cache hits
    tsdr.lookup("97000003", store_id="s", tenant_id="t")       # still room


# ── 3. brand settings saves ───────────────────────────────────────────────────

def test_brand_settings_saves_are_limited_per_store(client):
    sid = _store(client)
    other = _store(client, "tenant-b", "b")
    body = {"applicant_country": "US", "amazon_brand_name": "Acme"}
    codes = [client.put(f"{API}/stores/{sid}/brand-settings", json=body).status_code for _ in range(21)]
    assert codes[:20] == [200] * 20 and codes[20] == 429
    r = client.put(f"{API}/stores/{sid}/brand-settings", json=body)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    # Reading is not limited, another store is not affected, and a stranger naming this store
    # gets a 404 without using up its allowance.
    assert client.get(f"{API}/stores/{sid}/brand-settings").status_code == 200
    assert client.put(f"{API}/stores/{other}/brand-settings", headers={"X-Test-Tenant": "tenant-b"},
                      json=body).status_code == 200
    assert client.put(f"{API}/stores/{sid}/brand-settings", headers={"X-Test-Tenant": "tenant-b"},
                      json=body).status_code == 404


def test_the_brand_settings_quota_runs_off_the_event_loop(client, monkeypatch):
    # A Redis outage costs the quota a 5 s connect timeout; on the event loop that
    # would stall every other request on the worker.
    import asyncio

    def on_loop() -> bool:
        try:
            asyncio.get_running_loop()
            return True
        except RuntimeError:
            return False

    seen = []
    real = store_quota.enforce
    monkeypatch.setattr(store_quota, "enforce",
                        lambda *a, **k: seen.append(on_loop()) or real(*a, **k))
    sid = _store(client)
    r = client.put(f"{API}/stores/{sid}/brand-settings",
                   json={"applicant_country": "US", "amazon_brand_name": "Acme"})
    assert r.status_code == 200 and seen == [False]


def test_a_plain_miss_with_redis_healthy_is_not_reported_as_a_fallback(monkeypatch, caplog):
    class Healthy:
        def get(self, key):
            return None

    monkeypatch.setattr(tsdr, "_redis", lambda: Healthy())
    tsdr._last_fallback_warn = 0.0
    with caplog.at_level(logging.WARNING):
        assert tsdr._cache_get("00000001") is None
    assert not [r for r in caplog.records if getattr(r, "tsdr_cache_fallback", False)]


def test_a_redis_fault_on_read_is_reported_as_a_fallback(monkeypatch, caplog):
    class Broken:
        def get(self, key):
            raise ConnectionError("down")

    monkeypatch.setattr(tsdr, "_redis", lambda: Broken())
    tsdr._last_fallback_warn = 0.0
    with caplog.at_level(logging.WARNING):
        assert tsdr._cache_get("00000001") is None
    assert [r for r in caplog.records if getattr(r, "tsdr_cache_fallback", False)]
