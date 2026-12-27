"""
The /filter result cache is scoped to the tenant and the policy (audit 2026-12-22, B6).

Keyed on the content alone, one tenant's cached verdict (and its less-redacted
text and masking session id) was served to any other tenant, or to a stricter
request, that sent the same text.
"""
from __future__ import annotations

import pytest

import warden.cache as cache


class _FakeRedis:
    def __init__(self):
        self.store: dict[str, str] = {}

    def get(self, k):
        return self.store.get(k)

    def setex(self, k, _ttl, v):
        self.store[k] = v


@pytest.fixture
def fake(monkeypatch):
    r = _FakeRedis()
    monkeypatch.setattr(cache, "_get_client", lambda: r)
    return r


def test_another_tenant_misses(fake):
    a = cache.cache_scope("tenant-a", False, "full")
    b = cache.cache_scope("tenant-b", False, "full")
    cache.set_cached("hello", '{"allowed": true}', a)
    assert cache.get_cached("hello", a) == '{"allowed": true}'
    assert cache.get_cached("hello", b) is None


@pytest.mark.parametrize(
    "other",
    [("tenant-a", True, "full", None), ("tenant-a", False, "raw", None), ("tenant-a", False, "full", "B2B")],
)
def test_strict_policy_and_sector_change_the_key(fake, other):
    base = cache.cache_scope("tenant-a", False, "full")
    cache.set_cached("x", "{}", base)
    assert cache.get_cached("x", cache.cache_scope(*other)) is None


def test_old_content_only_entries_are_not_served(fake):
    import hashlib

    fake.store[cache._PREFIX + hashlib.sha256(b"x").hexdigest()] = '{"allowed": true}'
    assert cache.get_cached("x", cache.cache_scope("t", False, "full")) is None


def test_enum_policy_and_string_policy_match():
    from warden.schemas import RedactionPolicy

    assert cache.cache_scope("t", False, RedactionPolicy.FULL) == cache.cache_scope("t", False, "full")
