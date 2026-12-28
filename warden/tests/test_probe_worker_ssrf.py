"""
tcp / ssl / dns monitors dial only public addresses (audit 2026-12-22, S10).

The http probe already pinned a validated IP; the other three dialled or
resolved whatever host a tenant configured, so a monitor could map the
gateway's internal network.
"""
from __future__ import annotations

import asyncio

import pytest

import warden.workers.probe_worker as pw


@pytest.fixture(autouse=True)
def _strict(monkeypatch):
    monkeypatch.setenv("NET_GUARD_ALLOW_PRIVATE", "false")


@pytest.mark.parametrize("check_type,url", [
    ("tcp", "tcp://127.0.0.1:6379"),
    ("tcp", "tcp://169.254.169.254:80"),
    ("ssl", "https://10.0.0.5"),
    ("dns", "https://localhost"),
    ("tcp", "tcp://[::1]:5432"),
])
def test_internal_targets_are_not_dialled(monkeypatch, check_type, url):
    dialled: list = []

    async def _no_connect(*a, **k):
        dialled.append(a)
        raise AssertionError("must not connect")

    monkeypatch.setattr(asyncio, "open_connection", _no_connect)
    monkeypatch.setattr(pw.socket, "create_connection", lambda *a, **k: dialled.append(a))
    result = asyncio.run(pw._dispatch_probe({"url": url, "check_type": check_type}))
    assert result["is_up"] is False
    assert dialled == []


def test_tcp_connects_to_the_validated_ip(monkeypatch):
    monkeypatch.setattr(pw, "resolve_validated_ips", lambda url: ["93.184.216.34"])
    seen: list = []

    class _W:
        def close(self):
            return None

        async def wait_closed(self):
            return None

    async def _conn(host, port):
        seen.append((host, port))
        return object(), _W()

    monkeypatch.setattr(asyncio, "open_connection", _conn)
    result = asyncio.run(pw._dispatch_probe({"url": "tcp://example.com:8443", "check_type": "tcp"}))
    assert result["is_up"] is True
    assert seen == [("93.184.216.34", 8443)]
