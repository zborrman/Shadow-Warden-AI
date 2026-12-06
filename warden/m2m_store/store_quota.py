"""Per-store sliding-window limits (Redis, with a bounded in-process fallback).

The gateway's per-IP limiter does not protect a *shared* upstream budget: one
seller behind many addresses can still spend all of it. This keys on the
seller's tenant + store instead. The key carries the tenant so that naming
another seller's store id cannot burn that seller's allowance.

On Redis trouble the process-local window still applies (per worker), and the fault is counted.
The Redis path is not one atomic script, so concurrent requests can overshoot
a window by a few; that is acceptable for abuse protection, not for billing.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import OrderedDict, deque
from typing import Any

from warden.observability import Reason, record_failopen

log = logging.getLogger("warden.m2m_store.store_quota")

_PREFIX = "warden:storequota:"


class BoundedMap(OrderedDict):
    """A dict that drops its oldest entry past ``maxsize`` (callers hold their own lock).

    Entries carry their own expiry where they need one; this only caps memory.
    """

    def __init__(self, maxsize: int) -> None:
        super().__init__()
        self.maxsize = maxsize

    def __setitem__(self, key: Any, value: Any) -> None:
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > self.maxsize:
            self.popitem(last=False)


_local: BoundedMap = BoundedMap(4096)
_lock = threading.Lock()


class StoreQuotaError(Exception):
    """A store spent its allowance; ``retry_after`` is whole seconds."""

    def __init__(self, scope: str, retry_after: int) -> None:
        super().__init__(f"too many {scope} requests for this store, retry in {retry_after}s")
        self.retry_after = retry_after


def _redis():
    from warden.cache import _get_client
    return _get_client()


def _hit_redis(r, base: str, limits: tuple[tuple[int, int], ...], now: float) -> int | None:
    """Retry-after seconds when over a limit, 0 when allowed (and recorded)."""
    worst = 0
    for window, cap in limits:
        key = f"{base}:{window}"
        r.zremrangebyscore(key, 0, now - window)
        if r.zcard(key) >= cap:
            oldest = r.zrange(key, 0, 0, withscores=True)
            wait = int(oldest[0][1] + window - now) + 1 if oldest else window
            worst = max(worst, max(1, wait))
    if worst:
        return worst
    member = f"{time.time_ns()}:{uuid.uuid4().hex[:8]}"
    for window, _cap in limits:
        key = f"{base}:{window}"
        r.zadd(key, {member: now})
        r.expire(key, window + 5)
    return 0


def _hit_local(base: str, limits: tuple[tuple[int, int], ...], now: float) -> int:
    with _lock:
        worst = 0
        dqs = []
        for window, cap in limits:
            dq = _local.get(f"{base}:{window}")
            if dq is None:
                dq = deque()
            while dq and dq[0] <= now - window:
                dq.popleft()
            if len(dq) >= cap:
                worst = max(worst, max(1, int(dq[0] + window - now) + 1))
            dqs.append((f"{base}:{window}", dq))
        if worst:
            return worst
        for key, dq in dqs:
            dq.append(now)
            _local[key] = dq
        return 0


def enforce(scope: str, tenant_id: str, store_id: str, limits: tuple[tuple[int, int], ...]) -> None:
    """Count one request for (scope, tenant, store); raise ``StoreQuotaError`` over a limit.

    ``limits`` is ``((window_seconds, max_requests), ...)``; every window must have room.
    """
    base = f"{_PREFIX}{scope}:{tenant_id}:{store_id}"
    now = time.time()
    r = _redis()
    if r is not None:
        try:
            wait = _hit_redis(r, base, limits, now)
            if wait:
                raise StoreQuotaError(scope, wait)
            return
        except StoreQuotaError:
            raise
        except Exception as exc:
            record_failopen("store_quota", Reason.REDIS_UNAVAILABLE, exc)
    wait = _hit_local(base, limits, now)
    if wait:
        raise StoreQuotaError(scope, wait)
