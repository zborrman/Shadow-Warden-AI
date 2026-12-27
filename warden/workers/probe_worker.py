"""
warden/workers/probe_worker.py
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Async probe scheduler — runs all active monitors concurrently.

Each monitor is checked on its own interval (interval_s).
Results are written to probe_results (TimescaleDB hypertable) and
published to Redis Pub/Sub for real-time WebSocket push.

Check types:
  http  — GET request, checks status_code < 500
  ssl   — TLS handshake, returns days_until_expiry as status_code
  dns   — DNS resolution, latency in ms
  tcp   — TCP connect, checks port is open

Fails open: any probe exception is stored as is_up=False with error text.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import time
from datetime import UTC, datetime

from warden import cache
from warden.net_guard import (
    SSRFError,
    _select_pinned_ip,
    assert_public_url,
    resolve_validated_ips,
    send_pinned_async,
)
from warden.observability import Reason, record_failopen

log = logging.getLogger("warden.probe_worker")

_SCHEDULER_TICK_S = 5   # how often to check for due monitors
_PROBE_TIMEOUT_S  = 10  # per-probe HTTP/TCP timeout
_CLAIM_PREFIX     = "probe:claim:"
#: A claim outlives its bucket slightly, so a tick arriving late cannot re-probe
#: a bucket another worker already served.
_CLAIM_MARGIN_S   = 2.0


# ── Probe implementations ─────────────────────────────────────────────────────

_PROBE_HEADERS = {"User-Agent": "ShadowWarden-UptimeProbe/1.0 (+https://shadow-warden-ai.com)"}


async def _probe_http(url: str) -> dict:
    t0 = time.perf_counter()
    # SSRF guard: reject user-supplied URLs that resolve to internal/metadata
    # ranges, and disable redirects so a public URL cannot 3xx into one.
    try:
        assert_public_url(url)
    except SSRFError as exc:
        return {
            "is_up":       False,
            "status_code": None,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       f"blocked (SSRF guard): {exc}",
        }
    try:
        # Pin to the IP validated above so the connect can't re-resolve to an
        # internal host (TOCTOU). send_pinned_async re-validates + pins.
        resp = await send_pinned_async(
            "GET", url, headers=_PROBE_HEADERS, timeout=_PROBE_TIMEOUT_S, verify=True,
        )
        return {
            "is_up":       resp.status_code < 500,
            "status_code": resp.status_code,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       None,
        }
    except Exception as exc:
        return {
            "is_up":       False,
            "status_code": None,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       str(exc)[:200],
        }


async def _validated_ip(host: str) -> str:
    """One public IP for *host*, resolved once; raises SSRFError otherwise.

    The tcp, ssl and dns checks dialled or resolved whatever host a tenant
    configured, so a monitor could map the internal network (audit 2026-12-22,
    S10). They now connect to an IP that passed the same check the http probe
    uses, and never re-resolve.
    """
    target = f"https://[{host}]" if ":" in host else f"https://{host}"
    loop = asyncio.get_running_loop()
    ips = await loop.run_in_executor(None, resolve_validated_ips, target)
    return _select_pinned_ip(ips)


async def _probe_ssl(host: str, port: int = 443) -> dict:
    t0 = time.perf_counter()
    try:
        ip = await _validated_ip(host)
        ctx = ssl.create_default_context()
        loop = asyncio.get_running_loop()

        def _connect() -> int:
            with socket.create_connection((ip, port), timeout=_PROBE_TIMEOUT_S) as sock, \
                 ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
            expiry = datetime.strptime(str(cert["notAfter"]), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
            return (expiry - datetime.now(UTC)).days

        days_left = await loop.run_in_executor(None, _connect)
        return {
            "is_up":       days_left > 0,
            "status_code": days_left,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       f"Expires in {days_left}d" if days_left < 14 else None,
        }
    except Exception as exc:
        return {
            "is_up":       False,
            "status_code": None,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       str(exc)[:200],
        }


async def _probe_dns(host: str) -> dict:
    t0 = time.perf_counter()
    try:
        await _validated_ip(host)
        return {
            "is_up":       True,
            "status_code": 200,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       None,
        }
    except Exception as exc:
        return {
            "is_up":       False,
            "status_code": None,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       str(exc)[:200],
        }


async def _probe_tcp(host: str, port: int) -> dict:
    t0 = time.perf_counter()
    try:
        ip = await _validated_ip(host)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=_PROBE_TIMEOUT_S,
        )
        writer.close()
        await writer.wait_closed()
        return {
            "is_up":       True,
            "status_code": 200,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       None,
        }
    except Exception as exc:
        return {
            "is_up":       False,
            "status_code": None,
            "latency_ms":  round((time.perf_counter() - t0) * 1000, 2),
            "error":       str(exc)[:200],
        }


async def _dispatch_probe(monitor: dict) -> dict:
    """Route to the correct probe based on check_type."""
    from urllib.parse import urlparse
    url        = monitor["url"]
    check_type = monitor.get("check_type", "http")
    parsed     = urlparse(url)
    host       = parsed.hostname or url

    if check_type == "ssl":
        return await _probe_ssl(host, parsed.port or 443)
    elif check_type == "dns":
        return await _probe_dns(host)
    elif check_type == "tcp":
        return await _probe_tcp(host, parsed.port or 80)
    else:
        return await _probe_http(url)


# ── Result persistence + pub/sub ──────────────────────────────────────────────

async def _save_result(monitor: dict, result: dict) -> None:
    """Write probe result to TimescaleDB and publish to Redis."""
    import json
    now = datetime.now(UTC)

    try:
        from sqlalchemy import text

        from warden.db.connection import get_async_engine

        async with get_async_engine().begin() as conn:
            await conn.execute(
                text("""
                    INSERT INTO warden_core.probe_results
                        (time, monitor_id, tenant_id, is_up, status_code, latency_ms, error)
                    VALUES
                        (:time, :mid, :tid, :up, :sc, :lat, :err)
                """),
                {
                    "time": now,
                    "mid":  str(monitor["id"]),
                    "tid":  monitor["tenant_id"],
                    "up":   result["is_up"],
                    "sc":   result["status_code"],
                    "lat":  result["latency_ms"],
                    "err":  result["error"],
                },
            )
    except Exception as exc:
        log.warning("probe_worker: DB write failed for %s — %s", monitor["id"], exc)

    # Publish to Redis for WebSocket push (fail-open, sync client via executor)
    try:
        redis = cache._get_client()
        if redis is not None:
            payload = json.dumps({
                "monitor_id":  str(monitor["id"]),
                "is_up":       result["is_up"],
                "latency_ms":  result["latency_ms"],
                "status_code": result["status_code"],
                "error":       result["error"],
                "ts":          now.isoformat(),
            })
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                lambda: redis.publish(f"monitor:{monitor['id']}:result", payload),
            )
    except Exception as exc:
        log.debug("probe_worker: Redis publish failed — %s", exc)


async def _run_probe(monitor: dict) -> None:
    result = await _dispatch_probe(monitor)
    await _save_result(monitor, result)

    status = "UP" if result["is_up"] else "DOWN"
    log.debug(
        "probe %s [%s] %s  %sms",
        monitor.get("name") or monitor["url"],
        monitor["check_type"],
        status,
        result["latency_ms"],
    )


# ── Scheduler ─────────────────────────────────────────────────────────────────

#: monitor_id → the last interval bucket this process has already handled.
#: Purely a local optimisation to keep the 5s tick from re-querying Redis for a
#: bucket it has already resolved; the bucket itself is shared (see _bucket).
_last_bucket: dict[str, int] = {}


async def _load_monitors() -> list[dict]:
    """Fetch all active monitors from DB."""
    try:
        from sqlalchemy import text

        from warden.db.connection import get_async_engine

        async with get_async_engine().connect() as conn:
            rows = await conn.execute(
                text("SELECT id, tenant_id, name, url, interval_s, check_type "
                     "FROM warden_core.monitors WHERE is_active = TRUE")
            )
            return [dict(r._mapping) for r in rows]
    except Exception as exc:
        log.warning("probe_worker: failed to load monitors — %s", exc)
        return []


def _bucket(interval_s: float, now: float) -> int:
    """Which interval of wall-clock time ``now`` falls in.

    Wall clock, not ``time.monotonic()``: the bucket has to mean the same thing
    in every process, and monotonic clocks have a per-process epoch. All the
    workers share a container, so they share a clock.
    """
    return int(now // max(1.0, float(interval_s)))


async def _claim(monitor: dict, bucket: int, now: float) -> bool:
    """Return True if *this process* may probe ``monitor`` for ``bucket``.

    ``probe_scheduler()`` is spawned from ``main.py``'s lifespan, so it runs
    once per uvicorn worker. Production runs ``--workers 4``, and the schedule
    used to live in a module-level ``_last_run`` — per process — so all four
    independently found the same monitor due at the same second and probed it:
    four perfectly correlated samples per interval instead of one, four times
    the outbound traffic against our own public endpoints, and four times the
    hypertable rows. (Availability itself was unharmed — it is
    ``up_count / checks``, and duplicates cancel — but ``checks``/``up_count``
    were inflated 4x as absolute numbers.) Same shape as the split metrics
    registry: per-process state in a multi-worker deployment.

    The claim key therefore names the **bucket**, not just the monitor, and the
    TTL runs to the end of that bucket. Keying on the monitor alone and expiring
    on a fraction of the interval would leave the same bug one layer down: a
    worker restarting late in an interval has no local history, finds the
    monitor due at once, and — the earlier claim having already expired — probes
    a bucket that was served. A bucket is derived from the clock, so a restarted
    worker computes the same one its peers did and loses the claim, which is the
    point: no probe schedule survives only in a process's memory.

    Fails **open** — an unreachable Redis returns True and every worker probes,
    which is the pre-existing behaviour. On a monitoring path duplicated data
    beats absent data, and the fail-open is counted rather than only logged, so
    a Redis outage does not silently look like a working claim.
    """
    try:
        redis = cache._get_client()
        if redis is None:
            record_failopen("probe_claim", Reason.REDIS_UNAVAILABLE, None)
            return True

        interval = max(1.0, float(monitor["interval_s"]))
        remaining = (bucket + 1) * interval - now + _CLAIM_MARGIN_S
        ttl_ms = max(1000, int(remaining * 1000))
        key = f"{_CLAIM_PREFIX}{monitor['id']}:{bucket}"
        loop = asyncio.get_running_loop()
        won = await loop.run_in_executor(
            None, lambda: redis.set(key, "1", nx=True, px=ttl_ms)
        )
        return bool(won)
    except Exception as exc:
        record_failopen("probe_claim", Reason.BACKEND_ERROR, exc)
        log.debug("probe_worker: claim failed, probing anyway — %s", exc)
        return True


async def _scheduler_tick() -> None:
    """One pass: find monitors whose current bucket is unserved, claim, probe."""
    monitors = await _load_monitors()
    now = time.time()

    due: list[tuple[dict, int]] = []
    for m in monitors:
        bucket = _bucket(m["interval_s"], now)
        if _last_bucket.get(str(m["id"])) == bucket:
            continue
        due.append((m, bucket))
    if not due:
        return

    claimed = [m for m, bucket in due if await _claim(m, bucket, now)]
    # Record the bucket whether we won it or lost it: a loser that did not would
    # re-query Redis on every 5s tick for the rest of the interval.
    for m, bucket in due:
        _last_bucket[str(m["id"])] = bucket

    if claimed:
        tasks = [asyncio.create_task(_run_probe(m)) for m in claimed]
        await asyncio.gather(*tasks, return_exceptions=True)


async def probe_scheduler() -> None:
    """
    Main scheduler loop.

    Every SCHEDULER_TICK_S seconds, loads active monitors and launches probes
    for each monitor whose current interval bucket this process has claimed.
    Each probe runs in its own Task — concurrency is bounded by the number of
    active monitors.
    """
    log.info("probe_scheduler: starting (tick=%ds)", _SCHEDULER_TICK_S)
    while True:
        try:
            await _scheduler_tick()
        except Exception as exc:
            log.warning("probe_scheduler: tick error — %s", exc)

        await asyncio.sleep(_SCHEDULER_TICK_S)
