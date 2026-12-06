"""
warden/m2m_store/tsdr.py
────────────────────────
The USPTO's own record of a trademark, from TSDR (Trademark Status & Document
Retrieval), for the trademark notice check.

* Key: ``TSDR_API_KEY``, sent as the ``USPTO-API-KEY`` header. It is a TSDR
  key, not the Open Data Portal one, and it lives on the gateway only.
* Host: one constant. The serial number is checked as 8 digits before it goes
  into the path, so no caller input can steer the request.
* Answer: ST.96 XML, parsed with ``defusedxml`` (no entities, no DTD) after a
  2 MB cap. Only four fields are read, by local name.
* Cache: 12 hours per serial (TSDR allows 60 status reads a minute per key),
  in Redis when it is reachable, otherwise in this process. A short lock keeps
  a burst of identical requests to one upstream call.

The element names below follow the ST.96 trademark schema; they have not yet
been checked against a live TSDR answer (no key yet). ``lookup()`` reports
``unavailable`` rather than guessing when an answer cannot be read.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time

import httpx

from warden.m2m_store.store_quota import BoundedMap
from warden.observability import Reason, record_failopen

log = logging.getLogger("warden.m2m_store.tsdr")

TSDR_BASE = "https://tsdrapi.uspto.gov/ts/cd/casestatus/sn{serial}/info.xml"
CACHE_TTL_S = 43_200
NOT_FOUND_TTL_S = 600   # a 404 (unknown serial) is remembered briefly so junk input cannot spend the quota
LOCAL_CACHE_MAX = 1024
STORE_LIMITS = ((60, 10), (3600, 60))   # live TSDR calls per store: 10 a minute, 60 an hour
LOCK_TTL_S = 15
MAX_BYTES = 2_000_000
TIMEOUT_S = 10.0
_SERIAL = re.compile(r"^\d{8}$")
_PREFIX = "warden:tsdr:sn:"

# Process fallback for when Redis is down: bounded, so it cannot grow with the
# number of serials asked about. Each value carries its own (shorter) expiry.
_local: BoundedMap = BoundedMap(LOCAL_CACHE_MAX)
_local_lock = threading.Lock()
_last_fallback_warn = 0.0


def _warn_fallback() -> None:
    """One WARNING a minute while Redis is out; carries no serial and no tenant."""
    global _last_fallback_warn
    now = time.time()
    if now - _last_fallback_warn >= 60:
        _last_fallback_warn = now
        log.warning("TSDR cache is using process memory (Redis unavailable) tsdr_cache_fallback=true",
                    extra={"tsdr_cache_fallback": True})


class TsdrNotConfiguredError(RuntimeError):
    """No TSDR key on this gateway."""


def _key() -> str:
    from warden.config import settings
    return settings.tsdr_api_key


def configured() -> bool:
    return bool(_key())


def _redis():
    from warden.cache import _get_client
    return _get_client()


def _cache_get(serial: str) -> dict | None:
    """The cached answer with ``cache_source`` set, or None."""
    r = _redis()
    if r is not None:
        try:
            raw = r.get(_PREFIX + serial)
            if raw:
                return json.loads(raw) | {"cache_source": "REDIS_CACHE_12H"}
        except Exception as exc:
            record_failopen("tsdr_cache", Reason.REDIS_UNAVAILABLE, exc)
            _warn_fallback()
    else:
        _warn_fallback()
    # A plain miss with Redis healthy is not a fallback; the process cache is still
    # read, since answers written while Redis was out live only there.
    with _local_lock:
        hit = _local.get(serial)
        if hit and hit[0] > time.time():
            return json.loads(hit[1]) | {"cache_source": "PROCESS_CACHE_12H"}
    return None


def _cache_put(serial: str, value: dict, ttl: int) -> None:
    raw = json.dumps(value)
    r = _redis()
    if r is not None:
        try:
            r.set(_PREFIX + serial, raw, ex=ttl)
            return
        except Exception as exc:
            record_failopen("tsdr_cache", Reason.REDIS_UNAVAILABLE, exc)
    _warn_fallback()
    with _local_lock:
        _local[serial] = (time.time() + ttl, raw)


def _acquire(serial: str) -> bool:
    r = _redis()
    if r is None:
        return True
    try:
        return bool(r.set(_PREFIX + serial + ":lock", "1", nx=True, ex=LOCK_TTL_S))
    except Exception as exc:
        record_failopen("tsdr_cache", Reason.REDIS_UNAVAILABLE, exc)
        return True


def _release(serial: str) -> None:
    r = _redis()
    if r is not None:
        try:
            r.delete(_PREFIX + serial + ":lock")
        except Exception as exc:
            record_failopen("tsdr_cache", Reason.REDIS_UNAVAILABLE, exc)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


MAX_EVENTS = 50
# Flip to True only after the live probe in docs/trademark-check-plan.md has
# confirmed the element names parse_status() reads. Until then nothing read
# from TSDR may raise a flag to critical.
FIELDS_VERIFIED = False
_DATE = re.compile(r"^(\d{4})-?(\d{2})-?(\d{2})")


def _iso_date(text: str) -> str | None:
    """``2024-03-12``, ``2024-03-12T00:00:00`` or ``20240312`` as ``2024-03-12``."""
    m = _DATE.match(text.strip())
    return f"{m[1]}-{m[2]}-{m[3]}" if m else None


def parse_status(xml_bytes: bytes) -> dict:
    """The fields the check and the marks list use, from one ST.96 status document.

    ``mark``, ``status_text``, ``status_code``, ``registration_number``,
    ``registration_date``, ``application_date``, ``owner`` and ``events`` (the
    prosecution history: date, code, description; at most ``MAX_EVENTS``). The
    element names are unverified until a live probe with a TSDR key
    (docs/trademark-check-plan.md); a missing element is simply absent.
    """
    from defusedxml.ElementTree import fromstring

    if len(xml_bytes) > MAX_BYTES:
        raise ValueError("TSDR answer too large")
    root = fromstring(xml_bytes, forbid_dtd=True)
    wanted = {
        "MarkVerbalElementText": "mark",
        "MarkCurrentStatusExternalDescriptionText": "status_text",
        "MarkCurrentStatusCode": "status_code",
        "RegistrationNumber": "registration_number",
        "RegistrationDate": "registration_date",
        "ApplicationDate": "application_date",
        "EntityName": "owner",
    }
    found: dict = {}
    events: list[dict] = []
    for el in root.iter():
        local = _local_name(el.tag)
        if local == "MarkEvent":
            ev = {_local_name(ch.tag): (ch.text or "").strip() for ch in el}
            day = _iso_date(ev.get("MarkEventDate", ""))
            desc = ev.get("MarkEventDescriptionText", "")[:300]
            if day and desc and len(events) < MAX_EVENTS:
                events.append({"date": day, "code": ev.get("MarkEventCode", "")[:20],
                               "description": desc})
            continue
        name = wanted.get(local)
        if name and name not in found and el.text and el.text.strip():
            found[name] = el.text.strip()[:300]
    for k in ("registration_date", "application_date"):
        if k in found:
            day = _iso_date(found[k])
            if day:
                found[k] = day
            else:
                del found[k]
    for k in ("registration_number", "status_code"):
        if k in found:
            digits = re.sub(r"\D", "", found[k])
            if digits:
                found[k] = digits
            else:
                del found[k]
    if not found and not events:
        raise ValueError("No trademark fields in the TSDR answer")
    if events:
        found["events"] = sorted(events, key=lambda e: e["date"], reverse=True)
    return found


def _fetch(serial: str, client: httpx.Client | None) -> dict:
    url = TSDR_BASE.format(serial=serial)
    own = client is None
    c = client or httpx.Client(timeout=TIMEOUT_S, follow_redirects=False)
    try:
        with c.stream("GET", url, headers={"USPTO-API-KEY": _key(), "Accept": "application/xml"}) as resp:
            if resp.status_code == 404:
                return {"status": "not_found"}
            if resp.status_code == 429:
                record_failopen("tsdr", Reason.BACKEND_ERROR)
                return {"status": "unavailable",
                        "detail": "TSDR rate limit reached (60 a minute), try again shortly"}
            if resp.status_code != 200:
                record_failopen("tsdr", Reason.BACKEND_ERROR)
                return {"status": "unavailable", "detail": f"TSDR answered {resp.status_code}"}
            body = b""
            for chunk in resp.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    record_failopen("tsdr", Reason.PARSE_ERROR)
                    return {"status": "unavailable", "detail": "TSDR answer too large"}
        try:
            return {"status": "found", "record": parse_status(body)}
        except Exception as exc:
            record_failopen("tsdr", Reason.PARSE_ERROR, exc)
            return {"status": "unavailable", "detail": "TSDR answer could not be read"}
    except httpx.TimeoutException as exc:
        record_failopen("tsdr", Reason.TIMEOUT, exc)
        return {"status": "unavailable", "detail": "TSDR did not answer in time"}
    except httpx.HTTPError as exc:
        record_failopen("tsdr", Reason.NETWORK_ERROR, exc)
        return {"status": "unavailable", "detail": "TSDR could not be reached"}
    finally:
        if own:
            c.close()


def lookup(serial: str, client: httpx.Client | None = None, *, store_id: str = "",
           tenant_id: str = "") -> dict:
    """``{"status": found|not_found|unavailable, "record"?, "cache_source"}`` for one serial.

    ``cache_source`` is ``REDIS_CACHE_12H`` / ``PROCESS_CACHE_12H`` on a hit and
    ``TSDR_LIVE`` when TSDR was asked.

    Raises ``TsdrNotConfiguredError`` when no key is set, and ``StoreQuotaError`` when
    the caller's store has spent its live-call allowance (cache hits cost nothing).
    """
    if not _SERIAL.match(serial):
        raise ValueError("serial must be 8 digits")
    if not configured():
        raise TsdrNotConfiguredError("TSDR_API_KEY is not set")

    cached = _cache_get(serial)
    if cached is not None:
        return cached

    if not _acquire(serial):
        # Someone else is fetching this serial right now; wait briefly for it.
        for _ in range(20):
            time.sleep(0.25)
            cached = _cache_get(serial)
            if cached is not None:
                return cached
        return {"status": "unavailable", "detail": "TSDR lookup busy, try again",
                "cache_source": "TSDR_LIVE"}
    try:
        if store_id:
            from warden.m2m_store import store_quota
            store_quota.enforce("tsdr", tenant_id, store_id, STORE_LIMITS)
        result = _fetch(serial, client)
        if result["status"] == "found":
            _cache_put(serial, result, CACHE_TTL_S)
        elif result["status"] == "not_found":
            _cache_put(serial, result, NOT_FOUND_TTL_S)
        return {**result, "cache_source": "TSDR_LIVE"}
    finally:
        _release(serial)
