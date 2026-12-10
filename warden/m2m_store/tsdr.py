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

The element names follow the ST.96 trademark schema and were checked against live TSDR
answers on 2026-12-06 (serials 78787878 and 78787880). ``lookup()`` reports ``unavailable``
rather than guessing when an answer cannot be read, and reads a 404 as "no such mark" only
when the body says so.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time

import httpx

from warden.m2m_store import telemetry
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
_NOT_FOUND_TEXT = "data has not yet loaded"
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
# Confirmed against live TSDR answers on 2026-12-06 (docs/trademark-check-plan.md), so a
# date read from TSDR may raise a flag to critical. Set False to make it advisory again.
FIELDS_VERIFIED = True
_DATE = re.compile(r"^(\d{4})-?(\d{2})-?(\d{2})")


def _iso_date(text: str) -> str | None:
    """``2024-03-12``, ``2024-03-12T00:00:00`` or ``20240312`` as ``2024-03-12``."""
    m = _DATE.match(text.strip())
    return f"{m[1]}-{m[2]}-{m[3]}" if m else None


def parse_status(xml_bytes: bytes) -> dict:
    """The fields the check and the marks list use, from one ST.96 status document.

    ``mark``, ``status_text``, ``status_code``, ``registration_number``,
    ``registration_date``, ``application_date``, ``owner``, ``classes`` (Nice) and ``events`` (the
    prosecution history: date, code, description; at most ``MAX_EVENTS``). Element
    names were checked against live TSDR answers on 2026-12-06 (docs/trademark-check-plan.md);
    a missing element is simply absent (an abandoned application has no registration date).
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
    classes: list[int] = []
    for el in root.iter():
        local = _local_name(el.tag)
        if local == "GoodsServicesClassification":
            # Live ST96 (2026-12-07): one block per kind (Primary, Nice, Domestic); only the
            # Nice number is an international class.
            kind = num = ""
            for ch in el.iter():
                n = _local_name(ch.tag)
                if n == "ClassificationKindCode":
                    kind = (ch.text or "").strip()
                elif n == "ClassNumber":
                    num = (ch.text or "").strip()
            if kind == "Nice" and num.isdigit() and 1 <= int(num) <= 45 and int(num) not in classes:
                classes.append(int(num))
            continue
        if local == "MarkEvent":
            # Live ST96 (2026-12-06): date and category are direct children, but the code,
            # description and entry number sit one level down, under NationalMarkEvent.
            ev: dict[str, str] = {}
            for ch in el.iter():
                if ch is not el:
                    ev.setdefault(_local_name(ch.tag), (ch.text or "").strip())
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
    if classes:
        found["classes"] = sorted(classes)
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
                # Checked live 2026-12-06: an unknown serial answers 404 with this sentence;
                # a bad or inactive key answers 404 too, with "BACKEND RESPONSE STATUS: 404".
                # Only the first means "no such mark".
                head = resp.read()[:400].decode("utf-8", "replace").lower()
                if _NOT_FOUND_TEXT in head:
                    return {"status": "not_found"}
                record_failopen("tsdr", Reason.BACKEND_ERROR)
                return {"status": "unavailable",
                        "detail": "TSDR refused the request (check the API key)"}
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
        telemetry.tsdr_cached(cached)
        return cached

    if not _acquire(serial):
        # Someone else is fetching this serial right now; wait briefly for it.
        for _ in range(20):
            time.sleep(0.25)
            cached = _cache_get(serial)
            if cached is not None:
                telemetry.tsdr_cached(cached)
                return cached
        return {"status": "unavailable", "detail": "TSDR lookup busy, try again",
                "cache_source": "TSDR_LIVE"}
    try:
        if store_id:
            from warden.m2m_store import store_quota
            try:
                store_quota.enforce("tsdr", tenant_id, store_id, STORE_LIMITS)
            except store_quota.StoreQuotaError:
                telemetry.tsdr_lookup("rate_limited")
                raise
        result = _fetch(serial, client)
        if result["status"] in ("found", "not_found"):
            telemetry.tsdr_lookup("live_200")
        if result["status"] == "found":
            _cache_put(serial, result, CACHE_TTL_S)
        elif result["status"] == "not_found":
            _cache_put(serial, result, NOT_FOUND_TTL_S)
        return {**result, "cache_source": "TSDR_LIVE"}
    finally:
        _release(serial)
