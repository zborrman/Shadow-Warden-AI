"""Trademark notice check: rules engine, TSDR client and the owner route."""
from __future__ import annotations

import json
from datetime import date

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warden.m2m_store import trademark_check as tc
from warden.m2m_store import tsdr

TODAY = date(2026, 12, 5)

ST96 = b"""<?xml version="1.0" encoding="UTF-8"?>
<ns2:TrademarkTransaction xmlns:ns1="http://www.wipo.int/standards/XMLSchema/ST96/Common"
    xmlns:ns2="http://www.wipo.int/standards/XMLSchema/ST96/Trademark">
  <ns2:TrademarkTransactionBody><ns2:TransactionContentBag><ns2:TransactionData>
    <ns2:TrademarkBag><ns2:Trademark>
      <ns1:ApplicationNumber><ns1:ApplicationNumberText>97123456</ns1:ApplicationNumberText></ns1:ApplicationNumber>
      <ns1:ApplicationDate>2023-02-01-05:00</ns1:ApplicationDate>
      <ns1:RegistrationDate>2024-03-12-04:00</ns1:RegistrationDate>
      <ns2:MarkCurrentStatusExternalDescriptionText>Registered.</ns2:MarkCurrentStatusExternalDescriptionText>
      <ns2:MarkRepresentation><ns2:MarkReproduction><ns2:WordMarkSpecification>
        <ns2:MarkVerbalElementText>ACME WIDGETS</ns2:MarkVerbalElementText>
      </ns2:WordMarkSpecification></ns2:MarkReproduction></ns2:MarkRepresentation>
      <ns2:ApplicantBag><ns2:Applicant><ns1:Contact><ns1:Name><ns1:EntityName>Acme Ltd</ns1:EntityName></ns1:Name></ns1:Contact></ns2:Applicant></ns2:ApplicantBag>
    </ns2:Trademark></ns2:TrademarkBag>
  </ns2:TransactionData></ns2:TransactionContentBag></ns2:TrademarkTransactionBody>
</ns2:TrademarkTransaction>"""


def _codes(result: dict) -> set[str]:
    return {f["code"] for f in result["flags"]}


def _check(**kw) -> dict:
    tsdr_result = kw.pop("tsdr", None)
    return tc.check_notice(tc.NoticeIn(**kw), tsdr_result, today=TODAY)


# ── Rules ─────────────────────────────────────────────────────────────────────

def test_the_publication_fee_scam_reads_as_likely_scam():
    r = _check(channel="email", sender_domain="billing@uspto-trademark-portal.org",
               amounts_usd=[495], stated_purpose="Publication fee for the trademark catalog",
               serial_number="97123456", tsdr={"status": "not_found"})
    assert r["risk"] == "likely_scam"
    assert {"LOOKALIKE_SENDER_DOMAIN", "AMOUNT_NOT_AN_OFFICIAL_FEE",
            "INVENTED_PUBLICATION_CATALOG_FEE", "SERIAL_NOT_IN_TSDR"} <= _codes(r)
    assert next(f for f in r["flags"] if f["code"] == "SERIAL_NOT_IN_TSDR")["severity"] == "warning"
    assert r["flags"][0]["severity"] == "critical"


def test_a_phone_call_asking_for_money_is_always_critical():
    r = _check(channel="phone_call", amounts_usd=[350])
    assert r["risk"] == "likely_scam"
    assert "PHONE_PAYMENT_DEMAND_NEVER_USPTO" in _codes(r)
    assert _check(channel="phone_call")["risk"] == "suspicious"


def test_a_uspto_sender_is_never_read_as_proof():
    r = _check(channel="email", sender_domain="TEAS@uspto.gov", amounts_usd=[350])
    assert r["risk"] == "no_red_flags_found"
    flag = next(f for f in r["flags"] if f["code"] == "SENDER_CLAIMS_USPTO")
    assert flag["severity"] == "info" and "forged" in flag["message"]
    assert "not a legal opinion" in r["note"]


@pytest.mark.parametrize("domain", [
    "uspto-gov.com", "usptogov.net", "us-pt0.org", "trademarkoffice-renewals.com",
    "xn--uspt-4na.gov", "uspto.gov.example.com",
])
def test_lookalike_domains_are_critical(domain):
    assert "LOOKALIKE_SENDER_DOMAIN" in _codes(_check(channel="email", sender_domain=domain))


def test_a_law_firm_with_trademark_in_its_name_is_not_a_lookalike():
    # A foreign owner's real notices come through a US attorney (37 CFR 2.11).
    r = _check(channel="email", sender_domain="docketing@acmetrademarks.com")
    assert r["risk"] == "suspicious"
    assert "LOOKALIKE_SENDER_DOMAIN" not in _codes(r)


def test_a_plain_other_domain_is_a_warning():
    r = _check(channel="email", sender_domain="lawfirm.example")
    assert r["risk"] == "suspicious" and "NON_GOV_SENDER_DOMAIN" in _codes(r)


def test_a_subdomain_of_uspto_is_the_uspto():
    assert tc.is_uspto_domain("email.uspto.gov")
    assert not tc.is_uspto_domain("fakeuspto.gov")


def test_payment_outside_uspto_is_critical():
    r = _check(channel="letter", payment_link_domain="https://pay-trademarks.example/x")
    assert "PAYMENT_OUTSIDE_USPTO" in _codes(r)
    assert "PAYMENT_OUTSIDE_USPTO" not in _codes(_check(channel="letter", payment_link_domain="fees.uspto.gov"))


@pytest.mark.parametrize(("amount", "classes", "official"), [
    (350, 1, True), (700, 2, True), (150, 1, True), (325, 1, True), (575, 1, True),
    (650, 1, True), (1300, 2, True), (450, 1, True), (495, 3, False), (349.99, 1, False),
    (250, 1, True), (2490, 1, False),
])
def test_amounts_are_compared_with_the_fee_table(amount, classes, official):
    r = _check(channel="letter", amounts_usd=[amount], classes=classes)
    assert ("AMOUNT_NOT_AN_OFFICIAL_FEE" not in _codes(r)) is official


def test_foreign_domicile_is_information_not_risk():
    r = _check(channel="letter", applicant_country="il")
    assert r["risk"] == "no_red_flags_found"
    assert "FOREIGN_DOMICILE_NEEDS_US_COUNSEL" in _codes(r)
    assert "FOREIGN_DOMICILE_NEEDS_US_COUNSEL" not in _codes(_check(channel="letter", applicant_country="US"))


def test_a_maintenance_demand_outside_every_window_is_flagged():
    # Registered 2024-03-12: the first Section 8 window opens 2029-03-12.
    r = _check(channel="letter", stated_purpose="Section 8 declaration due now",
               registration_date="2024-03-12")
    assert "MAINTENANCE_NOT_DUE" in _codes(r)
    assert "2029-03-12" in next(f for f in r["flags"] if f["code"] == "MAINTENANCE_NOT_DUE")["message"]


@pytest.mark.parametrize("registered", ["2021-06-01", "2016-09-01", "2016-12-20"])
def test_a_maintenance_demand_inside_a_window_is_not_flagged(registered):
    # 5-6 years (+6 months grace), and the 9-10 year renewal window.
    r = _check(channel="letter", stated_purpose="Renewal and Section 8", registration_date=registered)
    assert "MAINTENANCE_NOT_DUE" not in _codes(r)


def test_the_registration_date_can_come_from_tsdr():
    r = _check(channel="letter", stated_purpose="section 8 declaration",
               tsdr={"status": "found", "record": {"registration_date": "2024-03-12"}})
    assert "MAINTENANCE_NOT_DUE" in _codes(r)


@pytest.mark.parametrize(("field", "value"), [
    ("serial_number", "1234567"), ("serial_number", "9712345a"),
    ("sender_domain", "not a domain"), ("applicant_country", "ISR"),
    ("amounts_usd", [-1]), ("classes", 0),
])
def test_bad_input_is_refused(field, value):
    with pytest.raises(ValueError):
        tc.NoticeIn(channel="email", **{field: value})


def test_no_verdict_words_in_the_answer():
    r = _check(channel="phone_call", amounts_usd=[999])
    text = str(r).lower()
    for banned in ("blocked", "guarantee", "verified", "is a scam"):
        assert banned not in text


# ── TSDR client ───────────────────────────────────────────────────────────────

@pytest.fixture
def tsdr_key(monkeypatch):
    from warden import config
    monkeypatch.setattr(config.settings, "tsdr_api_key", "test-key", raising=False)
    tsdr._local.clear()
    monkeypatch.setattr(tsdr, "_redis", lambda: None)
    yield
    tsdr._local.clear()


NOT_FOUND_BODY = "The status is currently unavailable or data has not yet loaded for this case."


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_parse_reads_the_four_fields():
    rec = tsdr.parse_status(ST96)
    assert rec == {"mark": "ACME WIDGETS", "status_text": "Registered.", "owner": "Acme Ltd",
                   "registration_date": "2024-03-12", "application_date": "2023-02-01"}


def test_parse_refuses_entities():
    evil = b"""<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>
    <x><MarkVerbalElementText>&e;</MarkVerbalElementText></x>"""
    from defusedxml import DefusedXmlException
    with pytest.raises(DefusedXmlException):
        tsdr.parse_status(evil)


def test_parse_refuses_an_oversized_answer():
    with pytest.raises(ValueError):
        tsdr.parse_status(b"<x>" + b"a" * (tsdr.MAX_BYTES + 1) + b"</x>")


def test_lookup_sends_the_key_to_the_fixed_host_and_caches(tsdr_key):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, content=ST96)

    first = tsdr.lookup("97123456", client=_client(handler))
    second = tsdr.lookup("97123456", client=_client(handler))
    assert first["status"] == "found" and first["cache_source"] == "TSDR_LIVE"
    assert second["cache_source"] == "PROCESS_CACHE_12H" and second["record"]["mark"] == "ACME WIDGETS"
    assert len(seen) == 1
    assert seen[0].url.host == "tsdrapi.uspto.gov"
    assert seen[0].url.path == "/ts/cd/casestatus/sn97123456/info.xml"
    assert seen[0].headers["USPTO-API-KEY"] == "test-key"


def test_lookup_maps_404_to_not_found(tsdr_key):
    r = tsdr.lookup("00000001", client=_client(lambda req: httpx.Response(404, text=NOT_FOUND_BODY)))
    assert r["status"] == "not_found"


@pytest.mark.parametrize("response", [
    httpx.Response(429), httpx.Response(500), httpx.Response(200, content=b"<html>login</html>"),
])
def test_lookup_reports_unavailable_and_does_not_cache_it(tsdr_key, response):
    calls = []

    def handler(req):
        calls.append(1)
        return response

    assert tsdr.lookup("97123456", client=_client(handler))["status"] == "unavailable"
    tsdr.lookup("97123456", client=_client(handler))
    assert len(calls) == 2


def test_lookup_without_a_key_refuses(monkeypatch):
    from warden import config
    monkeypatch.setattr(config.settings, "tsdr_api_key", "", raising=False)
    with pytest.raises(tsdr.TsdrNotConfiguredError):
        tsdr.lookup("97123456")


@pytest.mark.parametrize("serial", ["9712345", "97123456/../x", "abcdefgh", ""])
def test_lookup_refuses_a_bad_serial(tsdr_key, serial):
    with pytest.raises(ValueError):
        tsdr.lookup(serial, client=_client(lambda req: httpx.Response(200, content=ST96)))


def test_a_redis_hit_says_so(tsdr_key, monkeypatch):
    class FakeRedis:
        store: dict = {}
        def get(self, k): return self.store.get(k)
        def set(self, k, v, ex=None, nx=False):
            if nx and k in self.store:
                return False
            self.store[k] = v
            return True
        def delete(self, k): self.store.pop(k, None)
    fake = FakeRedis()
    monkeypatch.setattr(tsdr, "_redis", lambda: fake)
    ok = _client(lambda req: httpx.Response(200, content=ST96))
    assert tsdr.lookup("97123456", client=ok)["cache_source"] == "TSDR_LIVE"
    assert tsdr.lookup("97123456", client=ok)["cache_source"] == "REDIS_CACHE_12H"
    assert "warden:tsdr:sn:97123456:lock" not in fake.store


# ── Routes and what they keep ─────────────────────────────────────────────────

API = "/m2m-store"
SHA = "3e89a6799fbe53dc2ff4ece3541201613b70e229cd8a83cc920c0238a242049d"


@pytest.fixture(autouse=True)
def fresh_store(tmp_path, monkeypatch):
    monkeypatch.setenv("M2M_STORE_DB_PATH", str(tmp_path / "m2m.db"))
    from warden import config
    monkeypatch.setattr(config.settings, "tsdr_api_key", "", raising=False)
    from warden.m2m_store import inventory as inv_mod
    inv_mod._inventory = inv_mod.InventoryManager()
    yield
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


def _as(t: str) -> dict:
    return {"X-Test-Tenant": t}


def _store(client, tenant="tenant-a", slug="acme") -> str:
    r = client.post(f"{API}/stores", json={"slug": slug, "name": "Acme", "locales": ["en"]}, headers=_as(tenant))
    assert r.status_code == 201, r.text
    return r.json()["id"]


SCAM = {"channel": "email", "sender_domain": "uspto-trademark-portal.org",
        "amounts_usd": [495], "serial_number": "97123456", "stated_purpose": "publication fee",
        "evidence_sha256": SHA}


def test_a_check_answers_and_keeps_only_the_outcome(client):
    sid = _store(client)
    r = client.post(f"{API}/stores/{sid}/trademark-check", json=SCAM)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["risk"] == "likely_scam" and body["tsdr"] == {"status": "not_configured"}
    hist = client.get(f"{API}/stores/{sid}/trademark-checks").json()
    assert len(hist) == 1 and hist[0]["id"] == body["check_id"]
    assert hist[0]["evidence_sha256"] == SHA
    assert set(hist[0]) == {"id", "risk", "flag_codes", "channel", "serial_number",
                            "evidence_sha256", "created_at"}
    # No text and no amount from the notice is kept.
    from warden.m2m_store.inventory import _conn
    with _conn() as con:
        row = dict(con.execute("SELECT * FROM m2m_trademark_checks").fetchone())
    # A new column must be classified here before it can be stored.
    assert set(row) == {"id", "tenant_id", "store_id", "risk", "flag_codes", "channel",
                        "serial_number", "evidence_sha256", "created_at"}
    # Judge only what comes from the notice: ids, hashes and times are hex or digits that
    # can contain "495" by chance.
    content = json.dumps([row[k] for k in ("risk", "flag_codes", "channel", "serial_number")])
    for fragment in ("495", "publication", "portal", "uspto-trademark"):
        assert fragment not in content


def test_a_bad_hash_or_serial_is_refused(client):
    sid = _store(client)
    for bad in ({"evidence_sha256": "abc"}, {"serial_number": "12"}):
        assert client.post(f"{API}/stores/{sid}/trademark-check",
                           json={"channel": "email"} | bad).status_code == 422


def test_another_sellers_store_history_marks_and_cases_are_not_found(client):
    sid = _store(client)
    client.post(f"{API}/stores/{sid}/trademark-check", json=SCAM)
    mark = client.post(f"{API}/stores/{sid}/trademarks", json={"serial_number": "97123456"}).json()
    case = client.post(f"{API}/stores/{sid}/brand-cases",
                       json={"case_number": "1234567890", "kind": "enrollment", "opened_on": "2026-12-01"}).json()
    check_id = client.get(f"{API}/stores/{sid}/trademark-checks").json()[0]["id"]
    b = _as("tenant-b")
    assert client.post(f"{API}/stores/{sid}/trademark-check", json=SCAM, headers=b).status_code == 404
    for path in ("trademark-checks", "trademarks", "brand-cases"):
        assert client.get(f"{API}/stores/{sid}/{path}", headers=b).status_code == 404
    assert client.post(f"{API}/trademarks/{mark['id']}/refresh", headers=b).status_code == 404
    assert client.delete(f"{API}/trademarks/{mark['id']}", headers=b).status_code == 404
    assert client.patch(f"{API}/brand-cases/{case['id']}", json={"status": "closed"}, headers=b).status_code == 404
    assert client.delete(f"{API}/brand-cases/{case['id']}", headers=b).status_code == 404
    assert client.delete(f"{API}/trademark-checks/{check_id}", headers=b).status_code == 404
    assert len(client.get(f"{API}/stores/{sid}/trademarks").json()) == 1


def test_marks_list_the_next_maintenance_window(client, monkeypatch):
    from warden.m2m_store import trademarks as tm
    monkeypatch.setattr(tm, "_tsdr_fields", lambda serial, *_: {
        "tsdr_status": "found", "mark": "ACME", "status_text": "Registered.",
        "registration_date": "2024-03-12", "application_date": "2023-02-01", "owner": "Acme Ltd"})
    sid = _store(client)
    r = client.post(f"{API}/stores/{sid}/trademarks", json={"serial_number": "97123456"})
    assert r.status_code == 201
    m = r.json()
    assert m["next_maintenance"]["opens"] == "2029-03-12"
    assert m["tsdr_link"].startswith("https://tsdr.uspto.gov/")
    assert client.post(f"{API}/stores/{sid}/trademarks", json={"serial_number": "97123456"}).status_code == 409
    assert client.post(f"{API}/trademarks/{m['id']}/refresh").json()["mark"] == "ACME"
    assert client.delete(f"{API}/trademarks/{m['id']}").status_code == 204
    assert client.get(f"{API}/stores/{sid}/trademarks").json() == []


def test_brand_cases_link_to_a_mark_and_move_status(client):
    sid = _store(client)
    other = _store(client, slug="other")
    mark = client.post(f"{API}/stores/{sid}/trademarks", json={"serial_number": "97123456"}).json()
    assert mark["tsdr_status"] == "not_configured"
    other_mark = client.post(f"{API}/stores/{other}/trademarks", json={"serial_number": "97123456"}).json()
    body = {"case_number": "CASE-77", "kind": "infringement_report", "opened_on": "2026-12-01",
            "trademark_id": mark["id"]}
    case = client.post(f"{API}/stores/{sid}/brand-cases", json=body).json()
    assert case["status"] == "open"
    assert client.post(f"{API}/stores/{sid}/brand-cases", json=body).status_code == 409
    # A mark from another store cannot be linked.
    assert client.patch(f"{API}/brand-cases/{case['id']}", json={"trademark_id": other_mark["id"]}).status_code == 404
    assert client.patch(f"{API}/brand-cases/{case['id']}", json={"status": "closed"}).json()["status"] == "closed"
    assert client.post(f"{API}/stores/{sid}/brand-cases", json=body | {"case_number": "no spaces"}).status_code == 422
    assert client.post(f"{API}/stores/{sid}/brand-cases", json=body | {"kind": "lawsuit", "case_number": "X-1234"}).status_code == 422
    client.delete(f"{API}/trademarks/{mark['id']}")
    assert client.get(f"{API}/stores/{sid}/brand-cases").json()[0]["trademark_id"] == ""


def test_history_keeps_at_most_the_cap(client, monkeypatch):
    from warden.m2m_store import trademarks as tm
    monkeypatch.setattr(tm, "MAX_CHECKS", 3)
    sid = _store(client)
    for _ in range(5):
        client.post(f"{API}/stores/{sid}/trademark-check", json={"channel": "letter"})
    assert len(client.get(f"{API}/stores/{sid}/trademark-checks").json()) == 3


def test_export_and_closure_cover_the_trademark_tables(client):
    from warden.m2m_store import closure
    sid = _store(client)
    client.post(f"{API}/stores/{sid}/trademark-check", json=SCAM)
    client.post(f"{API}/stores/{sid}/trademarks", json={"serial_number": "97123456"})
    client.post(f"{API}/stores/{sid}/brand-cases",
                json={"case_number": "1234567890", "kind": "enrollment", "opened_on": "2026-12-01"})
    exported = closure.export_tenant("tenant-a")["stores"][0]
    assert len(exported["trademark_checks"]) == 1 and len(exported["trademarks"]) == 1
    assert len(exported["brand_cases"]) == 1
    removed = closure.purge_tenant("tenant-a")
    assert removed["trademark_checks"] == removed["trademarks"] == removed["brand_cases"] == 1
    from warden.m2m_store.inventory import _conn
    with _conn() as con:
        for t in ("m2m_trademark_checks", "m2m_trademarks", "m2m_brand_cases"):
            assert con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] == 0


def test_route_is_an_owner_route():
    # OwnerDep is attached: a broken session is a 401, never a fall-through.
    from warden.m2m_store.api import router
    app = FastAPI()
    app.include_router(router)
    r = TestClient(app).post("/m2m-store/stores/s1/trademark-check", json={"channel": "email"},
                             headers={"Authorization": "Bearer not-a-jwt"})
    assert r.status_code == 401


# ── Brand settings (owner brief Task 07, narrowed) ───────────────────────────

def test_brand_settings_round_trip_and_flag_us_counsel(client):
    sid = _store(client)
    assert client.get(f"{API}/stores/{sid}/brand-settings").json()["applicant_country"] == ""
    r = client.put(f"{API}/stores/{sid}/brand-settings",
                   json={"applicant_country": "il", "amazon_brand_name": "  Acme-Widgets Co "})
    assert r.status_code == 200, r.text
    body = r.json()
    # Inner case, hyphen and spaces are kept: the panel compares letter for letter.
    assert body["applicant_country"] == "IL" and body["amazon_brand_name"] == "Acme-Widgets Co"
    assert body["us_counsel_required"] is True
    us = client.put(f"{API}/stores/{sid}/brand-settings", json={"applicant_country": "US"}).json()
    assert us["us_counsel_required"] is False and us["amazon_brand_name"] == ""


@pytest.mark.parametrize("bad", [{"applicant_country": "ISR"}, {"applicant_country": "1L"},
                                 {"amazon_brand_name": "Acme\x00"}, {"amazon_brand_name": "x" * 201}])
def test_brand_settings_refuse_bad_input(client, bad):
    sid = _store(client)
    assert client.put(f"{API}/stores/{sid}/brand-settings", json=bad).status_code == 422


def test_brand_settings_are_the_owners_alone(client):
    sid = _store(client)
    client.put(f"{API}/stores/{sid}/brand-settings", json={"amazon_brand_name": "Acme"})
    b = _as("tenant-b")
    assert client.get(f"{API}/stores/{sid}/brand-settings", headers=b).status_code == 404
    assert client.put(f"{API}/stores/{sid}/brand-settings", json={"amazon_brand_name": "Evil"},
                      headers=b).status_code == 404
    assert client.get(f"{API}/stores/{sid}/brand-settings").json()["amazon_brand_name"] == "Acme"


def test_brand_settings_are_exported_and_purged(client):
    from warden.m2m_store import closure
    sid = _store(client)
    client.put(f"{API}/stores/{sid}/brand-settings", json={"applicant_country": "DE"})
    assert closure.export_tenant("tenant-a")["stores"][0]["brand_settings"]["applicant_country"] == "DE"
    assert closure.purge_tenant("tenant-a")["brand_settings"] == 1


def test_brand_settings_never_reach_a_public_view(client):
    sid = _store(client)
    client.put(f"{API}/stores/{sid}/brand-settings", json={"amazon_brand_name": "SecretBrand"})
    from warden.m2m_store import storefront as sf
    assert "SecretBrand" not in str(sf.get_public_store("acme"))
