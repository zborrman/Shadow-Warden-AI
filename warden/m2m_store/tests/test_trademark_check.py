"""Trademark notice check: rules engine, TSDR client and the owner route."""
from __future__ import annotations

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
    assert first["status"] == "found" and first["cache"] == "miss"
    assert second["cache"] == "hit" and second["record"]["mark"] == "ACME WIDGETS"
    assert len(seen) == 1
    assert seen[0].url.host == "tsdrapi.uspto.gov"
    assert seen[0].url.path == "/ts/cd/casestatus/sn97123456/info.xml"
    assert seen[0].headers["USPTO-API-KEY"] == "test-key"


def test_lookup_maps_404_to_not_found(tsdr_key):
    r = tsdr.lookup("00000001", client=_client(lambda req: httpx.Response(404)))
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


# ── Route ─────────────────────────────────────────────────────────────────────

@pytest.fixture
def client():
    from warden.auth_guard import AuthResult, require_api_key
    from warden.m2m_store.api import require_store_owner, router

    app = FastAPI()
    app.include_router(router)

    def _auth(request: Request) -> AuthResult:
        return AuthResult(api_key="k", tenant_id="tenant-a")

    app.dependency_overrides[require_api_key] = _auth
    app.dependency_overrides[require_store_owner] = _auth
    return TestClient(app)


def test_route_answers_without_a_tsdr_key(client, monkeypatch):
    from warden import config
    monkeypatch.setattr(config.settings, "tsdr_api_key", "", raising=False)
    r = client.post("/m2m-store/trademark-check", json={
        "channel": "email", "sender_domain": "uspto-trademark-portal.org",
        "amounts_usd": [495], "serial_number": "97123456"})
    assert r.status_code == 200
    body = r.json()
    assert body["risk"] == "likely_scam"
    assert body["tsdr"] == {"status": "not_configured"}
    assert body["tsdr_link"].startswith("https://tsdr.uspto.gov/")


def test_route_refuses_a_bad_serial(client):
    r = client.post("/m2m-store/trademark-check", json={"channel": "email", "serial_number": "12"})
    assert r.status_code == 422


def test_route_is_an_owner_route():
    # OwnerDep is attached: a broken session is a 401, never a fall-through.
    from warden.m2m_store.api import router
    app = FastAPI()
    app.include_router(router)
    r = TestClient(app).post("/m2m-store/trademark-check", json={"channel": "email"},
                             headers={"Authorization": "Bearer not-a-jwt"})
    assert r.status_code == 401
