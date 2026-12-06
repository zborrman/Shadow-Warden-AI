"""The four scenarios of the trademark brief, Task 3, against the real engine.

SP-06 kept (owner, 2026-12-05): the answer is a risk level. The brief's
SCAM_BLOCKED is ``likely_scam`` here, and its OFFICIAL_USPTO is
``no_red_flags_found``. The platform never calls a letter genuine.
"""
from __future__ import annotations

from datetime import date

from warden.m2m_store import trademark_check as tc
from warden.m2m_store import trademark_contracts as c
from warden.m2m_store import tsdr

TODAY = date(2026, 12, 5)


def _found(reg: str = "2024-03-12", events: list[dict] | None = None) -> dict:
    record: dict = {"mark": "ACME", "registration_date": reg}
    if events:
        record["events"] = events
    return {"status": "found", "record": record, "cache_source": "TSDR_LIVE"}


def _check(official: dict | None = None, **notice) -> dict:
    out = tc.check_notice(tc.NoticeIn(**notice), official, today=TODAY)
    c.VerifyNoticeResponse.model_validate(out | {"check_id": "x"})
    return out


def _codes(out: dict) -> set[str]:
    return {f["code"] for f in out["flags"]}


def test_a_495_publication_fee_from_a_private_domain_is_a_likely_scam():
    out = _check(channel="email", sender_domain="invoices@trademark-registry-services.com",
                 payment_link_domain="pay.tm-registry.com", amounts_usd=[495],
                 stated_purpose="Publication fee for the trademark catalog")
    assert out["risk"] == "likely_scam"
    assert {"INVENTED_PUBLICATION_CATALOG_FEE", "PAYMENT_OUTSIDE_USPTO",
            "AMOUNT_NOT_AN_OFFICIAL_FEE"} <= _codes(out)


def test_a_phone_call_asking_for_payment_is_a_likely_scam():
    out = _check(channel="phone_call", amounts_usd=[350])
    assert out["risk"] == "likely_scam"
    assert "PHONE_PAYMENT_DEMAND_NEVER_USPTO" in _codes(out)


def test_a_renewal_demand_before_the_window_opens_on_the_usptos_record_is_a_likely_scam():
    out = _check(_found("2024-03-12"), channel="email", serial_number="97123456",
                 amounts_usd=[325], stated_purpose="Section 8 renewal due now")
    assert out["risk"] == "likely_scam"
    flag = next(f for f in out["flags"] if f["code"] == "MAINTENANCE_NOT_DUE")
    assert flag["severity"] == "critical" and "2029-03-12" in flag["message"]


def test_with_the_switch_off_a_tsdr_date_cannot_make_it_critical(monkeypatch):
    # FIELDS_VERIFIED is True since the live probe of 2026-12-06; False is the kill switch.
    assert tsdr.FIELDS_VERIFIED is True
    monkeypatch.setattr(tsdr, "FIELDS_VERIFIED", False)
    out = _check(_found("2024-03-12"), channel="email", serial_number="97123456",
                 amounts_usd=[325], stated_purpose="Section 8 renewal due now")
    assert out["risk"] == "suspicious"


def test_the_same_renewal_on_a_date_the_seller_typed_is_only_suspicious():
    # A typed date may be a typo, so it cannot make the result critical on its own.
    out = _check(channel="email", amounts_usd=[325], registration_date=date(2024, 3, 12),
                 stated_purpose="Section 8 renewal due now")
    assert out["risk"] == "suspicious"


def test_a_uspto_notice_matching_tsdr_with_an_exact_fee_shows_no_red_flags():
    events = [{"date": "2026-12-01", "code": "GNRT", "description": "NON-FINAL ACTION E-MAILED"}]
    out = _check(_found(events=events), channel="email", sender_domain="noreply@uspto.gov",
                 serial_number="97123456", amounts_usd=[350], classes=1,
                 stated_purpose="Application filing fee", applicant_country="US",
                 document_date=date(2026, 12, 2))
    assert out["risk"] == "no_red_flags_found"
    assert {"SENDER_CLAIMS_USPTO", "TSDR_EVENT_NEAR_NOTICE_DATE"} <= _codes(out)
    assert all(f["severity"] == "info" for f in out["flags"])
    assert "not a legal opinion" in out["note"]


def test_a_notice_date_with_no_tsdr_event_near_it_is_suspicious():
    events = [{"date": "2025-01-10", "code": "X", "description": "SOMETHING EARLIER"}]
    out = _check(_found(events=events), channel="email", sender_domain="noreply@uspto.gov",
                 serial_number="97123456", document_date=date(2026, 12, 2))
    assert out["risk"] == "suspicious"
    assert "NO_TSDR_EVENT_NEAR_NOTICE_DATE" in _codes(out)


def test_no_event_history_means_no_date_flag_either_way():
    out = _check(_found(), channel="email", sender_domain="noreply@uspto.gov",
                 serial_number="97123456", document_date=date(2026, 12, 2))
    assert not ({"TSDR_EVENT_NEAR_NOTICE_DATE", "NO_TSDR_EVENT_NEAR_NOTICE_DATE"} & _codes(out))
