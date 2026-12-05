"""The trademark check's typed contract matches what the route returns (brief Task 1)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from warden.m2m_store import trademark_check as tc
from warden.m2m_store import trademark_contracts as c

SCAM = {"channel": "email", "sender_domain": "billing@uspto-trademark-portal.org",
        "payment_link_domain": "pay.trademark-renewals.com", "amounts_usd": [495],
        "stated_purpose": "Publication fee - trademark catalog", "serial_number": "97123456",
        "applicant_country": "IL", "evidence_sha256": "ab" * 32}

FOUND = {"status": "found", "cache_source": "TSDR_LIVE",
         "record": {"mark": "ACME", "status_text": "Registered.", "registration_date": "2024-03-12",
                    "application_date": "2023-02-01", "owner": "Acme Ltd"}}


def _answer(notice: dict, official: dict | None) -> c.VerifyNoticeResponse:
    out = tc.check_notice(c.VerifyNoticeRequest(**notice), official) | {"check_id": "x"}
    return c.VerifyNoticeResponse.model_validate(out)


@pytest.mark.parametrize("official", [
    FOUND,
    {"status": "not_found", "cache_source": "REDIS_CACHE_12H"},
    {"status": "unavailable", "detail": "TSDR did not answer in time", "cache_source": "TSDR_LIVE"},
    {"status": "not_configured"},
])
def test_the_engine_answer_fits_the_contract(official):
    r = _answer(SCAM, official)
    assert r.risk == tc.Risk.LIKELY_SCAM
    assert r.tsdr is not None and r.tsdr.status.value == official["status"]


def test_a_phone_call_without_a_serial_fits_too():
    r = _answer({"channel": "phone_call", "amounts_usd": [350]}, None)
    assert r.tsdr is None and r.tsdr_link is None
    assert {f.code for f in r.flags} >= {c.FlagCode.PHONE_PAYMENT_DEMAND_NEVER_USPTO}


def test_every_code_the_engine_can_raise_is_in_the_contract():
    src = Path(tc.__file__).read_text(encoding="utf-8")
    raised = set(re.findall(r'"([A-Z][A-Z0-9_]{5,})"', src))
    assert raised == {f.value for f in c.FlagCode}


@pytest.mark.parametrize("extra", [{"store_id": "s1"}, {"sanitized_text_snippet": "text"},
                                   {"verdict": "SCAM_BLOCKED"}])
def test_an_unknown_request_field_is_refused(extra):
    with pytest.raises(ValidationError):
        c.VerifyNoticeRequest(**(SCAM | extra))


def test_the_published_schema_is_generated_from_the_models():
    assert c.SCHEMA_PATH.read_text(encoding="utf-8") == c.render(), (
        "Regenerate: python -m warden.m2m_store.trademark_contracts")


def test_the_contract_carries_risk_never_a_verdict():
    # SP-06 (owner, 2026-12-05): no verdict field or value, no "official" label for a letter.
    text = c.render()
    for word in ("verdict", "SCAM_BLOCKED", "OFFICIAL_USPTO", "risk_score"):
        assert f'"{word}"' not in text


def test_the_route_publishes_the_typed_answer_in_openapi():
    # Brief Task 4: /docs shows the contract, on the existing route (no new router: Feature Freeze).
    from fastapi import FastAPI

    from warden.m2m_store.api import router

    app = FastAPI()
    app.include_router(router)
    op = app.openapi()["paths"]["/m2m-store/stores/{store_id}/trademark-check"]["post"]
    ref = op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    assert ref.endswith("/VerifyNoticeResponse")
    assert op["requestBody"]["content"]["application/json"]["schema"]["$ref"].endswith("/NoticeIn")


@pytest.mark.parametrize("module", ["catalog", "storefront"])
def test_no_trademark_data_reaches_the_public_feeds(module):
    # Owner, 2026-12-05 (brief Task 5): no brand_tsdr_verified, registration number
    # or other trademark field in the UCP feed or the storefront until ownership can
    # be proven (SP-API Brand Registry, S5). TSDR shows a mark is registered, not
    # that it belongs to this seller.
    import importlib

    src = Path(importlib.import_module(f"warden.m2m_store.{module}").__file__).read_text(
        encoding="utf-8").lower()
    for word in ("trademark", "tsdr", "brand_tsdr_verified", "registration_number"):
        assert word not in src, f"{module}.py mentions {word!r}"
