"""Typed contracts for the trademark notice check (trademark brief, Task 1).

``POST /m2m-store/stores/{store_id}/trademark-check`` takes ``VerifyNoticeRequest``
and answers ``VerifyNoticeResponse``. The JSON Schema in
``docs/schemas/m2m_store/trademark_notice_verify.schema.json`` is generated from
these models (``python -m warden.m2m_store.trademark_contracts``) and a test
keeps the two in step, so the file can never describe a shape the route
does not return.

Departures from the brief's draft, decided by the owner on 2026-12-05:
- No ``verdict`` (OFFICIAL_USPTO / SCAM_BLOCKED). SP-06: the answer is a
  ``risk`` level, an estimate from what the seller typed. The platform cannot
  confirm a letter is genuine, so it never says "official".
- No ``store_id`` in the body. The store comes from the path and is checked
  against the caller's tenant; a store id in a body would be a claim.
- No ``sanitized_text_snippet`` and no ``caller_phone``. The check takes fields
  the seller reads off the notice, never the notice itself.
- Serial numbers only (8 digits). Registration-number lookups are not built.
- Flag codes are the engine's own. They are already stored in each store's
  check history, so renaming them would orphan that history. Brief names map as:
  UNICODE_HOMOGLYPH_SPOOF -> LOOKALIKE_SENDER_DOMAIN,
  DOC_MISSING_IN_OFFICIAL_TSDR -> SERIAL_NOT_IN_TSDR (no record at all) and
  NO_TSDR_EVENT_NEAR_NOTICE_DATE (no event within 5 days of the notice's date),
  FEE_MISMATCH_2026_SCHEDULE -> AMOUNT_NOT_AN_OFFICIAL_FEE,
  PREMATURE_RENEWAL_WINDOW_SCAM -> MAINTENANCE_NOT_DUE.
  Not listed because nothing detects them yet: UNSOLICITED_AMAZON_OTP_INTERCEPT.
  Not listed because no source shows it: LEGACY_TEAS_LINK_RETIRED_DEC_2026.
- No ``risk_score`` number and no ``stix_evidence_hash``: nothing computes the
  first, and the check is not written to the STIX chain. The file's SHA-256 is
  kept as ``evidence_sha256`` in the store's history.
"""
from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from warden.m2m_store.trademark_check import NoticeIn, Risk, Severity

SCHEMA_PATH = (Path(__file__).resolve().parents[2]
               / "docs" / "schemas" / "m2m_store" / "trademark_notice_verify.schema.json")

# The request is the route's own model, so the two cannot drift.
VerifyNoticeRequest = NoticeIn


class FlagCode(StrEnum):
    PHONE_PAYMENT_DEMAND_NEVER_USPTO = "PHONE_PAYMENT_DEMAND_NEVER_USPTO"
    PHONE_CALL = "PHONE_CALL"
    SENDER_CLAIMS_USPTO = "SENDER_CLAIMS_USPTO"
    LOOKALIKE_SENDER_DOMAIN = "LOOKALIKE_SENDER_DOMAIN"
    NON_GOV_SENDER_DOMAIN = "NON_GOV_SENDER_DOMAIN"
    PAYMENT_OUTSIDE_USPTO = "PAYMENT_OUTSIDE_USPTO"
    AMOUNT_NOT_AN_OFFICIAL_FEE = "AMOUNT_NOT_AN_OFFICIAL_FEE"
    INVENTED_PUBLICATION_CATALOG_FEE = "INVENTED_PUBLICATION_CATALOG_FEE"
    MAINTENANCE_NOT_DUE = "MAINTENANCE_NOT_DUE"
    FOREIGN_DOMICILE_NEEDS_US_COUNSEL = "FOREIGN_DOMICILE_NEEDS_US_COUNSEL"
    SERIAL_NOT_IN_TSDR = "SERIAL_NOT_IN_TSDR"
    TSDR_EVENT_NEAR_NOTICE_DATE = "TSDR_EVENT_NEAR_NOTICE_DATE"
    NO_TSDR_EVENT_NEAR_NOTICE_DATE = "NO_TSDR_EVENT_NEAR_NOTICE_DATE"


class TsdrStatus(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    NOT_CONFIGURED = "not_configured"


class CacheSource(StrEnum):
    TSDR_LIVE = "TSDR_LIVE"
    REDIS_CACHE_12H = "REDIS_CACHE_12H"
    PROCESS_CACHE_12H = "PROCESS_CACHE_12H"


class TriggeredFlag(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: FlagCode
    severity: Severity
    message: str
    source: str = Field(description="The public page the rule comes from.")


class TsdrEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    code: str
    description: str


class TsdrRecord(BaseModel):
    """What the USPTO's own record says. Being found does not show who owns the mark."""

    model_config = ConfigDict(extra="forbid")

    mark: str | None = None
    status_text: str | None = None
    status_code: str | None = Field(default=None, pattern=r"^\d+$")
    registration_number: str | None = Field(default=None, pattern=r"^\d+$")
    registration_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    application_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    owner: str | None = None
    events: list[TsdrEvent] = Field(
        default_factory=list, description="Prosecution history, newest first.")


class TsdrResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: TsdrStatus
    record: TsdrRecord | None = None
    detail: str | None = None
    cache_source: CacheSource | None = None


class VerifyNoticeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str = Field(description="The row kept in this store's check history.")
    risk: Risk = Field(description="An estimate from what the seller entered, never a verdict.")
    flags: list[TriggeredFlag]
    tsdr: TsdrResult | None = Field(
        default=None, description="Absent when the notice gave no serial number.")
    tsdr_link: str | None = None
    fees_checked: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$",
                              description="The day the fee table was last checked.")
    official_fees_usd: dict[str, int]
    note: str


def json_schema() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Trademark notice check",
        "description": ("POST /m2m-store/stores/{store_id}/trademark-check. Generated from "
                        "warden/m2m_store/trademark_contracts.py; do not edit by hand."),
        "request": VerifyNoticeRequest.model_json_schema(),
        "response": VerifyNoticeResponse.model_json_schema(),
    }


def render() -> str:
    return json.dumps(json_schema(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    SCHEMA_PATH.parent.mkdir(parents=True, exist_ok=True)
    SCHEMA_PATH.write_text(render(), encoding="utf-8", newline="\n")
    print(SCHEMA_PATH)
