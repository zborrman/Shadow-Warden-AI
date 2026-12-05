"""
warden/m2m_store/trademark_check.py
───────────────────────────────────
Is this trademark notice from the USPTO, or a private solicitation dressed up
as one?  A deterministic check of the facts a seller reads off the notice.

The answer is a risk estimate (SP-06), never a verdict: the platform blocks
nothing and cannot see where a notice really came from. A sender address of
``@uspto.gov`` is never read as proof — a From header can be forged — so every
answer sends the seller to TSDR, the USPTO's own record of the mark.

Nothing here touches the network. ``tsdr.py`` adds the official record when a
key is configured; the caller passes its result in.

Every rule carries its source and the date it was last checked (SP-05).
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

FEES_CHECKED = "2026-12-05"

SRC_SCAMS = "https://www.uspto.gov/trademarks/protect/recognizing-common-scams"
SRC_FEES = "https://www.uspto.gov/learning-and-resources/fees-and-payment/uspto-fee-schedule"
SRC_COUNSEL = "https://www.ecfr.gov/current/title-37/chapter-I/subchapter-A/part-2/subpart-A/section-2.11"
SRC_SECTION8 = "https://www.uspto.gov/trademarks/maintain/keeping-your-registration-alive"
TSDR_URL = "https://tsdr.uspto.gov/#caseNumber={serial}&caseSearchType=US_APPLICATION&caseType=DEFAULT&searchType=statusSearch"

# Per-class USPTO trademark fees after the fee rule effective 2025-01-18.
# A notice asking for an amount that is no multiple of any of these is not
# asking for a USPTO fee.
OFFICIAL_FEES_USD: dict[str, int] = {
    "Base application, per class": 350,
    "Insufficient information surcharge, per class": 100,
    "Free-form goods/services surcharge, per class": 200,
    "Statement of Use, per class": 150,
    "Extension of time to file a Statement of Use, per class": 125,
    "Section 8 declaration, per class": 325,
    "Section 15 declaration, per class": 250,
    "Section 9 renewal, per class": 325,
}

# Words of the private "registries", "publications" and "monitoring" offers
# the USPTO warns about. Whole words, lower case.
_SOLICITATION_WORDS = (
    "publication fee", "publishing fee", "catalog", "catalogue", "registry",
    "register of trademarks", "trademark directory", "listing fee",
    "monitoring service", "watch service", "world trademark", "global trademark",
    "international registry", "database entry", "recordation service",
)

_SERIAL = re.compile(r"^\d{8}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")


class Channel(StrEnum):
    EMAIL = "email"
    LETTER = "letter"
    PHONE_CALL = "phone_call"
    OTHER = "other"


class Severity(StrEnum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"


class Risk(StrEnum):
    LIKELY_SCAM = "likely_scam"
    SUSPICIOUS = "suspicious"
    NO_RED_FLAGS_FOUND = "no_red_flags_found"


def _clean_domain(value: str) -> str:
    v = value.strip().lower()
    if "@" in v:
        v = v.rsplit("@", 1)[1]
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].rstrip(".")
    if v and not _DOMAIN.match(v):
        raise ValueError("Enter a domain such as uspto.gov, or an address such as name@uspto.gov")
    return v


class NoticeIn(BaseModel):
    """What the seller reads off the notice. Fields only, never the notice itself."""

    # An unknown field is refused, not dropped: the contract is exact (trademark_contracts).
    model_config = ConfigDict(extra="forbid")

    channel: Channel
    sender_domain: str = Field(default="", max_length=320)
    payment_link_domain: str = Field(default="", max_length=320)
    amounts_usd: list[float] = Field(default_factory=list, max_length=10)
    classes: int = Field(default=1, ge=1, le=45)
    stated_purpose: str = Field(default="", max_length=300)
    serial_number: str = Field(default="", max_length=8)
    registration_date: date | None = None
    # The date printed on the notice, compared with the TSDR event history.
    document_date: date | None = None
    applicant_country: str = Field(default="", max_length=2)
    # SHA-256 of the file the seller read in the browser, kept as a receipt.
    evidence_sha256: str = Field(default="", max_length=64)

    @field_validator("evidence_sha256")
    @classmethod
    def _sha(cls, v: str) -> str:
        v = v.strip().lower()
        if v and not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("evidence_sha256 is 64 hex characters")
        return v

    @field_validator("sender_domain", "payment_link_domain")
    @classmethod
    def _domain(cls, v: str) -> str:
        return _clean_domain(v) if v.strip() else ""

    @field_validator("serial_number")
    @classmethod
    def _serial(cls, v: str) -> str:
        v = v.strip()
        if v and not _SERIAL.match(v):
            raise ValueError("A US serial number is 8 digits")
        return v

    @field_validator("applicant_country")
    @classmethod
    def _country(cls, v: str) -> str:
        v = v.strip().upper()
        if v and not _COUNTRY.match(v):
            raise ValueError("Use a two-letter country code, such as IL or DE")
        return v

    @field_validator("amounts_usd", mode="before")
    @classmethod
    def _finite(cls, v: Any) -> Any:
        # JSON from Python's parser may carry NaN or Infinity. NaN slips past every
        # comparison and crashed the fee check; Infinity made the 422 itself
        # unserialisable. Either way it was a 500. Turn them into 0 so the range
        # check below refuses them with an ordinary 422.
        if isinstance(v, list):
            return [0 if isinstance(a, float) and not math.isfinite(a) else a for a in v]
        return v

    @field_validator("amounts_usd")
    @classmethod
    def _amounts(cls, v: list[float]) -> list[float]:
        if any(a <= 0 or a > 1_000_000 for a in v):
            raise ValueError("Amounts must be above 0 and at most 1,000,000")
        return v


@dataclass(frozen=True)
class Flag:
    code: str
    severity: Severity
    message: str
    source: str

    def as_dict(self) -> dict:
        return {"code": self.code, "severity": self.severity.value,
                "message": self.message, "source": self.source}


def is_uspto_domain(domain: str) -> bool:
    return domain == "uspto.gov" or domain.endswith(".uspto.gov")


def _looks_like_uspto(domain: str) -> bool:
    if domain.startswith("xn--") or ".xn--" in domain:
        return True
    squashed = re.sub(r"[^a-z0-9]", "", domain)
    # Common digit-for-letter swaps in look-alike domains.
    squashed = squashed.translate(str.maketrans("0135", "oise"))
    return any(w in squashed for w in ("uspto", "patentandtrademarkoffice", "trademarkoffice"))


def _per_class_totals() -> set[int]:
    """Every per-class total one filing can add up to: one fee, or two or three
    filed together (Section 8 + 15 = 575, Section 8 + 9 = 650, a base
    application with its surcharges = 450 / 550 / 650). Generous on purpose:
    calling a real fee fake is the worse mistake."""
    fees = list(OFFICIAL_FEES_USD.values())
    totals = set(fees)
    for i, a in enumerate(fees):
        for j in range(i + 1, len(fees)):
            totals.add(a + fees[j])
            for k in range(j + 1, len(fees)):
                totals.add(a + fees[j] + fees[k])
    return totals


_PER_CLASS = _per_class_totals()


def is_official_amount(amount: float, classes: int) -> bool:
    if amount != int(amount):
        return False
    return any(int(amount) == t * n for t in _PER_CLASS for n in range(1, max(classes, 1) + 1))


def _add_years(d: date, years: int) -> date:
    try:
        return d.replace(year=d.year + years)
    except ValueError:  # 29 February
        return d.replace(year=d.year + years, day=28)


def maintenance_windows(reg: date, until: date) -> list[tuple[date, date]]:
    """When a Section 8 (and, from year 9, Section 9) filing is open.

    Years 5-6 after registration, then the last year of every ten-year period;
    each is followed by a six-month grace period, included here.
    """
    windows = [(_add_years(reg, 5), _add_years(reg, 6))]
    k = 1
    while _add_years(reg, 10 * k - 1) <= until:
        windows.append((_add_years(reg, 10 * k - 1), _add_years(reg, 10 * k)))
        k += 1
    return [(s, _add_months6(e)) for s, e in windows]


def _add_months6(d: date) -> date:
    month = d.month + 6
    year = d.year + (month - 1) // 12
    month = (month - 1) % 12 + 1
    for day in (d.day, 30, 29, 28):
        try:
            return date(year, month, day)
        except ValueError:
            continue
    raise ValueError(d)


def _days_apart(iso: str | None, day: date) -> int:
    try:
        return abs((date.fromisoformat(iso or "") - day).days)
    except ValueError:
        return 10_000


def check_notice(notice: NoticeIn, tsdr: dict | None = None, today: date | None = None) -> dict:
    """Flags for one notice. ``tsdr`` is ``tsdr.lookup()``'s answer, or None."""
    today = today or date.today()
    flags: list[Flag] = []
    has_payment = bool(notice.amounts_usd or notice.payment_link_domain)

    if notice.channel is Channel.PHONE_CALL:
        flags.append(Flag(
            "PHONE_PAYMENT_DEMAND_NEVER_USPTO" if has_payment else "PHONE_CALL",
            Severity.CRITICAL if has_payment else Severity.WARNING,
            "The USPTO does not phone to collect fees or ask for personal details. "
            "Hang up and look the mark up in TSDR yourself.",
            SRC_SCAMS))

    d = notice.sender_domain
    if d:
        if is_uspto_domain(d):
            flags.append(Flag(
                "SENDER_CLAIMS_USPTO", Severity.INFO,
                "The sender address ends in uspto.gov. A sender address can be forged, "
                "so compare what the notice says with TSDR before you act.",
                SRC_SCAMS))
        elif _looks_like_uspto(d):
            flags.append(Flag(
                "LOOKALIKE_SENDER_DOMAIN", Severity.CRITICAL,
                f"{d} imitates the USPTO but is not uspto.gov. Official email comes "
                "only from addresses ending in @uspto.gov.",
                SRC_SCAMS))
        else:
            flags.append(Flag(
                "NON_GOV_SENDER_DOMAIN", Severity.WARNING,
                f"{d} is not the USPTO. Private companies send official-looking offers; "
                "you never have to pay them to keep a registration.",
                SRC_SCAMS))

    p = notice.payment_link_domain
    if p and not is_uspto_domain(p):
        flags.append(Flag(
            "PAYMENT_OUTSIDE_USPTO", Severity.CRITICAL,
            f"The payment goes to {p}. USPTO fees are paid to the USPTO itself, "
            "on uspto.gov.",
            SRC_SCAMS))

    for amount in notice.amounts_usd:
        if not is_official_amount(amount, notice.classes):
            flags.append(Flag(
                "AMOUNT_NOT_AN_OFFICIAL_FEE", Severity.WARNING,
                f"${amount:,.2f} does not match any USPTO trademark fee we compare against "
                f"for {notice.classes} class(es), alone or combined (fees checked "
                f"{FEES_CHECKED}). Check it against the USPTO fee schedule.",
                SRC_FEES))

    purpose = notice.stated_purpose.lower()
    hits = [w for w in _SOLICITATION_WORDS if re.search(rf"\b{re.escape(w)}\b", purpose)]
    if hits:
        flags.append(Flag(
            "INVENTED_PUBLICATION_CATALOG_FEE", Severity.CRITICAL,
            f"\"{hits[0]}\" describes a private listing or publication service. "
            "The USPTO charges no such fee.",
            SRC_SCAMS))

    official = (tsdr or {}).get("record") or {}
    official_reg: date | None = None
    if official.get("registration_date"):
        try:
            official_reg = date.fromisoformat(official["registration_date"])
        except ValueError:
            official_reg = None
    reg = notice.registration_date or official_reg
    deadline_claimed = any(w in purpose for w in ("section 8", "declaration of use", "renew", "maintenance"))
    if reg is not None and deadline_claimed:
        windows = maintenance_windows(reg, today)
        if not any(s <= today <= e for s, e in windows):
            first = windows[0]
            nxt = next(((s, e) for s, e in windows if s > today), None)
            when = (f"the next one opens {nxt[0].isoformat()}" if nxt else
                    f"the first was {first[0].isoformat()} to {first[1].isoformat()}")
            # Critical only when the date is the USPTO's own record and the notice
            # asks for money: a date the seller typed may simply be mistyped.
            from_record = official_reg is not None and reg == official_reg
            from warden.m2m_store import tsdr as _tsdr
            escalate = from_record and has_payment and _tsdr.FIELDS_VERIFIED
            flags.append(Flag(
                "MAINTENANCE_NOT_DUE",
                Severity.CRITICAL if escalate else Severity.WARNING,
                "For a registration dated " f"{reg.isoformat()}"
                f"{' (the USPTO record)' if from_record else ''}, no Section 8 or renewal "
                f"filing is open today ({when}, grace period included).",
                SRC_SECTION8))

    events = official.get("events") or []
    if notice.document_date and events:
        near = [e for e in events if _days_apart(e.get("date"), notice.document_date) <= 5]
        if near:
            flags.append(Flag(
                "TSDR_EVENT_NEAR_NOTICE_DATE", Severity.INFO,
                f"TSDR records \"{near[0]['description']}\" on {near[0]['date']}. That fits the "
                "date on the notice, but it does not show who sent the notice: pay only "
                "inside the USPTO's own systems.",
                TSDR_URL.format(serial=notice.serial_number)))
        else:
            flags.append(Flag(
                "NO_TSDR_EVENT_NEAR_NOTICE_DATE", Severity.WARNING,
                f"We found no TSDR entry within 5 days of {notice.document_date.isoformat()}, "
                "the date on the notice. Before you pay, check the mark's TSDR history "
                "yourself. This is an estimate, not a finding that the notice is fake.",
                TSDR_URL.format(serial=notice.serial_number)))

    if notice.applicant_country and notice.applicant_country != "US":
        flags.append(Flag(
            "FOREIGN_DOMICILE_NEEDS_US_COUNSEL", Severity.INFO,
            "An applicant or registrant domiciled outside the US must be represented "
            "before the USPTO by a US-licensed attorney (37 CFR 2.11). If you have one, "
            "ask them whether this notice is real.",
            SRC_COUNSEL))

    if notice.serial_number and tsdr is not None and tsdr.get("status") == "not_found":
        flags.append(Flag(
            # Warning, not critical, until a live TSDR answer confirms what
            # "no such serial" looks like (docs/trademark-check-plan.md).
            "SERIAL_NOT_IN_TSDR", Severity.WARNING,
            f"TSDR returned no record for serial {notice.serial_number}. Check the "
            "number in TSDR yourself. If no mark has this serial number, the notice is "
            "very likely not from the USPTO.",
            TSDR_URL.format(serial=notice.serial_number)))

    severities = {f.severity for f in flags}
    if Severity.CRITICAL in severities:
        risk = Risk.LIKELY_SCAM
    elif Severity.WARNING in severities:
        risk = Risk.SUSPICIOUS
    else:
        risk = Risk.NO_RED_FLAGS_FOUND

    order = {Severity.CRITICAL: 0, Severity.WARNING: 1, Severity.INFO: 2}
    flags.sort(key=lambda f: order[f.severity])
    return {
        "risk": risk.value,
        "flags": [f.as_dict() for f in flags],
        "tsdr": tsdr,
        "tsdr_link": TSDR_URL.format(serial=notice.serial_number) if notice.serial_number else None,
        "fees_checked": FEES_CHECKED,
        "official_fees_usd": OFFICIAL_FEES_USD,
        "note": ("An estimate from what you entered, not a legal opinion and not the "
                 "USPTO's decision. Check the mark in TSDR, and ask your US attorney "
                 "before you pay anyone."),
    }
