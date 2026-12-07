"""TSDR ST.96 parsing: mark, dates, numbers, the Section 8 window and the event history (Task 2)."""
from __future__ import annotations

from datetime import date

import pytest

from warden.m2m_store import trademark_check as tc
from warden.m2m_store import trademark_contracts as c
from warden.m2m_store import tsdr

ST96 = b"""<?xml version="1.0" encoding="UTF-8"?>
<ns2:TrademarkTransaction xmlns:ns1="http://www.wipo.int/standards/XMLSchema/ST96/Common"
    xmlns:ns2="http://www.wipo.int/standards/XMLSchema/ST96/Trademark">
  <ns2:TrademarkBag><ns2:Trademark>
    <ns1:ApplicationNumber><ns1:ApplicationNumberText>97123456</ns1:ApplicationNumberText></ns1:ApplicationNumber>
    <ns1:ApplicationDate>2023-02-01-05:00</ns1:ApplicationDate>
    <ns1:RegistrationNumber>7,123,456</ns1:RegistrationNumber>
    <ns1:RegistrationDate>20240312</ns1:RegistrationDate>
    <ns2:MarkCurrentStatusCode>700</ns2:MarkCurrentStatusCode>
    <ns2:MarkCurrentStatusExternalDescriptionText>Registered.</ns2:MarkCurrentStatusExternalDescriptionText>
    <ns2:MarkRepresentation><ns2:MarkReproduction><ns2:WordMarkSpecification>
      <ns2:MarkVerbalElementText>ACME WIDGETS</ns2:MarkVerbalElementText>
    </ns2:WordMarkSpecification></ns2:MarkReproduction></ns2:MarkRepresentation>
    <ns2:ApplicantBag><ns2:Applicant><ns1:Contact><ns1:Name>
      <ns1:EntityName>Acme Ltd</ns1:EntityName>
    </ns1:Name></ns1:Contact></ns2:Applicant></ns2:ApplicantBag>
    <ns2:MarkEventBag>
      <ns2:MarkEvent>
        <ns2:MarkEventCategory>Prosecution</ns2:MarkEventCategory>
        <ns2:MarkEventCode>NOA</ns2:MarkEventCode>
        <ns2:MarkEventDescriptionText>NOTICE OF ALLOWANCE - E-MAILED</ns2:MarkEventDescriptionText>
        <ns2:MarkEventDate>2023-11-07-05:00</ns2:MarkEventDate>
      </ns2:MarkEvent>
      <ns2:MarkEvent>
        <ns2:MarkEventCode>R.PR</ns2:MarkEventCode>
        <ns2:MarkEventDescriptionText>REGISTERED-PRINCIPAL REGISTER</ns2:MarkEventDescriptionText>
        <ns2:MarkEventDate>2024-03-12-04:00</ns2:MarkEventDate>
      </ns2:MarkEvent>
      <ns2:MarkEvent>
        <ns2:MarkEventCode>NODATE</ns2:MarkEventCode>
        <ns2:MarkEventDescriptionText>An event with no date is dropped</ns2:MarkEventDescriptionText>
      </ns2:MarkEvent>
    </ns2:MarkEventBag>
  </ns2:Trademark></ns2:TrademarkBag>
</ns2:TrademarkTransaction>"""


def test_the_mark_and_its_dates_are_read():
    r = tsdr.parse_status(ST96)
    assert r["mark"] == "ACME WIDGETS"
    assert r["registration_date"] == "2024-03-12"      # compact form normalised
    assert r["application_date"] == "2023-02-01"       # time-zone suffix dropped
    assert r["registration_number"] == "7123456"       # separators dropped
    assert r["status_code"] == "700"
    assert r["owner"] == "Acme Ltd"


def test_the_event_history_is_read_newest_first():
    events = tsdr.parse_status(ST96)["events"]
    assert [e["code"] for e in events] == ["R.PR", "NOA"]
    assert events[0] == {"date": "2024-03-12", "code": "R.PR",
                         "description": "REGISTERED-PRINCIPAL REGISTER"}


def test_the_section_8_window_opens_in_year_5_and_closes_after_year_6():
    reg = date.fromisoformat(tsdr.parse_status(ST96)["registration_date"])
    first = tc.maintenance_windows(reg, reg)[0]
    assert first == (date(2029, 3, 12), date(2030, 9, 12))   # +5 years; +6 years + 6-month grace


def test_a_29_february_registration_still_has_a_window():
    first = tc.maintenance_windows(date(2024, 2, 29), date(2024, 2, 29))[0]
    assert first[0].year == 2029 and first[1].year == 2030


def test_the_parsed_record_fits_the_published_contract():
    c.TsdrRecord.model_validate(tsdr.parse_status(ST96))


def test_events_are_capped():
    one = (b"<ns2:MarkEvent xmlns:ns2='t'><ns2:MarkEventDate>2024-01-01</ns2:MarkEventDate>"
           b"<ns2:MarkEventDescriptionText>X</ns2:MarkEventDescriptionText></ns2:MarkEvent>")
    doc = b"<r>" + one * (tsdr.MAX_EVENTS + 20) + b"</r>"
    assert len(tsdr.parse_status(doc)["events"]) == tsdr.MAX_EVENTS


def test_a_doctype_is_refused():
    evil = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>'
    from defusedxml import DefusedXmlException
    with pytest.raises(DefusedXmlException):
        tsdr.parse_status(evil)


def test_a_rate_limit_reads_as_unavailable_with_a_reason():
    import httpx

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(429)))
    r = tsdr._fetch("97123456", client)
    assert r["status"] == "unavailable" and "rate limit" in r["detail"]


# The live shape (2026-12-06, serial 78787878): the code and description of an event sit
# under NationalMarkEvent, one level below MarkEvent; the date stays a direct child.
LIVE_EVENT = b"""<?xml version="1.0"?>
<ns2:TrademarkTransaction xmlns:ns1="c" xmlns:ns2="t"><ns2:MarkEventBag>
 <ns2:MarkEvent>
  <ns2:MarkEventCategory>National prosecution history entry</ns2:MarkEventCategory>
  <ns2:NationalMarkEvent>
   <ns2:MarkEventCode>MAILI</ns2:MarkEventCode>
   <ns2:MarkEventDescriptionText>PAPER RECEIVED</ns2:MarkEventDescriptionText>
   <ns2:MarkEventEntryNumber>16</ns2:MarkEventEntryNumber>
  </ns2:NationalMarkEvent>
  <ns2:MarkEventDate>2020-10-14</ns2:MarkEventDate>
 </ns2:MarkEvent></ns2:MarkEventBag></ns2:TrademarkTransaction>"""


def test_events_nested_under_national_mark_event_are_read():
    ev = tsdr.parse_status(LIVE_EVENT)["events"]
    assert ev == [{"date": "2020-10-14", "code": "MAILI", "description": "PAPER RECEIVED"}]


def _status(code: int, text: str) -> dict:
    import httpx

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(code, text=text)))
    return tsdr._fetch("97123456", client)


def test_a_404_is_no_such_mark_only_when_the_body_says_so():
    body = "The status is currently unavailable or data has not yet loaded for this case."
    assert _status(404, body)["status"] == "not_found"
    gateway = _status(404, " BACKEND RESPONSE STATUS: 404")        # what a bad or inactive key gets
    assert gateway["status"] == "unavailable" and "key" in gateway["detail"]
