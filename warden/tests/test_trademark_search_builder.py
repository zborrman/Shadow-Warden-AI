"""The tmsearch query builder and the overlap signals, as pure functions.

CI measures coverage over ``warden/tests`` only; these keep the pure parts of Task 07
exercised there (the route tests are in ``test_trademark_search.py``).
"""
from __future__ import annotations

import re

import pytest
from pydantic import ValidationError

from warden.m2m_store import tm_search, tsdr


def _q(**kw):
    return tm_search.build_clearance_queries(tm_search.QueryRequest(**kw))


def _by_id(out):
    return {p["id"]: p["query"] for p in out["queries"]}


def test_four_passes_follow_the_syntax_rules():
    out = _q(brand_name="Photon Skies", nice_classes=[9, 42], coordinated_classes=[9],
             goods_keywords=["Software", "Apps"], design_codes=["26.17.13"], owner_filter="Acme Inc")
    q = _by_id(out)
    assert set(q) == {"exact", "expanded_class", "phonetic_variants", "goods_and_design"}
    assert q["exact"] == 'CM:"photon skies" AND LD:true AND OW:"acme inc"'
    assert "(IC:(009 042) OR CC:(009))" in q["expanded_class"]
    assert "GS:(software apps)" in q["goods_and_design"] and "DC:(261713)" in q["goods_and_design"]


def test_live_only_can_be_switched_off_and_a_single_word_is_not_quoted():
    q = _by_id(_q(brand_name="Acme", live_only=False))
    assert q["exact"] == "CM:acme"
    assert "LD:true" not in " ".join(q.values())


@pytest.mark.parametrize("name", ["Acme", "“Acme Rocket”", "ACME*Rocket?", "Ünï Brand"])
def test_no_wildcard_or_curly_quote_sits_inside_quotes(name):
    out = _q(brand_name=name, nice_classes=[9], goods_keywords=["tools"])
    for p in out["queries"]:
        for quoted in re.findall(r'"([^"]*)"', p["query"]):
            assert "*" not in quoted and "?" not in quoted
        assert not re.search(r"[“”‘’]", p["query"])


def test_warnings_for_curly_quotes_wildcards_and_missing_passes():
    out = _q(brand_name="“acme*”")
    assert any("Curly" in w for w in out["warnings"])
    assert any("Wildcards" in w for w in out["warnings"])
    assert any("goods keywords" in w for w in out["warnings"])
    assert "common-law" in out["note"]


def test_a_name_with_no_variants_skips_that_pass():
    out = _q(brand_name="mmm")
    assert "phonetic_variants" not in _by_id(out)
    assert any("variants" in w for w in out["warnings"])


def test_classes_are_zero_padded_and_checked():
    assert "IC:(001 045)" in _by_id(_q(brand_name="acme", nice_classes=[1, 45]))["expanded_class"]
    for bad in ({"nice_classes": [46]}, {"coordinated_classes": [0]}, {"design_codes": ["2617"]}):
        with pytest.raises(tm_search.QueryBuildError):
            _q(brand_name="acme", **bad)


def test_user_text_cannot_add_syntax():
    out = _q(brand_name='acme" OR CM:*', goods_keywords=["x) OR (IC:009"])
    joined = " ".join(p["query"] for p in out["queries"])
    assert "OR (IC:009" not in joined and joined.count('"') <= 4


def test_a_name_with_no_letters_is_refused():
    with pytest.raises(tm_search.QueryBuildError):
        _q(brand_name="***")


def test_phonetic_variants_are_deterministic():
    a = _by_id(_q(brand_name="Phoenix Kwik"))["phonetic_variants"]
    assert a == _by_id(_q(brand_name="Phoenix Kwik"))["phonetic_variants"]
    assert "*foenixkwik*" in a


def test_candidate_request_cleans_and_limits_input():
    ok = tm_search.CandidateRequest(candidate_brand="a", candidate_classes=[9, 9, 1],
                                    identifiers=["9000-0001", "90000001", "90000002"])
    assert ok.identifiers == ["90000001", "90000002"] and ok.candidate_classes == [1, 9]
    for bad in ({"identifiers": ["123"]}, {"identifiers": [f"9000{i:04d}" for i in range(11)]},
                {"identifiers": ["90000001"], "candidate_classes": [46]}):
        with pytest.raises(ValidationError):
            tm_search.CandidateRequest(candidate_brand="a", **bad)


def test_overlap_levels():
    rec = {"mark": "ACME ROCKET", "status_text": "Registered", "classes": [9]}
    assert tm_search.overlap("acme", [9], rec)["overlap_level"] == "HIGH"
    assert tm_search.overlap("acme rocket", [25], rec)["exact_name_match"] is True
    assert tm_search.overlap("acme", [25], rec)["overlap_level"] == "MEDIUM"
    assert tm_search.overlap("zebra", [9], rec)["overlap_level"] == "MEDIUM"
    assert tm_search.overlap("zebra", [25], rec)["overlap_level"] == "LOW"
    dead = {"mark": "ACME", "status_text": "Abandoned because of no response", "status_code": "602"}
    assert tm_search.overlap("acme", [9], dead)["overlap_level"] == "DEAD_MARK"
    assert tm_search.overlap("acme", [9], {"mark": "X", "status_text": "Registered"})["classes_known"] is False


def test_tsdr_link_and_nice_classes_from_the_document():
    assert "caseNumber=90000001" in tm_search.tsdr_link("90000001")
    xml = (b'<r xmlns:c="urn:c"><c:GoodsServicesClassification><c:ClassificationKindCode>Primary'
           b'</c:ClassificationKindCode><c:NationalClassNumber>200</c:NationalClassNumber>'
           b'</c:GoodsServicesClassification><c:GoodsServicesClassification><c:ClassificationKindCode>'
           b'Nice</c:ClassificationKindCode><c:ClassNumber>42</c:ClassNumber>'
           b'</c:GoodsServicesClassification><c:GoodsServicesClassification><c:ClassificationKindCode>'
           b'Nice</c:ClassificationKindCode><c:ClassNumber>9</c:ClassNumber>'
           b'</c:GoodsServicesClassification><c:MarkVerbalElementText>ACME</c:MarkVerbalElementText></r>')
    assert tsdr.parse_status(xml)["classes"] == [9, 42]
