"""Task 07: the tmsearch query builder and the TSDR candidate check."""
from __future__ import annotations

import re

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from warden.m2m_store import store_quota, tm_search, tsdr

API = "/m2m-store"
BUILD = "/trademarks/search/build-queries"
CHECK = "/trademarks/search/check-candidates"


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("M2M_STORE_DB_PATH", str(tmp_path / "m2m.db"))
    from warden import config
    monkeypatch.setattr(config.settings, "tsdr_api_key", "test-key", raising=False)
    monkeypatch.setattr(tsdr, "_redis", lambda: None)
    monkeypatch.setattr(store_quota, "_redis", lambda: None)
    tsdr._local.clear()
    store_quota._local.clear()
    from warden.m2m_store import inventory as inv_mod
    inv_mod._inventory = inv_mod.InventoryManager()
    yield
    tsdr._local.clear()
    store_quota._local.clear()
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


def _store(client, tenant="tenant-a", slug="acme") -> str:
    r = client.post(f"{API}/stores", json={"slug": slug, "name": "Acme", "locales": ["en"]},
                    headers={"X-Test-Tenant": tenant})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _q(**kw):
    return tm_search.build_clearance_queries(tm_search.QueryRequest(**kw))


def _by_id(out):
    return {p["id"]: p["query"] for p in out["queries"]}


# --- the builder ---------------------------------------------------------------------

def test_the_four_passes_follow_the_syntax_rules():
    out = _q(brand_name="Photon Skies", nice_classes=[9, 42], coordinated_classes=[9],
             goods_keywords=["Software", "Apps"], design_codes=["26.17.13"])
    q = _by_id(out)
    assert set(q) == {"exact", "expanded_class", "phonetic_variants", "goods_and_design"}
    assert q["exact"] == 'CM:"photon skies" AND LD:true'
    assert q["expanded_class"] == ("CM:*photon* AND CM:*skie* AND LD:true "
                                   "AND (IC:(009 042) OR CC:(009))")
    assert "GS:(software apps)" in q["goods_and_design"] and "DC:(261713)" in q["goods_and_design"]
    assert q["phonetic_variants"].startswith("CM:(")


@pytest.mark.parametrize("name", ["Acme", "“Acme Rocket”", "ACME*Rocket?", "Ünï Brand"])
def test_no_wildcard_or_curly_quote_ever_sits_inside_quotes(name):
    out = _q(brand_name=name, nice_classes=[9], goods_keywords=["tools"])
    for p in out["queries"]:
        for quoted in re.findall(r'"([^"]*)"', p["query"]):
            assert "*" not in quoted and "?" not in quoted
        assert not re.search(r"[“”‘’]", p["query"])
        # terms are lowercase, tags uppercase
        assert not re.search(r"\b[a-z]{2}:", p["query"])


def test_classes_are_zero_padded_and_checked():
    assert "IC:(001 045)" in _by_id(_q(brand_name="acme", nice_classes=[1, 45]))["expanded_class"]
    with pytest.raises(tm_search.QueryBuildError):
        _q(brand_name="acme", nice_classes=[46])
    with pytest.raises(tm_search.QueryBuildError):
        _q(brand_name="acme", design_codes=["2617"])


def test_user_text_cannot_add_syntax():
    out = _q(brand_name='acme" OR CM:*', goods_keywords=["x) OR (IC:009"])
    joined = " ".join(p["query"] for p in out["queries"])
    assert joined.count('"') <= 2 and "OR (IC:009" not in joined


def test_a_name_with_no_letters_is_refused():
    with pytest.raises(tm_search.QueryBuildError):
        _q(brand_name="***")


def test_phonetic_variants_are_deterministic():
    a = _by_id(_q(brand_name="Phoenix Kwik"))["phonetic_variants"]
    assert a == _by_id(_q(brand_name="Phoenix Kwik"))["phonetic_variants"]
    assert "*foenixkwik*" in a


# --- the routes ----------------------------------------------------------------------

def test_build_route_needs_an_owned_store(client):
    sid = _store(client)
    ok = client.post(f"{API}/stores/{sid}{BUILD}", json={"brand_name": "Acme"})
    assert ok.status_code == 200 and ok.json()["launcher_url"] == tm_search.TMSEARCH_URL
    other = client.post(f"{API}/stores/{sid}{BUILD}", json={"brand_name": "Acme"},
                        headers={"X-Test-Tenant": "tenant-b"})
    assert other.status_code == 404
    assert client.post(f"{API}/stores/{sid}{BUILD}", json={"brand_name": "a",
                       "nice_classes": [99]}).status_code == 422


def _found(mark="ACME ROCKET", classes=(9,), text="Registered", code="700"):
    return {"status": "found", "cache_source": "TSDR_LIVE",
            "record": {"mark": mark, "status_text": text, "status_code": code,
                       "classes": list(classes), "owner": "Acme Inc"}}


def test_check_scores_each_candidate(client, monkeypatch):
    sid = _store(client)
    table = {"90000001": _found("ACME", (9,)), "90000002": _found("ACME ROCKET", (25,)),
             "90000003": _found("OTHER", (9,)), "90000004": _found("ACME", (9,), "Abandoned", "602"),
             "90000005": {"status": "not_found", "cache_source": "TSDR_LIVE"}}
    monkeypatch.setattr(tsdr, "lookup", lambda serial, **kw: table[serial])
    body = {"candidate_brand": "Acme", "candidate_classes": [9], "identifiers": list(table)}
    r = client.post(f"{API}/stores/{sid}{CHECK}", json=body)
    assert r.status_code == 200, r.text
    rows = {x["serial"]: x for x in r.json()["results"]}
    assert rows["90000001"]["overlap_level"] == "HIGH" and rows["90000001"]["exact_name_match"]
    assert rows["90000002"]["overlap_level"] == "MEDIUM"      # name inside, class 25 not mine
    assert rows["90000003"]["overlap_level"] == "MEDIUM"      # same class only
    assert rows["90000004"]["overlap_level"] == "DEAD_MARK"
    assert rows["90000005"]["status"] == "not_found" and "overlap_level" not in rows["90000005"]
    assert "not legal advice" in r.json()["note"]


def test_substring_in_a_shared_class_is_high_and_nothing_shared_is_low():
    rec = {"mark": "ACME ROCKET", "status_text": "Registered", "classes": [9]}
    assert tm_search.overlap("acme", [9], rec)["overlap_level"] == "HIGH"
    assert tm_search.overlap("zebra", [25], rec)["overlap_level"] == "LOW"
    assert tm_search.overlap("acme", [9], {"mark": "X"} | {"status_text": "Registered"})["classes_known"] is False


def test_bad_input_is_a_422(client):
    sid = _store(client)
    url = f"{API}/stores/{sid}{CHECK}"
    too_many = [f"9000{i:04d}" for i in range(11)]
    assert client.post(url, json={"candidate_brand": "a", "identifiers": too_many}).status_code == 422
    assert client.post(url, json={"candidate_brand": "a", "identifiers": ["123"]}).status_code == 422


def test_another_tenant_gets_a_404(client):
    sid = _store(client)
    r = client.post(f"{API}/stores/{sid}{CHECK}", json={"candidate_brand": "a",
                    "identifiers": ["90000001"]}, headers={"X-Test-Tenant": "tenant-b"})
    assert r.status_code == 404


def test_the_quota_stops_a_batch_part_way_with_what_was_read(client, monkeypatch):
    sid = _store(client)
    calls = []

    def fake(serial, **kw):
        calls.append(serial)
        if len(calls) == 3:
            raise store_quota.StoreQuotaError("tsdr", 42)
        return _found()

    monkeypatch.setattr(tsdr, "lookup", fake)
    ids = ["90000001", "90000002", "90000003", "90000004"]
    r = client.post(f"{API}/stores/{sid}{CHECK}", json={"candidate_brand": "acme", "identifiers": ids})
    j = r.json()
    assert r.status_code == 200 and len(j["results"]) == 2
    assert j["quota_exceeded"] is True and j["retry_after"] == 42 and len(calls) == 3


def test_an_empty_allowance_is_a_429_with_retry_after(client, monkeypatch):
    sid = _store(client)

    def fake(serial, **kw):
        raise store_quota.StoreQuotaError("tsdr", 30)

    monkeypatch.setattr(tsdr, "lookup", fake)
    r = client.post(f"{API}/stores/{sid}{CHECK}", json={"candidate_brand": "a",
                    "identifiers": ["90000001"]})
    assert r.status_code == 429 and r.headers["Retry-After"] == "30"


def test_nice_classes_are_read_from_the_tsdr_document():
    xml = b"""<r xmlns:c="urn:c"><c:GoodsServicesClassification><c:ClassificationKindCode>Primary</c:ClassificationKindCode><c:NationalClassNumber>200</c:NationalClassNumber></c:GoodsServicesClassification><c:GoodsServicesClassification><c:ClassificationKindCode>Nice</c:ClassificationKindCode><c:ClassNumber>9</c:ClassNumber></c:GoodsServicesClassification><c:GoodsServicesClassification><c:ClassificationKindCode>Nice</c:ClassificationKindCode><c:ClassNumber>42</c:ClassNumber></c:GoodsServicesClassification><c:MarkVerbalElementText>ACME</c:MarkVerbalElementText></r>"""
    assert tsdr.parse_status(xml)["classes"] == [9, 42]
