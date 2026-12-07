"""A NaN or Infinity in a JSON body is an ordinary 422, never a 500.

Python's JSON parser accepts the NaN / Infinity tokens; the response encoder
refuses them. FastAPI's default 422 echoes the input, so before the handler in
main.py a body carrying one turned the 422 into a 500 (found by the Trademark &
IP audit, 2026-12-05, on ``amounts_usd``).
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from warden.m2m_store.trademark_check import NoticeIn


@pytest.fixture(scope="module")
def client():
    from warden.main import app
    return TestClient(app, raise_server_exceptions=False)


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_a_non_finite_number_is_a_422(client, token):
    r = client.post("/m2m-store/stores/no-such-store/trademark-check",
                    content=f'{{"channel": "email", "amounts_usd": [{token}]}}',
                    headers={"content-type": "application/json"})
    assert r.status_code == 422, r.text
    assert "amounts_usd" in json.dumps(r.json())


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_the_notice_model_refuses_non_finite_amounts(value):
    with pytest.raises(ValidationError):
        NoticeIn(channel="email", amounts_usd=[value])


def test_a_non_finite_class_in_the_candidate_check_is_a_422(client):
    r = client.post("/m2m-store/stores/no-such-store/trademarks/search/check-candidates",
                    content='{"candidate_brand": "a", "candidate_classes": [NaN], '
                            '"identifiers": ["90000001"]}',
                    headers={"content-type": "application/json"})
    assert r.status_code == 422, r.text


@pytest.mark.parametrize("token", ["NaN", "Infinity"])
def test_a_non_finite_sync_interval_is_a_422(client, token):
    r = client.post("/m2m-store/stores/no-such-store/connected-sites",
                    content='{"domain": "shop.example.com", "connector_type": "MERCHANT_XML", '
                            f'"feed_url": "https://shop.example.com/f.xml", "sync_interval_minutes": {token}}}',
                    headers={"content-type": "application/json"})
    assert r.status_code == 422, r.text
