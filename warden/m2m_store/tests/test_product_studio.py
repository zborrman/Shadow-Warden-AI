"""Task 19A: variants, inline identifier, duplicate, feed preview, GS1 Digital Link."""
# ruff: noqa: F811, F401
from __future__ import annotations

import pytest

from warden.m2m_store import closure, gtin, variants
from warden.m2m_store.inventory import get_inventory

from .test_ai_feeds import API, _get, fresh
from .test_ai_feeds import client as store_client
from .test_sales_agent import _open_store
from .test_slack_connect import _as, portal, slack_env


def _body(prefix: str) -> str:
    return prefix + str(gtin.check_digit(prefix))


def _variant(portal, sid, pid, tenant="tenant-a", **over):
    body = {"option_summary": "1 L", "price_minor": 1999, "stock_qty": 4} | over
    return portal.post(f"/portal/stores/{sid}/products/{pid}/variants", headers=_as(tenant), json=body)


def test_gtin_lengths_leading_zeros_and_digital_link():
    for length in (7, 11, 12, 13):
        code = _body("0" * (length - 2) + "12")
        assert gtin.normalize(code) == code
        wrong = code[:-1] + str((int(code[-1]) + 1) % 10)
        with pytest.raises(gtin.GtinError):
            gtin.normalize(wrong)
    code = _body("01234567890")
    link = gtin.digital_link("https://p.example/s/shop/", code, "AB 1/é-2")
    assert link == f"https://p.example/s/shop/01/{code.zfill(14)}?240=AB1-2"
    assert gtin.digital_link("https://p.example/s/shop", code).endswith(f"/01/{code.zfill(14)}")
    with pytest.raises(gtin.GtinError):
        gtin.digital_link("https://p.example", "123")
    assert gtin.digital_link("https://p.example", code, "a" * 40).endswith("?240=" + "a" * 32)


def test_variants_appear_in_both_feeds_under_one_group(portal, store_client):
    sid, pid = _open_store(store_client)
    code = _body("400638133393")
    r = _variant(portal, sid, pid, gtin=code, sku="P-1L", attributes={"Volume": "1 L"})
    assert r.status_code == 201, r.text
    assert _variant(portal, sid, pid, option_summary="5 L", price_minor=7999, stock_qty=0).status_code == 201
    rows = _get(store_client, "shop-a", "openai-products").json()["items"]
    assert [x["item_group_id"] for x in rows] == [pid, pid]
    one = next(x for x in rows if x["title"].endswith(" - 1 L"))
    assert one["price"] == "19.99 USD" and one["gtin"] == code and one["sku"] == "P-1L"
    assert one["availability"] == "in_stock" and one["is_eligible_checkout"] is False
    assert next(x for x in rows if x is not one)["availability"] == "out_of_stock"
    ucp = _get(store_client, "shop-a", "ucp-catalog").json()["items"]
    assert {x["item_group_id"] for x in ucp} == {pid}
    assert any(x["technical_attributes"].get("Volume") == "1 L" for x in ucp)


def test_variant_changes_reach_the_feed_and_the_preview(portal, store_client):
    sid, pid = _open_store(store_client)
    vid = _variant(portal, sid, pid).json()["id"]
    url = f"/portal/stores/{sid}/products/{pid}/variants/{vid}"
    assert _get(store_client, "shop-a", "openai-products").json()["items"][0]["price"] == "19.99 USD"
    assert portal.patch(url, headers=_as(), json={"price_minor": 2500}).status_code == 200
    assert _get(store_client, "shop-a", "openai-products").json()["items"][0]["price"] == "25.00 USD"
    view = portal.get(f"/portal/stores/{sid}/products/{pid}/ai-preview", headers=_as()).json()
    assert view["published"] is True, view["warnings"]
    assert view["openai_items"][0]["price"] == "25.00 USD" and view["ucp_items"][0]["item_group_id"] == pid
    assert portal.delete(url, headers=_as()).status_code == 204
    assert "item_group_id" not in _get(store_client, "shop-a", "openai-products").json()["items"][0]


def test_excluded_leaves_the_feed_and_an_old_form_does_not_reset_it(portal, store_client):
    sid, pid = _open_store(store_client)
    p = get_inventory().get_product(pid)
    body = p.model_dump(exclude={"tenant_id"}) | {"feed_visibility": "EXCLUDED"}
    assert store_client.post(f"{API}/products", json=body).status_code == 201
    assert _get(store_client, "shop-a", "openai-products").json()["items"] == []
    for name in ("feed_visibility", "sku", "compare_at_minor", "weight_grams", "low_stock_threshold"):
        body.pop(name)
    assert store_client.post(f"{API}/products", json=body).status_code == 201
    assert get_inventory().get_product(pid).feed_visibility == "EXCLUDED"
    row = store_client.get(f"{API}/stores/{sid}/products").json()[0]
    assert row["ai_eligible"] is False and row["variants_count"] == 0 and row["ai_score"] >= 70


def test_identifier_is_checked_and_kept_in_step_with_the_profile(portal, store_client):
    sid, pid = _open_store(store_client)
    url = f"/portal/stores/{sid}/products/{pid}/identifier"
    code = _body("01234567890")
    bad = code[:-1] + str((int(code[-1]) + 1) % 10)
    assert portal.patch(url, headers=_as(), json={"identifier_type": "UPC", "identifier_value": bad}).status_code == 422
    r = portal.patch(url, headers=_as(), json={"identifier_type": "UPC", "identifier_value": code})
    assert r.status_code == 200 and r.json()["gtin"] == code and r.json()["symbology"] == "UPC-A", r.text
    profile = store_client.get(f"{API}/products/{pid}/agentic-profile").json()["profile"]
    assert (profile["identifier_type"], profile["identifier_value"]) == ("GTIN", code)
    assert _variant(portal, sid, pid, gtin=code).status_code == 409  # one GTIN, one item
    r = portal.patch(url, headers=_as(), json={"identifier_type": "FNSKU", "identifier_value": "x00abc1234"})
    assert r.json()["fnsku"] == "X00ABC1234"


def test_duplicate_is_hidden_and_carries_no_codes(portal, store_client):
    sid, pid = _open_store(store_client)
    code = _body("400638133393")
    url = f"/portal/stores/{sid}/products/{pid}"
    portal.patch(f"{url}/identifier", headers=_as(), json={"identifier_type": "GTIN", "identifier_value": code})
    r = portal.post(f"{url}/duplicate", headers=_as())
    assert r.status_code == 201, r.text
    copy = get_inventory().get_product(r.json()["id"])
    assert copy.name.endswith("(Copy)") and copy.gtin == "" and copy.active is False and copy.stock == 0
    profile = store_client.get(f"{API}/products/{copy.id}/agentic-profile").json()["profile"]
    assert profile["identifier_type"] == "NONE" and profile["brand_name"]


def test_another_seller_and_a_stranger_get_nothing(portal, store_client):
    sid, pid = _open_store(store_client)
    vid = _variant(portal, sid, pid).json()["id"]
    base = f"/portal/stores/{sid}/products/{pid}"
    calls = (
        ("get", f"{base}/variants", None),
        ("post", f"{base}/variants", {"option_summary": "x", "price_minor": 1}),
        ("patch", f"{base}/variants/{vid}", {"stock_qty": 1}),
        ("delete", f"{base}/variants/{vid}", None),
        ("post", f"{base}/duplicate", None),
        ("patch", f"{base}/identifier", {"identifier_type": "NONE"}),
        ("get", f"{base}/ai-preview", None),
    )
    for method, url, body in calls:
        kw = {"json": body} if body else {}
        assert getattr(portal, method)(url, headers=_as("tenant-b"), **kw).status_code == 404, url
        assert getattr(portal, method)(url, **kw).status_code == 401, url


def test_the_cap_the_export_and_the_purge(portal, store_client, monkeypatch):
    sid, pid = _open_store(store_client)
    monkeypatch.setattr(variants, "MAX_VARIANTS", 1)
    assert _variant(portal, sid, pid).status_code == 201
    assert _variant(portal, sid, pid, option_summary="2 L").status_code == 409
    assert '"option_summary"' in closure.dumps(closure.export_tenant("tenant-a"))
    closure.purge_tenant("tenant-a")
    assert variants.by_parent(sid, "tenant-a") == {}


def test_a_variant_inherits_the_store_return_policy(portal, store_client, monkeypatch):
    from warden.m2m_store.documents import registry

    hosted = "https://portal.example.com/s/shop-a/policies/returns/"
    monkeypatch.setattr(registry, "feed_return_policy_url", lambda _sid: hosted)
    sid, pid = _open_store(store_client)
    url = f"{API}/products/{pid}/agentic-profile"
    profile = store_client.get(url).json()["profile"] | {"return_policy_url": ""}
    assert store_client.put(url, json=profile).status_code == 200
    _variant(portal, sid, pid)
    view = portal.get(f"/portal/stores/{sid}/products/{pid}/ai-preview", headers=_as()).json()
    assert view["store_hosted_return_policy_url"] == hosted
    assert view["openai_items"][0]["return_policy_url"] == hosted


def test_one_gtin_one_item_across_products_and_variants(portal, store_client):
    sid, pid = _open_store(store_client)
    code = _body("400638133393")
    assert _variant(portal, sid, pid, gtin=code).status_code == 201
    body = get_inventory().get_product(pid).model_dump(exclude={"tenant_id"}) | {"id": "", "gtin": code}
    assert store_client.post(f"{API}/products", json=body).status_code == 409
    assert _variant(portal, sid, pid, option_summary="   ").status_code == 422


def test_a_patch_writes_only_its_fields_and_a_create_needs_a_live_parent(portal, store_client, monkeypatch):
    sid, pid = _open_store(store_client)
    vid = _variant(portal, sid, pid).json()["id"]
    url = f"/portal/stores/{sid}/products/{pid}/variants/{vid}"
    checked = variants._checked

    def sold_meanwhile(body, *args):
        with variants._db_lock, variants._conn() as con:
            con.execute("UPDATE m2m_product_variants SET stock_qty=1 WHERE id=?", (vid,))
        return checked(body, *args)

    monkeypatch.setattr(variants, "_checked", sold_meanwhile)
    r = portal.patch(url, headers=_as(), json={"price_minor": 2500})
    assert (r.json()["price_minor"], r.json()["stock_qty"]) == (2500, 1), r.text

    def purged_meanwhile(body, *args):
        closure.purge_tenant("tenant-a")
        return checked(body, *args)

    monkeypatch.setattr(variants, "_checked", purged_meanwhile)
    assert _variant(portal, sid, pid, option_summary="2 L").status_code == 404
    assert variants.by_parent(sid, "tenant-a") == {}


def test_the_preview_does_not_claim_a_row_the_feed_leaves_out(portal, store_client, monkeypatch):
    from warden.m2m_store import ai_feeds

    sid, pid = _open_store(store_client)
    _variant(portal, sid, pid)
    _variant(portal, sid, pid, option_summary="2 L")
    monkeypatch.setattr(ai_feeds, "MAX_ITEMS", 1)
    view = portal.get(f"/portal/stores/{sid}/products/{pid}/ai-preview", headers=_as()).json()
    assert view["published"] is False and any("feed is full" in w for w in view["warnings"])
