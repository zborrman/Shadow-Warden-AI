"""Catalog Pro PR-B: disclosures, archetype in the tree, profile context, feeds."""
# ruff: noqa: F811, F401
from __future__ import annotations

from warden.m2m_store import categories

from .test_ai_feeds import API, _get, fresh
from .test_ai_feeds import client as store_client
from .test_catalog_center import _cat, _edit, _members, _tree
from .test_sales_agent import _open_store
from .test_slack_connect import _as, portal, slack_env


def _node(tree, cid):
    for n in tree:
        if n["id"] == cid:
            return n
        found = _node(n["children"], cid)
        if found:
            return found
    return None


def test_disclosures_are_a_closed_list_kept_in_order_and_inherited(portal, store_client):
    sid, _ = _open_store(store_client)
    top = _cat(store_client, sid, "top")
    leaf = _cat(store_client, sid, "leaf", top)
    r = _edit(portal, sid, top, disclosures=["PROP65_WARNING", "ALLERGEN_NOTICE", "ALLERGEN_NOTICE"])
    assert r.status_code == 200 and r.json()["disclosures"] == ["ALLERGEN_NOTICE", "PROP65_WARNING"]
    assert _edit(portal, sid, top, disclosures=["MADE_UP"]).status_code == 422
    assert _edit(portal, sid, top, disclosures="ALLERGEN_NOTICE").status_code == 422
    assert _edit(portal, sid, top, surprise=1).status_code == 422          # extra="forbid"
    assert _edit(portal, sid, leaf, disclosures=["CHOKING_HAZARD"]).status_code == 200
    tree = _tree(portal, sid)
    assert _node(tree, leaf)["resolved_disclosures"] == ["ALLERGEN_NOTICE", "CHOKING_HAZARD", "PROP65_WARNING"]
    assert _node(tree, top)["resolved_disclosures"] == ["ALLERGEN_NOTICE", "PROP65_WARNING"]
    assert _edit(portal, sid, leaf, disclosures=[]).json()["disclosures"] == []   # cleared


def test_archetype_is_inherited_and_the_tree_reports_counts_and_scores(portal, store_client):
    sid, pid = _open_store(store_client)
    top = _cat(store_client, sid, "top")
    leaf = _cat(store_client, sid, "leaf", top)
    empty = _cat(store_client, sid, "empty")
    assert _edit(portal, sid, top, card_archetype="BEAUTY_COSMETICS_FRAGRANCE").status_code == 200
    assert _edit(portal, sid, top, card_archetype="NOT_AN_ARCHETYPE").status_code == 422
    assert _members(portal, sid, leaf, "assign", pid).status_code == 200
    tree = _tree(portal, sid)
    got = _node(tree, leaf)
    assert got["archetype"]["archetype"] == "BEAUTY_COSMETICS_FRAGRANCE"
    assert got["archetype"]["source"] == "ancestor"
    assert _node(tree, top)["archetype"]["source"] == "category"
    assert _node(tree, empty)["archetype"]["archetype"] == "GENERAL_MERCHANDISE"
    assert got["sku_count"] == 1 and _node(tree, top)["sku_count"] == 1
    assert _node(tree, empty)["sku_count"] == 0
    # Unknown, never zero: nothing to average in an empty category.
    assert _node(tree, empty)["avg_ai_score"] is None and _node(tree, empty)["ai_ready_pct"] is None
    assert got["avg_ai_score"] is None or 0 <= got["avg_ai_score"] <= 100


def test_the_profile_knows_its_category_archetype_and_notices(portal, store_client):
    sid, pid = _open_store(store_client)
    assert store_client.get(f"{API}/products/{pid}/agentic-profile").json()["category"] is None
    top = _cat(store_client, sid, "top")
    assert _edit(portal, sid, top, card_archetype="BEAUTY_COSMETICS_FRAGRANCE",
                 disclosures=["ALLERGEN_NOTICE"]).status_code == 200
    assert _members(portal, sid, top, "assign", pid).status_code == 200
    ctx = store_client.get(f"{API}/products/{pid}/agentic-profile").json()["category"]
    assert ctx["archetype"] == "BEAUTY_COSMETICS_FRAGRANCE" and ctx["slug"] == "top"
    assert ctx["disclosures"] == ["ALLERGEN_NOTICE"]
    keys = {f["key"] for f in ctx["fields"]}
    assert keys and all({"key", "label", "required"} <= set(f) for f in ctx["fields"])
    # Another seller reads nothing of it.
    other = store_client.get(f"{API}/products/{pid}/agentic-profile", headers={"X-Test-Tenant": "tenant-b"})
    assert other.status_code == 404


def test_the_profile_still_loads_when_the_store_has_a_smart_category(portal, store_client):
    sid, pid = _open_store(store_client)
    top = _cat(store_client, sid, "top")
    smart = _cat(store_client, sid, "smart-one")
    assert _edit(portal, sid, smart, collection_mode="SMART",
                 smart_rules={"in_stock_only": True}).status_code == 200
    assert _members(portal, sid, top, "assign", pid).status_code == 200
    got = store_client.get(f"{API}/products/{pid}/agentic-profile")
    assert got.status_code == 200 and got.json()["category"]["slug"] in {"top", "smart-one"}


def test_disclosures_and_taxonomy_reach_both_feeds(portal, store_client):
    sid, pid = _open_store(store_client)
    top = _cat(store_client, sid, "top")
    path = "Hardware > Building Consumables > Paint"
    assert _edit(portal, sid, top, standard_taxonomy_path=path,
                 disclosures=["FLAMMABLE_HAZMAT", "AGE_RESTRICTED"]).status_code == 200
    assert _members(portal, sid, top, "assign", pid).status_code == 200
    for kind in ("openai-products", "ucp-catalog"):
        item = _get(store_client, "shop-a", kind).json()["items"][0]
        assert item["product_category"] == path
        assert item["disclosures"] == ["FLAMMABLE_HAZMAT", "AGE_RESTRICTED"]
    assert _edit(portal, sid, top, disclosures=[]).status_code == 200
    sf_item = _get(store_client, "shop-a", "ucp-catalog").json()["items"][0]
    assert "disclosures" not in sf_item                                   # empty means no key


def test_the_tree_and_edit_refuse_strangers_and_other_sellers(portal, store_client):
    sid, _ = _open_store(store_client)
    cid = _cat(store_client, sid, "mine")
    url = f"/portal/stores/{sid}/categories/{cid}"
    assert portal.patch(url, json={"disclosures": ["ALLERGEN_NOTICE"]}).status_code == 401
    assert portal.patch(url, headers=_as("tenant-b"), json={"disclosures": ["ALLERGEN_NOTICE"]}).status_code == 404
    assert categories.resolved_disclosures([], "nope") == []
