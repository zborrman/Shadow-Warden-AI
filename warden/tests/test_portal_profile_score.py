"""The profile form's score preview (portal/src/lib/profileScore.ts) matches the server's scorer.

Loaded by Node itself, like test_portal_card_merge.py: skips on a Node without TypeScript loading.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from warden.m2m_store.agentic_profile import ProfileIn, evaluate

ROOT = Path(__file__).resolve().parents[2]
MODULE = (ROOT / "portal/src/lib/profileScore.ts").as_posix()

FULL = {
    "brand_name": "Acme", "identifier_type": "SKU", "identifier_value": "AC-100",
    "plain_description": "A plain steel bottle that holds one litre of water. " * 4,
    "technical_attributes": {"material": "steel", "volume": "1 l", "colour": "blue", "weight": "300 g"},
    "use_cases": ["hiking", "office"], "not_suitable_for": ["microwave"],
    "faq_pairs": [{"question": "Is it steel?", "answer": "Yes, it is."},
                  {"question": "What size is it?", "answer": "One litre."}],
    "english_title": "Steel bottle", "english_summary": "A plain steel bottle that holds one litre of water.",
    "return_policy_url": "https://shop.example/returns",
}
CASES = [
    ("Bottle", 0, {}),
    ("Bottle", 1, FULL),
    ("\u0411\u0443\u0442\u044b\u043b\u043a\u0430", 1, FULL | {"english_title": "", "english_summary": ""}),
    ("\u0411\u0443\u0442\u044b\u043b\u043a\u0430", 2, FULL),
    ("Bottle", 1, FULL | {"brand_name": "A", "identifier_value": "ab", "return_policy_url": "",
                          "technical_attributes": {"material": "steel", "volume": "1 l"},
                          "plain_description": "x" * 60, "use_cases": ["hiking"],
                          "faq_pairs": [{"question": "Why?", "answer": "No."}]}),
    ("Bottle", 1, FULL | {"identifier_type": "NONE", "technical_attributes": {"material": "steel"},
                          "plain_description": "\U0001F600" * 40, "not_suitable_for": []}),
]


def _node(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["node", "-e", code], capture_output=True, text=True, timeout=60, check=False,
                          encoding="utf-8")


@pytest.fixture
def _needs_node_with_type_stripping() -> None:
    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    if _node("process.exit(process.features.typescript ? 0 : 1)").returncode != 0:
        pytest.skip("this Node cannot load TypeScript modules (needs Node 22.18+ or 23.6+)")


@pytest.mark.usefixtures("_needs_node_with_type_stripping")
def test_preview_matches_the_server_score() -> None:
    server, calls = [], []
    for name, photos, raw in CASES:
        profile = ProfileIn.model_validate(raw)
        result = evaluate(name, "", profile, photos)
        assert not result["flags"], result["flags"]
        server.append(result["readiness_score"])
        calls.append([profile.model_dump(), {"productName": name, "photos": photos,
                                             "storeReturnUrl": "", "wordingPoints": 10}])
    code = (f"import({json.dumps('file:///' + MODULE)}).then(m => console.log(JSON.stringify("
            f"{json.dumps(calls)}.map(([p, c]) => m.previewScore(p, c)))))")
    out = _node(code)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout.strip().splitlines()[-1]) == server
    assert len(set(server)) >= 4  # the cases really differ


def test_the_optional_mcp_tools_on_screen_are_the_ones_the_endpoint_gates() -> None:
    import re

    from warden.m2m_store import sales_agent

    src = (ROOT / "portal/src/app/store/manage/_components/SalesAgentTab.tsx").read_text(encoding="utf-8")
    block = src[src.index("export const OPTIONAL_TOOLS"):src.index("const CHIPS")]
    shown = set(re.findall(r"name: '([a-z_]+)'", block))
    assert shown == {*sales_agent.HOSTED_TOOLS, *sales_agent.FULFILLMENT_TOOLS, *sales_agent.TRACKING_TOOLS}
