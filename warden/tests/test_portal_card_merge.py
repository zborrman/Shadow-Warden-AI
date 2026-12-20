"""Edit with AI never relabels or drops what the seller did not touch (portal/src/lib/cardMerge.ts)."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE = (ROOT / "portal/src/lib/cardMerge.ts").as_posix()

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _run(expr: str) -> Any:
    code = f"import({json.dumps('file:///' + MODULE)}).then(m => console.log(JSON.stringify({expr})))"
    out = subprocess.run(["node", "-e", code], capture_output=True, text=True, timeout=60, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_untouched_facts_keep_their_label_and_changed_ones_take_the_drafts() -> None:
    got = _run("""m.mergeCardSpecs({
      existingSpecs: {brand: 'Acme', voltage_v: '12V'},
      existingEvidence: {brand: {evidence_status: 'MERCHANT_CONFIRMED'}, voltage_v: {evidence_status: 'SOURCE_VERIFIED'}},
      drafted: {brand: {value: 'Acme', evidence_status: 'SOURCE_VERIFIED', source_excerpt: 'Acme'},
                voltage_v: {value: '24V', evidence_status: 'SOURCE_VERIFIED', source_excerpt: '24V'}},
      answers: {color: ' Black '}, removed: []})""")
    assert got["evidence"]["brand"]["evidence_status"] == "MERCHANT_CONFIRMED"      # same value: label kept
    assert got["structured"]["voltage_v"] == "24V"                                  # changed: draft's
    assert got["evidence"]["color"] == {"evidence_status": "MERCHANT_CONFIRMED", "source_excerpt": None}


def test_a_fact_the_draft_did_not_return_is_kept_and_a_removed_one_goes() -> None:
    got = _run("""m.mergeCardSpecs({existingSpecs: {a: 1, b: 2},
      existingEvidence: {a: {evidence_status: 'SOURCE_VERIFIED'}, b: {evidence_status: 'SOURCE_VERIFIED'}},
      drafted: {}, answers: {}, removed: ['b']})""")
    assert got["structured"] == {"a": 1} and list(got["evidence"]) == ["a"]
