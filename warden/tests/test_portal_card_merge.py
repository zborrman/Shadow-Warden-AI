"""Edit with AI never relabels or drops what the seller did not touch (portal/src/lib/cardMerge.ts).

The module is TypeScript and is loaded by Node itself, which needs type stripping: on by default
from Node 22.18 / 23.6, behind ``--experimental-strip-types`` from 22.6. Where the Node on PATH
cannot load TypeScript (Node 20, the floor in docs/developer-guide.md), the tests skip and say why.
"""
from __future__ import annotations

import functools
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE = (ROOT / "portal/src/lib/cardMerge.ts").as_posix()


def _node(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["node", "-e", code], capture_output=True, text=True, timeout=60, check=False)


def _import(expr: str) -> str:
    return f"import({json.dumps('file:///' + MODULE)}).then(m => console.log(JSON.stringify({expr})))"


@functools.cache
def _why_not() -> str | None:
    if shutil.which("node") is None:
        return "node is not installed"
    # Load a tiny TypeScript module of our own, not cardMerge.ts: a broken cardMerge.ts must fail
    # the tests, not skip them. (process.features.typescript only exists from Node 22.10, so it
    # would skip Node 22.6-22.9 even with --experimental-strip-types.)
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "probe.ts"
        probe.write_text("export const ok: number = 1\n", encoding="utf-8")
        loaded = _node(f"import({json.dumps(probe.as_uri())}).then(m => process.exit(m.ok === 1 ? 0 : 1))")
    if loaded.returncode != 0:
        return (
            "this Node cannot load TypeScript modules: use Node 22.18+ or 23.6+, "
            "or set NODE_OPTIONS=--experimental-strip-types on Node 22.6+"
        )
    return None


@pytest.fixture(autouse=True)
def _needs_node_with_type_stripping() -> None:
    reason = _why_not()
    if reason:
        pytest.skip(reason)


def _run(expr: str) -> Any:
    out = _node(_import(expr))
    assert out.returncode == 0, out.stderr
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


def test_an_answer_given_after_a_removal_is_saved() -> None:
    # The seller removed a required fact, Missing facts asked for it again, and the seller answered.
    got = _run("""m.mergeCardSpecs({existingSpecs: {allergens: 'Milk'},
      existingEvidence: {allergens: {evidence_status: 'SOURCE_VERIFIED'}},
      drafted: {}, answers: {allergens: 'None'}, removed: ['allergens']})""")
    assert got["structured"] == {"allergens": "None"}
    assert got["evidence"]["allergens"] == {"evidence_status": "MERCHANT_CONFIRMED", "source_excerpt": None}
