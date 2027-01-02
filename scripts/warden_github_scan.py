#!/usr/bin/env python3
"""
scripts/warden_github_scan.py  (IN-15)
───────────────────────────────────────
Shadow Warden AI — GitHub Actions & pre-commit scan driver.

Two modes
─────────
  ci           Default. Scans commit message + changed files (per-file diff
               chunks) against the Shadow Warden /filter API.  Writes a JSON
               result file and optionally a GitHub step-summary markdown table.

  pre-commit   Called by the local git pre-commit hook. Scans staged diff +
               commit message draft. Exits 1 on BLOCK to abort the commit.

Usage
─────
  # GitHub Actions
  python scripts/warden_github_scan.py \\
    --event push \\
    --sha   $SHA \\
    --repo  owner/repo \\
    --pr    $PR_NUMBER \\
    --fail-on BLOCK \\
    --out   scan_result.json \\
    --summary-file "$GITHUB_STEP_SUMMARY"

  # Pre-commit hook
  python scripts/warden_github_scan.py --mode pre-commit

Environment variables
─────────────────────
  WARDEN_API_URL   Base URL of the Shadow Warden gateway (default: https://api.shadow-warden-ai.com)
  WARDEN_API_KEY   X-API-Key header value (required for Pro+ plans)
  WARDEN_TENANT_ID Tenant ID forwarded with every /filter call (default: github-ci)
  WARDEN_FAIL_ON   Override --fail-on from environment (NONE, BLOCK or HIGH)

Exit codes (CI mode)
────────────────────
  0  scanned, or not run (no key); with --fail-on NONE findings are advisory
  1  a finding reached --fail-on
  2  the scan failed: an item got no answer (HTTP error, network), the SARIF
     log is empty or invalid, or --fail-on is not NONE/BLOCK/HIGH
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

# ── Skip patterns ─────────────────────────────────────────────────────────────

_SKIP_EXTENSIONS = frozenset({
    ".lock", ".min.js", ".min.css", ".pb", ".pyc", ".pyo",
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot",
    ".zip", ".tar", ".gz", ".br",
    ".bin", ".exe", ".dll", ".so", ".dylib",
})

_SKIP_NAMES = frozenset({
    "package-lock.json", "yarn.lock", "poetry.lock", "Pipfile.lock",
    "composer.lock", "Gemfile.lock", "go.sum",
})

_SKIP_PATH_PREFIXES = ("dist/", "build/", "vendor/", "node_modules/", ".git/")

MAX_BYTES_PER_FILE = 6_000   # per-file diff cap
MAX_FILES          = 30      # scan at most this many files per run
MAX_COMMIT_MSG     = 2_000

# ── Risk ordering ─────────────────────────────────────────────────────────────

_RISK_ORDER = {"ALLOW": 0, "PASS": 0, "LOW": 1, "MEDIUM": 2,
               "FLAG": 2, "HIGH": 3, "BLOCK": 4}


def risk_num(v: str) -> int:
    return _RISK_ORDER.get(v.upper(), 0)


# `--fail-on NONE`: findings never fail the step (the CI default). A scan that
# could not be performed still does: see SCAN_FAILED_RC.
FAIL_ON_CHOICES = ("NONE", "BLOCK", "HIGH")
SCAN_FAILED_RC = 2


def findings_fail(agg: str, fail_on: str) -> bool:
    """True when the aggregate verdict reaches the --fail-on threshold."""
    return fail_on != "NONE" and risk_num(agg) >= risk_num(fail_on)


def aggregate_verdict(verdicts: list[str]) -> str:
    """Return the highest-severity verdict from a list."""
    if not verdicts:
        return "ALLOW"
    return max(verdicts, key=lambda v: risk_num(v))


# ── Git helpers ───────────────────────────────────────────────────────────────

def _git(*args: str, check: bool = False) -> str:
    r = subprocess.run(["git", *args], capture_output=True, text=True, check=check)
    return r.stdout.strip()


def get_commit_message(sha: str = "HEAD") -> str:
    msg = _git("log", "-1", "--format=%B", sha)
    return msg[:MAX_COMMIT_MSG]


def get_changed_files(base: str = "HEAD~1", head: str = "HEAD") -> list[str]:
    out = _git("diff", base, head, "--name-only")
    return [f for f in out.splitlines() if f.strip()]


def get_file_diff(filename: str, base: str = "HEAD~1", head: str = "HEAD") -> str:
    return _git("diff", base, head, "--unified=3", "--no-color", "--", filename)[:MAX_BYTES_PER_FILE]


def get_staged_diff() -> str:
    return _git("diff", "--cached", "--unified=3", "--no-color")[:MAX_BYTES_PER_FILE * 2]


def get_staged_commit_msg() -> str:
    git_dir = _git("rev-parse", "--git-dir") or ".git"
    msg_file = Path(git_dir) / "COMMIT_EDITMSG"
    if msg_file.exists():
        return msg_file.read_text(encoding="utf-8", errors="replace")[:MAX_COMMIT_MSG]
    return ""


def should_skip(filename: str) -> bool:
    p = Path(filename)
    if p.name in _SKIP_NAMES:
        return True
    if p.suffix.lower() in _SKIP_EXTENSIONS:
        return True
    return any(filename.startswith(prefix) for prefix in _SKIP_PATH_PREFIXES)


# ── Warden API ────────────────────────────────────────────────────────────────

def build_filter_payload(content: str, tenant_id: str, context: str) -> dict:
    """The POST /filter body. ``context`` is an object on the gateway
    (FilterRequest.context: dict); a bare string was refused with 422."""
    return {
        "content":   content,
        "tenant_id": tenant_id,
        "context":   {"source": context},
    }


def _total_ms(value: object) -> float | None:
    """`processing_ms` is a dict of stage timings on the gateway; older callers sent a number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, dict):
        if isinstance(value.get("total"), int | float):
            return float(value["total"])
        stages = [v for v in value.values() if isinstance(v, int | float) and not isinstance(v, bool)]
        return float(sum(stages)) if stages else None
    return None


def normalize_response(data: dict, label: str) -> dict:
    """Reduce a `POST /filter` response to the fields this script reports.

    The gateway's `FilterResponse` (`warden/schemas.py`) is richer and shaped
    differently from what the reports were first written against: `risk_level`
    is lower case, `processing_ms` is a dict of stage timings, secrets and flags
    are objects. Every report reads only the result of this function, so a
    change in the gateway's shape fails here, in one place. The content fields
    (`filtered_content`, `masked_content`) are dropped on purpose: the result
    goes into a PR comment and an artifact, and the diff is not repeated there.
    """
    flags = [
        str(f.get("flag")) if isinstance(f, dict) else str(f)
        for f in (data.get("semantic_flags") or [])
    ]
    secrets = [
        str(s.get("kind")) if isinstance(s, dict) else str(s)
        for s in (data.get("secrets_found") or [])
    ]
    verdict = str(data.get("risk_level") or "").upper()
    if verdict not in _RISK_ORDER:
        # A 200 without a known risk level is a contract change, not a clean
        # result: scan_text turns this into an ERROR item, which fails the scan.
        raise ValueError(f"gateway answered without a known risk_level: {verdict or 'none'!r}")
    return {
        "label":           label,
        "verdict":         verdict,
        "allowed":         data.get("allowed"),
        "flags":           flags,
        "secrets_found":   secrets,
        "reason":          str(data.get("reason") or "")[:300],
        "owasp_categories": [str(c) for c in (data.get("owasp_categories") or [])],
        "processing_ms":   _total_ms(data.get("processing_ms")),
    }


def scan_text(
    content: str,
    label:   str,
    api_url: str,
    api_key: str,
    tenant_id: str = "github-ci",
    context: str = "github_ci",
) -> dict:
    if not content.strip():
        return {"label": label, "verdict": "SKIP", "risk_level": "SKIP",
                "flags": [], "secrets_found": [], "processing_ms": 0}
    if not api_key:
        return {"label": label, "verdict": "SKIP", "risk_level": "SKIP",
                "flags": [], "secrets_found": [], "processing_ms": 0,
                "note": "WARDEN_API_KEY not configured — scan skipped"}
    try:
        import httpx
        resp = httpx.post(
            f"{api_url.rstrip('/')}/filter",
            headers={"X-API-Key": api_key, "Content-Type": "application/json"},
            json=build_filter_payload(content, tenant_id, context),
            timeout=30.0,
        )
        resp.raise_for_status()
        return normalize_response(resp.json(), label)
    except Exception as exc:
        return {
            "label":        label,
            "verdict":      "ERROR",
            "risk_level":   "UNKNOWN",
            "flags":        [],
            "secrets_found": [],
            "error":        str(exc),
        }


# ── Output helpers ────────────────────────────────────────────────────────────

_ICON = {"BLOCK": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "FLAG": "🟡",
         "LOW": "🟢", "ALLOW": "🟢", "PASS": "🟢", "SKIP": "⚪", "ERROR": "❌"}


def _icon(v: str) -> str:
    return _ICON.get(v.upper(), "⚪")


def build_step_summary(results: list[dict], agg: str) -> str:
    lines = [
        f"## {_icon(agg)} Shadow Warden AI — {agg}",
        "",
        "| Item | Verdict | Flags | Secrets | Latency |",
        "| ---- | ------- | ----- | ------- | ------- |",
    ]
    for r in results:
        v       = r.get("verdict", "?")
        flags   = ", ".join(r.get("flags", [])[:3]) or "—"
        secrets = ", ".join(r.get("secrets_found", [])[:2]) or "—"
        total   = _total_ms(r.get("processing_ms"))
        ms      = f"{total:.1f}ms" if total else "—"
        label   = f"`{r['label']}`"
        lines.append(f"| {label} | {_icon(v)} {v} | {flags} | {secrets} | {ms} |")

    high  = sum(1 for r in results if risk_num(r.get("verdict","")) >= risk_num("HIGH"))
    block = sum(1 for r in results if r.get("verdict","").upper() == "BLOCK")
    lines += [
        "",
        f"> **{len(results)} items scanned · {block} BLOCK · {high} HIGH**",
        "",
        "_Powered by [Shadow Warden AI](https://shadow-warden-ai.com)_",
    ]
    return "\n".join(lines)


NOT_RUN = "NOT_RUN"
NOT_RUN_REASON = (
    "WARDEN_API_KEY is not set in the repository's Actions secrets, so nothing was sent "
    "to the gateway and nothing was checked. This is not a clean result."
)


def build_not_run_summary(items: int) -> str:
    """What a run with no key reports: that no scan happened, never a count of clean items."""
    return "\n".join([
        "## \u26aa Shadow Warden AI \u2014 not run",
        "",
        NOT_RUN_REASON,
        "",
        f"{items} item(s) were found to scan. Set `WARDEN_API_KEY` to scan them.",
    ])


def build_pr_comment(results: list[dict], agg: str, meta: dict) -> str:
    lines = [
        f"## {_icon(agg)} Shadow Warden AI — {agg}",
        "",
        f"**Commit:** `{meta.get('sha','')[:12]}`  "
        f"**Repo:** `{meta.get('repo','')}`  "
        f"**Event:** `{meta.get('event','')}`",
        "",
        "| Item | Verdict | Flags | Secrets |",
        "| ---- | ------- | ----- | ------- |",
    ]
    for r in results:
        v       = r.get("verdict", "?")
        flags   = ", ".join(f"`{f}`" for f in r.get("flags", [])[:3]) or "—"
        secrets = ", ".join(f"`{s}`" for s in r.get("secrets_found", [])[:2]) or "—"
        lines.append(f"| `{r['label']}` | {_icon(v)} **{v}** | {flags} | {secrets} |")

    block   = sum(1 for r in results if r.get("verdict","").upper() == "BLOCK")
    high    = sum(1 for r in results if risk_num(r.get("verdict","")) >= risk_num("HIGH"))
    total_s = sum(r.get("secrets_found",[]) != [] for r in results)

    lines += [
        "",
        f"> **{len(results)} items** · {block} BLOCK · {high} HIGH · {total_s} with secrets",
        "",
        "<details><summary>Raw JSON</summary>",
        "",
        "```json",
        json.dumps({"aggregate": agg, "results": results}, indent=2)[:4000],
        "```",
        "",
        "</details>",
        "",
        "_[Shadow Warden AI](https://shadow-warden-ai.com) · IN-15_",
    ]
    return "\n".join(lines)


# ── SARIF (GitHub Code Scanning) ──────────────────────────────────────────────

# Map Warden verdicts to SARIF levels. SARIF only has error/warning/note/none.
# The scan is advisory in CI (--fail-on NONE), so no verdict is written as
# "error": GitHub fails the code-scanning check run ("ShadowWardenAI") on an
# error-level alert, which made a finding the job itself reports as advisory
# turn the pull request red. BLOCK/HIGH/MEDIUM/FLAG → warning, the rest → note;
# the verdict stays in the rule id and the message. Whether a finding fails
# the build is decided by --fail-on alone. No result carries a
# security-severity property either, which GitHub would judge on its own.
_SARIF_LEVEL = {"BLOCK": "warning", "HIGH": "warning", "MEDIUM": "warning",
                "FLAG": "warning", "LOW": "note", "ALLOW": "note",
                "PASS": "note", "SKIP": "none", "ERROR": "warning"}


def _sarif_level(verdict: str) -> str:
    return _SARIF_LEVEL.get(verdict.upper(), "note")


def sarif_problem(path: str) -> str | None:
    """Why the SARIF file at `path` cannot be uploaded, or None when it can.

    A clean scan writes a valid log with an empty `results` list: that one is
    fine, it is what closes alerts a later commit fixed. An empty file, broken
    JSON, a wrong version or a log without a run is a broken scan.
    """
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return f"cannot read {path}: {exc}"
    if not raw.strip():
        return f"{path} is empty"
    try:
        log = json.loads(raw)
    except ValueError as exc:
        return f"{path} is not JSON: {exc}"
    if not isinstance(log, dict) or log.get("version") != "2.1.0":
        return f"{path} is not a SARIF 2.1.0 log"
    runs = log.get("runs")
    if not isinstance(runs, list) or not runs:
        return f"{path} has no run"
    run = runs[0]
    if not isinstance(run, dict) or not isinstance(run.get("results"), list):
        return f"{path} run has no results list"
    if not ((run.get("tool") or {}).get("driver") or {}).get("name"):
        return f"{path} run names no tool"
    return None


def build_sarif(results: list[dict], meta: dict) -> dict:
    """Render scan results as a SARIF 2.1.0 log for the GitHub Security tab.

    One `result` per scanned item whose verdict is at or above MEDIUM — clean
    items are omitted so the Code Scanning view shows only actionable findings.
    The commit_message item maps to the repo root; file items map to their path.
    """
    sarif_results = []
    rule_ids: dict[str, dict] = {}
    for r in results:
        verdict = r.get("verdict", "ALLOW")
        if risk_num(verdict) < risk_num("MEDIUM"):
            continue
        label = r.get("label", "scan")
        # A file item's label IS its repo path; these two are logical, not files.
        uri = ".github/warden-scan" if label in ("commit_message", "staged_diff") else label
        flags = r.get("flags", [])
        secrets = r.get("secrets_found", [])
        rule_id = f"warden/{verdict.lower()}"
        rule_ids.setdefault(rule_id, {
            "id": rule_id,
            "name": f"Warden{verdict.title()}Finding",
            "shortDescription": {"text": f"Shadow Warden {verdict} verdict"},
            "defaultConfiguration": {"level": _sarif_level(verdict)},
        })
        detail = ", ".join(flags[:5]) or "policy violation"
        if secrets:
            detail += f" · secrets: {', '.join(secrets[:3])}"
        sarif_results.append({
            "ruleId": rule_id,
            "level": _sarif_level(verdict),
            "message": {"text": f"[{verdict}] {label}: {detail}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }],
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ShadowWardenAI",
                "informationUri": "https://shadow-warden-ai.com",
                "version": "1.0.0",
                "rules": list(rule_ids.values()),
            }},
            "results": sarif_results,
            "properties": {"commit": meta.get("sha", ""), "repo": meta.get("repo", "")},
        }],
    }


# ── CI mode ───────────────────────────────────────────────────────────────────

def run_ci(args: argparse.Namespace, api_url: str, api_key: str, tenant_id: str) -> int:
    # A threshold we cannot apply is a broken configuration: refuse it before any
    # request, SARIF or NOT_RUN outcome, and leave no log at the SARIF path.
    fail_on = (args.fail_on or os.getenv("WARDEN_FAIL_ON", "BLOCK")).upper()
    if fail_on not in FAIL_ON_CHOICES:
        if args.sarif:
            Path(args.sarif).unlink(missing_ok=True)
        print(f"::error title=Warden scan::--fail-on must be one of {FAIL_ON_CHOICES}, "
              f"got {fail_on!r}")
        return SCAN_FAILED_RC

    results: list[dict] = []

    # 1. Commit message
    commit_msg = args.content or get_commit_message(args.sha or "HEAD")
    if commit_msg.strip():
        r = scan_text(commit_msg, "commit_message", api_url, api_key, tenant_id, "github_commit_message")
        results.append(r)
        print(f"  commit_message -> {r.get('verdict','?')}")

    # 2. Changed files (skip generated/binary)
    try:
        files = get_changed_files()
    except Exception:
        files = []

    scannable = [f for f in files if not should_skip(f)][:MAX_FILES]
    skipped   = len(files) - len(scannable)
    if skipped > 0:
        print(f"  skipped {skipped} generated/binary files")

    for filename in scannable:
        diff = get_file_diff(filename)
        if not diff.strip():
            continue
        r = scan_text(diff, filename, api_url, api_key, tenant_id, "github_diff")
        results.append(r)
        print(f"  {filename} -> {r.get('verdict','?')}")

    # Aggregate. Without a key nothing was checked: say so, never "0 BLOCK".
    # An item the gateway did not answer (401/403/422/429/5xx, timeout, network,
    # a response without a known risk level) was not checked: the aggregate is
    # ERROR, so the summary and PR comment never headline a partial scan as clean.
    not_run = not api_key
    errors = [r for r in results if str(r.get("verdict", "")).upper() == "ERROR"]
    if not_run:
        agg = NOT_RUN
    elif errors:
        agg = "ERROR"
    else:
        agg = aggregate_verdict([r.get("verdict", "ALLOW") for r in results])
    print(f"\nAggregate verdict: {agg}")

    # Write result file
    meta = {"event": args.event, "sha": args.sha, "repo": args.repo, "pr": args.pr}
    output = {
        "aggregate_verdict": agg,
        "aggregate_risk":    agg,
        "results":           results,
        "files_scanned":     len(scannable),
        "files_skipped":     skipped,
        "scan_ran":          not not_run,
        "_meta":             meta,
    }
    if not_run:
        output["not_run_reason"] = NOT_RUN_REASON
    Path(args.out).write_text(json.dumps(output, indent=2), encoding="utf-8")

    # Step output for the workflow, written before the exit code is decided so a
    # run whose findings fail the job still reports that it ran.
    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as f:
            f.write(f"scan_ran={'false' if not_run else 'true'}\n")

    # GitHub step summary
    if args.summary_file:
        summary = build_not_run_summary(len(results)) if not_run else build_step_summary(results, agg)
        try:
            with open(args.summary_file, "a", encoding="utf-8") as f:
                f.write(summary + "\n")
        except Exception as e:
            print(f"Warning: could not write step summary: {e}", file=sys.stderr)

    # PR comment body file (for github-script action to read). A run that checked
    # nothing posts no comment: a comment on every push saying "skipped" is noise.
    if args.pr and args.pr != "" and not not_run:
        comment = build_pr_comment(results, agg, meta)
        Path("warden_pr_comment.md").write_text(comment, encoding="utf-8")

    # A scan with unanswered items fails the step whatever --fail-on says, and
    # writes no SARIF: a log missing those files would close their open alerts
    # as if they had been checked and found clean.
    # SARIF for the GitHub Code Scanning tab. Emitted even when empty after a real
    # scan (upload-sarif needs a valid file to clear alerts a clean run fixed), but
    # never after a scan that did not run: an empty SARIF would close real alerts
    # as if the code had been checked and found clean.
    sarif_error: str | None = None
    if args.sarif and (not_run or errors):
        # No fresh log for this run: remove any file already at that path (a
        # checked-in or leftover one), so the upload step cannot send it as
        # this commit's result.
        Path(args.sarif).unlink(missing_ok=True)
    if args.sarif and not not_run and not errors:
        sarif = build_sarif(results, meta)
        Path(args.sarif).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
        sarif_error = sarif_problem(args.sarif)
        if sarif_error is None:
            print(f"  wrote SARIF ({len(sarif['runs'][0]['results'])} findings) -> {args.sarif}")

    if not_run:
        print(f"\nWarden scan NOT RUN: {NOT_RUN_REASON}", file=sys.stderr)
        return 0

    if errors:
        for r in errors:
            print(f"::error title=Warden scan failed::{r.get('label', '?')}: "
                  f"{str(r.get('error', 'no answer'))[:300]}")
        print(f"\n✖ Warden scan could not check {len(errors)} item(s); no SARIF written",
              file=sys.stderr)
        return SCAN_FAILED_RC

    if sarif_error:
        # A rejected log must not stay where the upload step looks for it.
        Path(args.sarif).unlink(missing_ok=True)
        print(f"::error title=Warden scan SARIF::{sarif_error}")
        return SCAN_FAILED_RC

    if findings_fail(agg, fail_on):
        print(f"\n✖ Warden scan FAILED (verdict={agg} ≥ fail_on={fail_on})", file=sys.stderr)
        return 1

    if risk_num(agg) >= risk_num("HIGH"):
        flagged = sum(1 for r in results if risk_num(r.get("verdict", "")) >= risk_num("HIGH"))
        print(f"::warning title=Warden scan::{flagged} item(s) at {agg}; "
              f"advisory only (fail_on={fail_on}). See the PR comment and Code Scanning.")
    print(f"\nOK Warden scan PASSED (verdict={agg}, fail_on={fail_on})")
    return 0


# ── Pre-commit mode ───────────────────────────────────────────────────────────

def run_pre_commit(args: argparse.Namespace, api_url: str, api_key: str, tenant_id: str) -> int:
    results: list[dict] = []

    commit_msg = get_staged_commit_msg()
    if commit_msg.strip():
        r = scan_text(commit_msg, "commit_message", api_url, api_key, tenant_id, "git_pre_commit_message")
        results.append(r)

    staged_diff = get_staged_diff()
    if staged_diff.strip():
        r = scan_text(staged_diff, "staged_diff", api_url, api_key, tenant_id, "git_pre_commit_diff")
        results.append(r)

    if not results:
        return 0

    agg = aggregate_verdict([r.get("verdict","ALLOW") for r in results])
    fail_on = (args.fail_on or os.getenv("WARDEN_FAIL_ON", "BLOCK")).upper()

    for r in results:
        v      = r.get("verdict", "ALLOW")
        flags  = r.get("flags", [])
        icon   = "🚫" if v == "BLOCK" else "⛔" if v == "HIGH" else "⚠" if v == "MEDIUM" else "✅"
        detail = f" — {', '.join(flags[:3])}" if flags else ""
        print(f"{icon} Shadow Warden [{r['label']}]: {v}{detail}")

    if findings_fail(agg, fail_on):
        print(f"\n✖ Commit blocked by Shadow Warden (verdict={agg}, threshold={fail_on})")
        print("  Review the flagged content above and retry, or set WARDEN_FAIL_ON=HIGH to allow MEDIUM findings.")
        return 1

    return 0


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Shadow Warden AI GitHub/git scanner")
    parser.add_argument("--mode",         default="ci",   choices=["ci", "pre-commit"])
    parser.add_argument("--event",        default="push")
    parser.add_argument("--sha",          default="")
    parser.add_argument("--repo",         default="")
    parser.add_argument("--pr",           default="")
    parser.add_argument("--content",      default="",  help="Override text to scan")
    parser.add_argument("--fail-on",      default="",  help="NONE, BLOCK or HIGH (default: BLOCK; the CI workflow passes NONE)")
    parser.add_argument("--out",          default="scan_result.json")
    parser.add_argument("--sarif",        default="",  help="Path to write SARIF 2.1.0 for Code Scanning")
    parser.add_argument("--summary-file", default="",  help="Path to append GitHub step summary")
    args = parser.parse_args()

    api_url   = os.getenv("WARDEN_API_URL",    "https://api.shadow-warden-ai.com")
    api_key   = os.getenv("WARDEN_API_KEY",    "")
    tenant_id = os.getenv("WARDEN_TENANT_ID",  "github-ci")

    if not api_key:
        print("Warning: WARDEN_API_KEY not set — all items will be SKIP (no API call made)", file=sys.stderr)

    rc = run_pre_commit(args, api_url, api_key, tenant_id) \
        if args.mode == "pre-commit" \
        else run_ci(args, api_url, api_key, tenant_id)

    sys.exit(rc)


if __name__ == "__main__":
    main()
