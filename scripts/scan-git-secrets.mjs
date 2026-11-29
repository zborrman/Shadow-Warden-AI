#!/usr/bin/env node
// Local, on-demand secret scan of this repository's git history (or the staged
// change), wrapping gitleaks with --redact so a matched secret never reaches the
// terminal, a log or an LLM's context. Used by `/git-secrets-audit`.
//
//   node scripts/scan-git-secrets.mjs            # full reachable history
//   node scripts/scan-git-secrets.mjs --staged   # only what is staged (pre-commit)
//   node scripts/scan-git-secrets.mjs --json     # machine-readable report
//
// Same rules and verdicts as CI: gitleaks reads .gitleaks.toml (config) and
// .gitleaksignore (commit-pinned triaged fingerprints) from the repo root, so a
// finding here is one CI's weekly history scan would also report.
//
// Exit codes: 0 clean, 1 findings, 2 could not scan (no gitleaks, not a repo,
// gitleaks error). An error is never reported as "clean".
//
// Privacy: commit author *names* are printed, e-mail addresses never are.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const args = new Set(process.argv.slice(2));
const STAGED = args.has('--staged');
const JSON_OUT = args.has('--json');
const LIMIT = 200;

const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim();

function fail(message) {
  if (JSON_OUT) console.log(JSON.stringify({ status: 'error', error: message }, null, 2));
  else console.error(`scan-git-secrets: ${message}`);
  process.exit(2);
}

function gitleaksBinary() {
  const candidates = ['gitleaks'];
  if (process.platform === 'win32' && process.env.LOCALAPPDATA) {
    // winget adds a link here but an already-open shell has not re-read PATH.
    candidates.push(path.join(process.env.LOCALAPPDATA, 'Microsoft', 'WinGet', 'Links', 'gitleaks.exe'));
  }
  for (const c of candidates) {
    try { execFileSync(c, ['version'], { stdio: 'ignore' }); return c; } catch { /* next */ }
  }
  return null;
}

const bin = gitleaksBinary();
if (!bin) {
  fail('gitleaks is not installed or not on PATH (Windows: winget install Gitleaks.Gitleaks; '
    + 'macOS: brew install gitleaks; Linux: https://github.com/gitleaks/gitleaks/releases).');
}

const report = path.join(os.tmpdir(), `gitleaks-${crypto.randomUUID()}.json`);
const gitleaksArgs = STAGED
  ? ['git', '--staged', root]
  : ['git', root];
gitleaksArgs.push(
  '--redact', '--no-banner', '--exit-code', '1',
  '--config', path.join(root, '.gitleaks.toml'),
  '--gitleaks-ignore-path', path.join(root, '.gitleaksignore'),
  '--report-format', 'json', '--report-path', report,
);

let findings = [];
try {
  try {
    execFileSync(bin, gitleaksArgs, { stdio: 'pipe', maxBuffer: 64 * 1024 * 1024 });
  } catch (err) {
    if (err?.status !== 1) {
      fail(`gitleaks failed (exit ${err?.status ?? '?'}): ${(err?.stderr?.toString('utf8') || String(err)).trim().slice(0, 800)}`);
    }
  }
  const raw = fs.existsSync(report) ? fs.readFileSync(report, 'utf8').trim() : '';
  findings = raw ? JSON.parse(raw) : [];
} finally {
  fs.rmSync(report, { force: true });
}

// --redact replaces the secret in Match/Secret with "REDACTED"; Secret is
// dropped anyway, and Match is re-checked so an unredacted value cannot leak
// through a gitleaks regression.
const leaks = findings.map((f) => ({
  rule: f.RuleID,
  description: f.Description,
  file: f.File,
  line: f.StartLine,
  commit: (f.Commit || '').slice(0, 10) || '(staged)',
  author: f.Author || '',
  date: f.Date && !String(f.Date).startsWith('0001') ? f.Date : '',
  fingerprint: f.Fingerprint,
  match: String(f.Match || '').includes('REDACTED') ? f.Match : '[withheld: not redacted]',
}));

const result = {
  status: leaks.length ? 'leaks_found' : 'clean',
  scope: STAGED ? 'staged' : 'history',
  total: leaks.length,
  leaks: leaks.slice(0, LIMIT),
  truncated: leaks.length > LIMIT,
};

if (JSON_OUT) {
  console.log(JSON.stringify(result, null, 2));
} else if (!leaks.length) {
  console.log(`clean: no secrets in ${STAGED ? 'the staged change' : 'reachable history'} `
    + '(rules: .gitleaks.toml, triaged: .gitleaksignore)');
} else {
  console.log(`${leaks.length} finding(s) in ${STAGED ? 'the staged change' : 'reachable history'}:\n`);
  for (const l of result.leaks) {
    console.log(`  [${l.rule}] ${l.file}:${l.line}  commit ${l.commit}  ${l.author} ${l.date.slice(0, 10)}`);
    console.log(`      ${l.match}`);
    console.log(`      fingerprint ${l.fingerprint}`);
  }
  if (result.truncated) console.log(`\n  … ${leaks.length - LIMIT} more (use --json)`);
}
process.exit(leaks.length ? 1 : 0);
