---
description: Audit this repo's git history (or the staged change) for committed passwords, tokens and API keys with gitleaks, redacted, then triage and plan the fix
---

Audit the repository for secrets that reached git. Arguments: `$ARGUMENTS`
(`--staged` to check only what is about to be committed; empty = full history).

Never print, echo, quote or reconstruct a secret value — not from the report,
not from `git show`, not from the file. Work only from the redacted output. If
you must look at the surrounding line to triage, read the line with the value
masked, or describe its shape ("40 hex chars after `token=`").

### Step 1. Scan

Run `node scripts/scan-git-secrets.mjs --json $ARGUMENTS`. It wraps gitleaks
with `--redact` and uses the same rules as CI: `.gitleaks.toml` (config) and
`.gitleaksignore` (commit-pinned, already-triaged fingerprints). A full-history
run takes about two minutes.

- Exit 2 / `status: "error"` → report the error (usually: gitleaks not installed —
  `winget install Gitleaks.Gitleaks`, `brew install gitleaks`). Never read an
  error as "clean".
- `status: "clean"` → say so, name the scope (history or staged), and check
  that the local pre-commit hook is active: `.git/hooks/pre-commit` exists and
  `.pre-commit-config.yaml` carries the `gitleaks` hook. If the hook is not
  installed, say `pre-commit install` installs it (do not run it unasked).

### Step 2. Triage each finding (`status: "leaks_found"`)

Group by `rule` and `file`; give commit, author name, date. Do not list author
e-mails. For each finding decide, with a one-line reason:

- **Live credential** — a real key, token or password, or anything you cannot
  prove is not one. Treat it as compromised.
- **False positive** — a placeholder in docs, a test fixture, an identifier
  that only looks like a key. Prove it from the code, not from the name.

### Step 3. Plan the fix

For live credentials, in this order:

1. **Rotate first.** Name which secret (env var / service) must be revoked and
   reissued, and where the new value goes (`/opt/shadow-warden/.env` on the VPS,
   GitHub Actions secrets, Vercel env). Deleting it from git does not make it
   safe: it is in clones, forks, CI caches, and GitHub keeps commits fetchable
   by SHA even after a force-push. Signing keys come from `resolve_key`
   (CLAUDE.md); a raw secret in code is the defect to fix as well.
   Do not touch the production `.env` yourself — give the owner the steps.
2. **Remove it from the code** in a normal commit (read it from the
   environment / `resolve_key` instead).
3. **History rewrite is an owner decision, not a default.** `main` is
   protected and shared; `git filter-repo --replace-text` would rewrite every
   later SHA, break open PRs and every clone, and still not redact what GitHub
   already serves by SHA. Offer it only with that cost stated, as a command for
   the owner to run, never run it.

For false positives:

- Add the exact fingerprint (`commit:path:rule:line`, full 40-hex SHA, as the
  report's `fingerprint` field gives it for history findings) to
  `.gitleaksignore` with a one-line reason above it — no globs, no quoted
  values, LF endings. `warden/tests/test_secret_scan_baseline.py` pins the
  count, so raise its stated baseline in the same change and say why.
- Never widen `.gitleaks.toml`'s allowlist with a catch-all regex; a narrow
  pattern needs the same individual justification the existing entries carry.

### Step 4. Prevent the next one

- Local: the `gitleaks` hook in `.pre-commit-config.yaml` blocks a secret in a
  staged change (`pre-commit install` once per clone; it needs Go or Docker for
  pre-commit to build the hook).
- CI: the PR gate in `ci.yml` and the weekly full-history run in
  `.github/workflows/secret-history-scan.yml` already exist — do not add a third.
