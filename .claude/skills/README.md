# Skills — Shadow Warden AI

Which Claude Code skill to reach for, and when. Every entry below was checked
against this repo — the "Anchor" column is the file or directory that justifies
it. If an anchor disappears, drop the skill from this list.

Skills come from three places:

| Source | Scope | Portable with the repo? |
|--------|-------|--------------------------|
| `.claude/skills/` (this directory) | project | **yes** — tracked in git |
| plugins (`cloudflare:`, `stripe:`, `figma:`, …) | machine | no — installed per machine |
| built-ins (`security-review`, `dataviz`, …) | machine | no — ship with Claude Code |

Only the five in this directory travel with a checkout. Everything else has to
be installed on whatever machine is running the session.

---

## Project skills (this directory)

| Skill | Use when |
|-------|----------|
| `run-warden` | Verifying a change against the real running gateway — boot, `/health`, `/filter` pipeline, route presence. Use this instead of assuming the test suite covers it. |
| `site-health-check` | Frontend audit of `site/` — Playwright smoke, WebMCP attributes, Lighthouse Agentic Browsing, `llms.txt` + `agent.json` reachability. |
| `design-recon` | Extracting a design system (color/type/spacing/motion) from a reference site or Figma file and adapting it to our tokens. |
| `shadow-warden-design` | Writing any UI — the shipped token set (light by default, opt-in dark, blue brand), the portal light map for dark-first classes, and component patterns. Read before hand-rolling CSS. |
| `ui-ux-pro-max` | Designing or reworking a page/component so it reads as professional rather than templated — styles, palettes, font pairings, UX rules, per-stack guidelines. Vendored from [nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill) (v2.15.0, commit 4f2dbb67, MIT); `scripts/search.py` queries the local CSV database, no network. Pair with `shadow-warden-design` so the tokens stay ours. |
| `design-taste-frontend` | Building, restyling or reviewing a public marketing page in `site/` so it reads as a real company site, not a template: plain copy, one system, equal edges, real product UI, hover and press feedback. Vendored **rules only** from [leonxlnx/taste-skill](https://github.com/leonxlnx/taste-skill) (tasteskill 2.5.1, commit 952435f6, MIT; `LICENSE.taste-skill`). Its scripts and 37 MB of assets were left out (network downloads, an unreviewable 1 MB bundle), and so was its Stop hook. `PROJECT.md` maps each of its steps to ours, and our tokens, the Claims Rule and SP-06 win over it. Not for signed-in portal or dashboard screens. |
| `web-design-guidelines` | A review checklist for changed UI in `site/`, `portal/` and `dashboard/`: accessibility, focus, forms, motion, typography, i18n, hydration, with `file:line` findings. Vendored from [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills) (`skills/web-design-guidelines` v1.1.0, commit 5a37a632); its rules file is the pinned snapshot of [vercel-labs/web-interface-guidelines](https://github.com/vercel-labs/web-interface-guidelines) commit 434b7f91, SHA-256 checked on vendoring (MIT; `LICENSE.vercel-web-interface-guidelines`). Markdown only. `PROJECT.md` lists where ours win: sentence case, not Title Case; "we" kept in platform commitments; both themes checked. |
| `security-audit` | Security questions, focused reviews, and — only when asked for a full audit or pen test — a multi-phase audit with independently re-verified, machine-readable findings (`report-schema.json`, checked by `validate-findings.cjs` / `validate-coverage-ledger.cjs`). Vendored from [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (commit c1c8a8c1, MIT; `LICENSE.cloudflare-security-audit-skill`). The validators read files only — no network, no subprocess (checked 2026-11-29). The full workflow delegates to sub-agents and is expensive; scope it to a subsystem. Our invariants still win: SP-01…07, fail-closed keys, GDPR content-never-logged. |
| `wada-colour-combinations` | A screen needs more colour than the tokens give (category or card accents, empty states, illustrations, a categorical chart palette). Queries the 348 combinations of Sanzo Wada's *A Dictionary of Colour Combinations* and checks each against our real light and dark surfaces: contrast, label ink, colour-blind separation, status look-alikes. Text, primary actions and status stay on the tokens. Data vendored from [mattdesl/dictionary-of-colour-combinations](https://github.com/mattdesl/dictionary-of-colour-combinations) (commit c142bd0b, MIT; `LICENSE.dictionary-of-colour-combinations`); `scripts/wada.mjs` has no dependencies and no network. |

### Web UI and motion (vendored)

From [emilkowalski/skills](https://github.com/emilkowalski/skills) (commit `c8a79627`, MIT; see
`LICENSE.emilkowalski-skills`). Markdown only, with no scripts. Anchor: `portal/src/`, `dashboard/src/`
and `site/src/`. Keep `shadow-warden-design` as the source of tokens: these skills advise on craft,
not on our palette. `write-swift`, `animate-expo`, `mobile-native` and `apple-design` were left out
because this repo has no mobile or Apple app.

| Skill | Use when |
|-------|----------|
| `emil-design-eng` | Polishing a component: the reasoning behind animation and interaction decisions. |
| `vercel-react-best-practices` | Writing or reviewing React / Next.js code in `portal/` or `dashboard/` for performance: waterfalls, bundle size, re-renders, server components (70 rules, vendored from `vercel-labs/agent-skills`, MIT). |
| `review-animations` | Reviewing motion code against a high bar. Cite its `STANDARDS.md`. |
| `improve-animations` | Auditing a whole surface's motion and planning the fixes. |
| `find-animation-opportunities` | Looking for missing motion. Read-only, and rejects most candidates. |
| `remove-animations` | Removing motion an interface does not need. |
| `animate` | Building one animation from scratch. |
| `choreograph` | Coordinating several elements that move together. |
| `animation-performance` | Keeping motion inside the frame budget. |
| `animation-vocabulary` | Turning a vague description of an effect into its exact term. |
| `break-ui` | Feeding a component worst-case data: long names, missing fields, huge counts. |
| `prototype` | Trying several versions of a UI piece behind a picker. |
| `pick-ui-library` | Choosing a frontend library. A new dependency still needs the usual review. |
| `ask-sonner` | Working with the Sonner toast library. The portal uses `react-hot-toast` today, so this has no anchor until that changes. |

## Project agents (`.claude/agents/`)

Subagents, tracked in git and written for this product's rules (SP-01…SP-07,
the Claims Rule). Each one reads `CLAUDE.md` and its sources at run time instead
of carrying a copy of the rules, so a rule change needs no edit here. None of
them writes files.

| Agent | Use when |
|-------|----------|
| `seller-claims-reviewer` | Before merging a change to seller-facing copy or `seller_kb.md`: banned phrases (including paraphrases the exact-match test misses), verdicts instead of risk, undated thresholds, claims above their matrix row. |
| `amazon-policy-researcher` | A rule, threshold or deadline needs a source: returns one draft registry record (source URL, exact quote, dates, `verified_at`, `state: draft`) for a person to approve (SP-05). |
| `seller-reply-drafter` | A buyer message, case reply or Plan of Action draft, always `PENDING_REVIEW`; the seller sends it (SP-03). |

Considered and not adopted (2026-11-25): `msitarzewski/agency-agents` — ~330
generic persona prompts with invented "memories" and experience, overlapping the
council, backend-design and design plugins already installed; its one Amazon
agent is unsourced marketing advice that would break SP-05/SP-06.

## Core toolkit

| Skill | Anchor | Use when |
|-------|--------|----------|
| `claude-api` | `anthropic` in `warden/requirements.txt` | Any work in `warden/agent/*`, `warden/staff/*`, or `warden/brain/evolve.py` — model IDs, pricing, prompt caching, tool-use loops, cost accounting. Read it before editing model routing; do not answer model/pricing questions from memory. |
| `wrangler`, `workers-best-practices` | `worker/`, `cloudflare/installer-worker/`, `cloudflare/preflight-worker/`, `workers/shadow-warden-marketplace/` | Editing or deploying any of the four Workers. All four bind KV only — there are no Durable Object, D1, or Queue bindings, so `durable-objects` does not apply. |
| `cloudflare` | `cloudflared` service in `docker-compose.yml`, `docker/Caddyfile` | Edge posture work — WAF rules, rate limits, DNS, origin lockdown. |
| `cloudflare-one` | Zero Trust / Tunnel / Access | Putting an internal service behind Access. The Jaeger endpoint (`127.0.0.1:16686`, no auth) is the open case. |
| `terraform` (MCP) | `infra/terraform/main.tf` | Any change under `infra/terraform/`. Get explicit confirmation before `create_run` / `apply_run`. |
| `stripe-best-practices`, `stripe-docs`, `explain-error` | `warden/stripe_billing.py`, `warden/tests/test_stripe_billing_v25.py` | Billing work. Note this repo runs **two** providers — Stripe and Lemon Squeezy (`warden/lemon_billing.py`, `site/src/config/lemonsqueezy.ts`); confirm which path you are in before changing either. |
| `mcp-server-dev:build-mcp-server` | `warden/mcp/gateway.py`, `.mcp.json` | Extending the paid MCP gateway or the ACP protocol surface. |
| `playwright` (MCP) | `site/playwright.config.ts` | Driving a browser directly. The 37 site assertions are a protected loop invariant — never weaken one to make a run go green. |
| `dataviz` | Recharts in `dashboard/` + `portal/`, Streamlit `warden/analytics/pages/`, Grafana | **Before** writing any chart, stat tile, or dashboard layout, in any of the three frontends. |
| `web-perf`, `chrome-devtools` | `site/` (Astro) | Core Web Vitals, Lighthouse, render-blocking and layout-shift work. `site-health-check` already wraps the Lighthouse pass — reach for these when you need to go deeper. |
| `impeccable`, `ui-ux-pro-max`, `frontend-design` | `DESIGN.md`, `.impeccable/`, `packages/ui/` | UI/UX design and polish across `site/`, `dashboard/`, `portal/`. Pair with `shadow-warden-design` so the tokens stay ours. |
| `security-review`, `coderabbit:code-review`, `simplify` | `.github/workflows/claude-security-review.yml` | Before opening a PR, especially one touching the security-critical file list that triggers the Opus audit. |
| `loop`, `schedule`, `update-config` | `.github/workflows/autonomous-security-loop.yml` | Recurring or scheduled work, and any hook/permission/settings change. The nightly 02:00 UTC audit is exactly this shape. |

## Deliberately not used

Named here so they do not get re-evaluated every session.

| Skill / cluster | Why not |
|-----------------|---------|
| `durable-objects`, `sandbox-sdk`, `agents-sdk` | The four Workers bind KV only; no DO, no sandbox, and SOVA runs in FastAPI, not on Workers. |
| `supabase` (2), `prisma`, `base44` (3) | Not in the stack — storage is Postgres + Redis + per-module SQLite + MinIO. |
| `figma` (10) | No Figma files in the workflow; `design-recon` already covers extracting a design system from a reference. |
| `canva` (6), `gamma` | Marketing collateral, no code path. |
| wiki cluster (13: `wiki-*`, `cross-linker`, `tag-taxonomy`, `llm-wiki`, `*-ingest`) | Personal Obsidian knowledge management. Unrelated to `obsidian-plugin/` and `warden/integrations/obsidian/`, which are product features. |
| most `slack:*` | Slack is an alert **sink** here (`warden/alerting.py`), not a workspace we read. `slack:block-kit` is the exception — useful for formatting alert payloads. |
| `agent-sdk-dev` | The autonomous loop shells out to `claude --print`; it is not an Agent SDK application. |
| `cloudflare-email-service`, `cloudflare-one-migrations` | No transactional email path; no Zscaler/legacy SASE migration. |

## Open candidate

`turnstile-spin` has **zero** references in the repo, but `POST /auth/signup` is
public and Cloudflare Bot Fight Mode has repeatedly broken legitimate flows
(see `docs/cloudflare-waf.md`). This is the one uninstalled skill that maps to a
real open problem.
