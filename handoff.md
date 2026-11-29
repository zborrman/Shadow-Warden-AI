# Handoff — Shadow Warden AI (2026-11-28)

State of the project for whoever picks it up next. Rules live in `CLAUDE.md`;
this file is only what is in flight and what is waiting on the owner.

## Where things stand

- `main` = `7857e4e1` (#832). CI green; the VPS runs this commit (portal, gateway
  up 26 h, healthy); Vercel (www) serves the same `site/` build as `landing/`.
- The product is seller protection for Amazon sellers (`docs/seller-protection-programme.md`).
  Feature Freeze, SP-01…SP-07 and the Claims Rule apply to every change.

## Shipped in the last session (#820–#832)

| PR | What |
|---|---|
| #821 | API Reference page redesign (Redoc, two themes) |
| #822 | Site accounts retired: `/auth/login`, `/auth/signup` → 410; site `/login`, `/signup` are hand-off pages to the portal |
| #823 | Portal in the site's shell (`AppShell`); 19 off-menu screens and 5 proxies removed, old paths redirect to `/dashboard/` |
| #824 | New `/fraud-score` page (seller risk planner) |
| #826 | Two-step sign-in required on the server for every portal account |
| #827 | `scripts/analyze-arch.mjs`, `/arch-audit`, `/premium-site`, site integrity sweep (`site/tests/integrity/`) |
| #828 | Dyslexia font self-hosted; `/settings` health probe via `/api` |
| #829 | `/agentic`, `/community/*` retired → `/sellers`; their protected e2e tests now cover `/sellers` (floor still 37) |
| #830 | `/seo-implement`, `/geo-implement`, `scripts/audit-seo.mjs`, `scripts/audit-ai-search.mjs`, `scripts/ping-indexnow.mjs` |
| #831, #832 | i18n phase 1: the Listing Preflight / FraudScore tool in the portal (`portal/public/preflight/sim.html`) in 11 languages incl. Arabic (RTL) |

## Waiting on the owner (do not start without a go-ahead)

1. **i18n phase 2 — the public site.** In PR `feat/i18n-site-phase2`: `/`, `/sellers`,
   `/fraud-score`, `/price` in FR/DE/ES/IT (owner chose the storefront's five languages
   and the selling pages first). Owed: a native-speaker review of the four catalogs
   (`site/i18n/catalog/`), translated markdown twins, then the remaining pages.
2. **Arabic review** (portal tool) by a native speaker before any marketing use.
3. **SEO fixes** from `/seo-implement` (43 missing descriptions, 11 pages without
   `h1`, 5 long titles, `llms-full.txt`, FAQPage on `/sellers`) — not started.
4. **AI training-bot robots policy** — owner's call, before `/geo-implement` fixes.
5. **IndexNow** — no key published; pinging is an outward action, needs consent.
6. **`DASHBOARD_TOTP_SECRET`** must be set by the owner in `/opt/shadow-warden/.env`;
   the SOC dashboard login answers 503 until then. Agents must not write that file.

## Deferred engineering

- Split `warden/agent/tools.py` and `warden/main.py` (own phase; shared security files).
- Nine unique directories under root `skills/` left untouched.

## Gotchas that cost time

- `landing/` must equal a **Linux** build: take it from the PR's CI `site-dist`
  artifact (`gh run download <run> -n site-dist`, pick the run by `headSha`), then
  copy `site/public/.well-known`. A Windows build differs by one oklab digit.
- `route_inventory.json` and JSON configs: edit by hand, never regenerate/reformat.
- Ratchets to run before push: route inventory, anonymous-write baseline,
  suppression (`noqa`) count, scattered `getenv`.
- Bash heredocs mangle backslashes — write scripts containing `\\` with a file tool.
- Git Bash `/tmp` is not Windows Python's `/tmp`; use the session scratchpad.
- In the portal's light theme write white-on-fill as `text-[#fff]`.
