# Trademark notice check — build plan

Owner request 2026-12-05: a "Trademark & IP" section in the Store Builder's
side menu that helps a seller tell a real USPTO notice from a solicitation
scam. English only (the owner's choice; the label falls back to English in the
other ten portal languages).

The owner's brief (`master_plan_trademark_shield_for_claude_code.md`) was
written for another repository layout. This plan maps it onto this one and
records where it departs from the brief, and why.

## Departures from the brief

| Brief | Here | Why |
|-------|------|-----|
| `services/m2m_store/trademarks/*`, `apps/portal/…` | `warden/m2m_store/trademark_check.py`, `warden/m2m_store/tsdr.py`, `portal/src/app/store/manage/_components/TrademarkTab.tsx` | the real paths; freeze: no new top-level package |
| a new FastAPI router + compose service | one route in the existing `/m2m-store` router; compose passes `TSDR_API_KEY` only | freeze: no new routers |
| `verdict = "SCAM_BLOCKED"` | `risk = likely_scam / suspicious / no_red_flags_found` | SP-06: risk, never a verdict; the platform blocks nothing |
| `brand_tsdr_verified: true` in the public UCP feed | **not built** | a serial number a seller types proves nothing about who owns the mark; anyone could type a famous brand's number and have agents read "verified". Needs proof of ownership first |
| raw `.eml`/`.pdf` hashed in the browser, server keeps only the hash and flags | the browser reads the file and sends only fields (sender domain, amounts, channel, serial, dates) plus the file's SHA-256; the server keeps the outcome (risk, flag codes, channel, serial, SHA-256) and no text or amounts | the server cannot check a hash for scam signs; the content stays with the seller |
| TEAS "fully retired on 2026-12-05" flag | not encoded | no source found; SP-05 — every rule has a source |
| a `@uspto.gov` sender reads as genuine | never | a From header can be forged; the answer always says "check TSDR yourself" |

## Update 2026-12-05 (brief v2)

The second brief adds stored records. They are built, with two departures:

| Brief v2 | Here | Why |
|----------|------|-----|
| PostgreSQL tables with row-level security, Alembic migration | three tables in the store's SQLite database (`ddl_registry`, `db_key="m2m_store"`): `m2m_trademark_checks`, `m2m_trademarks`, `m2m_brand_cases`, with CHECK constraints | the whole store lives there; the Alembic tree is Postgres-only by design; splitting one module across two databases is a data-layer change that belongs to Track B. Isolation is the module's own: `tenant_id` on every query, another seller's row is a 404 (tested on every route) |
| `trademark_scam_audits` with `evidence_sha256` | `m2m_trademark_checks`: risk, flag codes, channel, serial, SHA-256 (64 hex or empty); rolling cap of 500 per store | as asked; no text, no amounts |
| `store_amazon_brand_cases` | `m2m_brand_cases`: Amazon case ID (shape-checked), kind, status, opened date, optional link to a mark; no free text | free text would need the injection screen and sealing that customer notes have |
| `trademark_records.ucp_feed_synced` + CHECK "registered only", `brand_tsdr_verified` in the feed | marks are kept, **nothing is published** | "registered" does not mean "registered to this seller": anyone can add a famous brand's serial. Closing that needs proof of ownership (a registered entity, or SP-API Brand Registry in S5) |
| `verdict = "SCAM_BLOCKED"` | risk levels | SP-06, the owner's invariant of 2026-11-24 |

All three tables are in the account export and are deleted when an account closes (`closure.py`).

## Stages and their gates

Every stage ends with: `ruff`, `mypy`, the stage's own tests, and the ratchets
(route inventory, anonymous read/write probes, tenant isolation, scattered
`getenv`, counter-less fail-open). The portal stage adds `tsc` and `next build`.

1. **Rules engine** (`trademark_check.py`) — pure, deterministic, no network.
   Sender domain (exact `uspto.gov` or a subdomain; look-alikes and punycode
   flagged), phone call with a payment demand, amounts that are no official
   per-class fee, wording of known private "registry/publication" offers,
   Section 8 window from the registration date, foreign domicile (37 CFR 2.11).
   Fees and sources carry `FEES_CHECKED`. Gate: unit tests per flag.
2. **TSDR client** (`tsdr.py`) — `https://tsdrapi.uspto.gov/ts/cd/casestatus/sn{serial}/info`,
   key from `TSDR_API_KEY` sent as `USPTO-API-KEY`, serial `^\d{8}$`, constant
   host, `defusedxml`, 1 MB cap, 10 s timeout, 12 h cache in Redis (in-process
   fallback) with a lock against a stampede. No key → the check runs without
   TSDR and says so. Gate: tests on an XML fixture; XXE payload refused; no
   real request. The ST.96 field names are not yet checked against a live
   answer — probe once the key exists.
3. **Route** — `POST /m2m-store/trademark-check`, `OwnerDep`, per-IP limit,
   keeps the outcome only (risk, flag codes, channel, serial, file SHA-256), logs nothing. Gate: auth/anonymous tests,
   route inventory, openapi export.
4. **Portal** — `TrademarkTab.tsx` in the Store Builder side menu (group
   "Brand"), shared `settings` components and the AppShell look; an optional
   `.eml` file read in the browser to prefill the form. Gate: `tsc`, build.
5. **Claims + docs** — a capability-matrix row, CLAUDE.md exemption line,
   `.env.example`. Gate: claims tests.
6. **Walk every button** — Playwright against the local portal and the mock
   gateway: every Store Builder section, every button on the new screen,
   error and empty states. Fix what fails.

## Go-live gate for TSDR

Before `TSDR_API_KEY` goes into the production `.env`: one live probe with a
known registered serial and one with a serial that does not exist, to confirm
the path (`/info.xml`), the element names `parse_status()` reads, and what
"not found" looks like (and that `MarkEvent` carries the history). Until then a
TSDR miss is a warning, never critical, and `tsdr.FIELDS_VERIFIED` stays False, so
a registration date read from TSDR cannot make a renewal demand critical either.
Flip it in the same PR that records the probe's result.

## Owner action

A TSDR API key (USPTO.gov account → API key manager). It is a different key
from the Open Data Portal one. Put it in `/opt/shadow-warden/.env` as
`TSDR_API_KEY`; nobody else writes that file.

## Update 2026-12-05 (brief Task 1: typed contracts)

`warden/m2m_store/trademark_contracts.py` types the check's request (the route's own
`NoticeIn`, which now refuses unknown fields) and response. The JSON Schema in
`docs/schemas/m2m_store/trademark_notice_verify.schema.json` is generated from it, and
`test_trademark_contracts.py` keeps both equal to what the engine returns. The owner kept
SP-06 on 2026-12-05: the answer is a `risk` level, never `SCAM_BLOCKED` or `OFFICIAL_USPTO`.
The module docstring lists every other departure from the draft and why.

## Decision 2026-12-05 (brief Task 5): nothing in the public feed

The owner chose not to publish `brand_tsdr_verified`, a registration number or any
other trademark field in the UCP feed or the storefront. TSDR shows that a mark is
registered, not that it belongs to the seller who typed its serial, so a "verified"
flag would let anyone present someone else's brand to buying agents. Revisit when
ownership can be proven: SP-API Brand Registry (phase S5) or a TSDR owner matched to
a verified seller entity. `test_no_trademark_data_reaches_the_public_feeds` holds it.
Tasks 5.1-5.2 (the tab in the Store Builder menu) shipped in #868, in the shared
portal design; the agent purchase price is set by the server only
(`test_a_request_is_priced_by_the_server_not_the_browser`).

## Decision 2026-12-05 (v2 screen mock-up)

Taken from the owner's `TrademarkIpShieldTab-v2.tsx`, each item checked against its source first:
- **Report to the USPTO**: a `mailto:` draft to TMScams@uspto.gov that the seller sends from their
  own mail app (SP-03). Source: uspto.gov "What to do if you've been scammed".
- **Brand Registry pre-check**: compares the trademark text with the Amazon brand name as typed, and
  flags a picture-only mark. Source: sell.amazon.com/brand-registry.
- **Specimen hint**: labels, tags and packaging are acceptable specimens (TMEP 904.03(a)); renderings
  and mock-ups are not (TMEP 904.04(a), 37 CFR 2.56(c)). The mock-up said stickers and tags are
  refused, which is wrong.

Not taken: the verdict banner and 0-100 score (SP-06), the "UCP Verified" toggle (no feed data before
ownership proof), the offline fallback that wrote "Verified in TSDR" without asking TSDR, the sample
portfolio, the `tm-shield-…@` mail aliases (we run no such mail), the "TEAS retired" banner and the
fee surcharges (no source), and Russian UI text (English only).

## Decision 2026-12-05 (brief Task 07, store settings)

Built: one row per store, `m2m_brand_settings` (owner's country + exact Amazon brand name), behind
`GET/PUT /m2m-store/stores/{store_id}/brand-settings` (owner only, another seller's store is a 404, in
export and closure, never in a public view). It pre-fills the notice check and the Brand Registry
panel, and the 37 CFR 2.11 reminder shows for a non-US owner. It lives in the Trademark & IP section,
not in Settings: Settings is translated into eleven languages, Trademark & IP is English only.

Not built, with the reason:
- **AI Feeds & Protocols / feed toggle / `.well-known/ucp.json` per store**: the storefront feed
  already exists at `/storefront/{slug}/catalog/ucp`; a new path is surface growth (Feature Freeze).
- **Amazon Sync**: SP-01 — data comes only from files the seller uploads, later SP-API (S5, not built).
- **Payments**: M7 is blocked (Feature Freeze + no legal entity); the seller's payment link (M6.5) exists.
- **Evidence Vault**: a seller-protection phase of its own; not started from a settings card.
- **Price-lock toggle "locked ON"**: the server always reprices (M5a); a switch that cannot switch is
  decoration, and the store runs on SQLite, not PostgreSQL as the card said.
- **Mandate toggle (AP2 / Stripe SPT / x402)**: the passkey on every agent order is a security control;
  making it optional is refused. Stripe SPT and x402 are not store integrations.
- **Reservation TTL input**: no seller has asked; a security-relevant constant stays in code.
- **Correspondent mail alias**: we run no such mail service.
- **TSDR auto-sync**: waits for the key and the live probe (`FIELDS_VERIFIED`).
- **Brand badge to UCP feed**: owner decision, no trademark data in feeds before ownership proof.
- **Marketplace region select**: only the USPTO is checked today; a choice that changes nothing misleads.
- **Return policy URL "required to be ranked as trusted"**: no source for the claim.

## Production limits (2026-12-06)

- **TSDR fallback cache** is a bounded in-process map (1 024 entries); when Redis is out it logs one
  WARNING a minute with `tsdr_cache_fallback=true` (no serial, no tenant). The lock is a
  `threading.Lock`, not `asyncio.Lock`: `lookup()` is synchronous and runs in worker threads.
- **Per-store quota** (`store_quota.py`, Redis sliding window, bounded process fallback): 10 live TSDR
  calls a minute and 60 an hour per tenant+store, then 429 with `Retry-After`. Cache hits are free.
  Keyed on tenant + store so naming another seller's store cannot burn its allowance. The per-IP
  limiter stays; it does not protect TSDR's shared 60 a minute.
- **Negative cache**: an unknown serial is remembered for 600 s (it was 3 600 s).
- **Brand settings**: 20 saves a minute per store (PUT; there is no PATCH route).
- `scripts/smoke_trademark_prod.sh`: NaN body is 422; one live TSDR lookup is 200 / `found`.

## Live probe result (2026-12-06)

Done with the owner's TSDR key from inside the gateway container. The first key had been pasted
twice (64 characters); with the right one (32) the official example serial answers 200.

- Host, path and header (`USPTO-API-KEY`) are as built. Serial 78787878 (abandoned application) and
  78787880 (registered) both parse.
- Element names confirmed: `MarkVerbalElementText`, `MarkCurrentStatusCode`,
  `MarkCurrentStatusExternalDescriptionText`, `ApplicationDate`, `RegistrationNumber`,
  `RegistrationDate` (registered marks only), `EntityName`, `MarkEvent` / `MarkEventDate`.
- **Found by the probe:** the event's code and description sit one level down, under
  `NationalMarkEvent`; the parser read none of them, so the event-near-notice-date check was dead.
  Fixed.
- **404 means two things.** An unknown serial answers 404 with "The status is currently unavailable
  or data has not yet loaded". A wrong or inactive key also answers 404, with "BACKEND RESPONSE
  STATUS: 404" (and so does any path, with any header value). Only the first is `not_found` now; the
  second is `unavailable` ("check the API key"), so a bad key can no longer tell sellers that a real
  serial does not exist.
- `FIELDS_VERIFIED` is now `True`: a registration date read from TSDR may raise MAINTENANCE_NOT_DUE
  to critical. Set it back to `False` to make TSDR advisory again.

## Menu placement (2026-12-06)

Trademark & IP moved out of the Store Builder's section list into the portal menu, directly under
US Patents (`/trademark/`). The data is still per store, so the page picks a store (the first, or a
selector when there are several) and shows the same tab; with no store it points to the Store
Builder. Label stays English, by the earlier decision.

## Trademark search helpers (Task 07, 2026-12-07)

The USPTO has no keyword-search API, and `tmsearch.uspto.gov` is a browser tool behind a
bot filter whose rules forbid automated use. So the server never calls it. Two routes, both
inside the existing store router and both owner-only:

- `POST /m2m-store/stores/{id}/trademarks/search/build-queries` — writes up to four Expert
  Mode strings (exact, contains-in-class, spelling/sound variants, goods and design code) for
  the seller to paste into tmsearch. Text the seller types is reduced to `[a-z0-9]` words, so
  it cannot add syntax; tags are uppercase, terms lowercase, wildcards never inside quotes,
  classes zero-padded to three digits. Costs no TSDR quota; nothing is stored. The tag syntax
  follows the brief and is **not** verified against the live help (it renders in JavaScript);
  the UI tells the seller to check tmsearch's own help if a string is rejected.
- `POST /m2m-store/stores/{id}/trademarks/search/check-candidates` — up to 10 eight-digit
  serials, looked up through `tsdr.lookup` (cache, negative cache and the per-store quota all
  apply). Quota behaviour: rows already read come back with `quota_exceeded` and
  `retry_after`; with none read it is a 429 with `Retry-After`. Overlap is a technical signal:
  `HIGH` (live, same name, or a shared word plus a shared class), `MEDIUM`, `LOW`, `DEAD_MARK`.
  "Live" is a reading of the status text (abandoned, cancelled, expired = not live), not a
  legal status. Nice classes come from `GoodsServicesClassification` blocks whose
  `ClassificationKindCode` is `Nice` (checked live 2026-12-07 on serial 78787878).

Not built: registration-number lookup (the `rn` URL form is unverified), xlsx upload (CSV only,
read in the browser), and any use of the result in the UCP feed or storefront (owner decision
2026-12-05). The copy never says a name is clear or safe; a federal search does not cover
common-law or state marks.
