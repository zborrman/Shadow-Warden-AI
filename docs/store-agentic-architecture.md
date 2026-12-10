# Store Builder: agentic architecture (Tasks 09–14)

Map of the seller's control surface and the three public layers built on it.
Source of truth for behaviour is the code and the "M2M Store" rows of
`docs/capability-matrix.md`; nothing here is a public claim. Feeds are formats
we publish; we do not claim any search engine or assistant reads them.

## 1. Seller control surface (`/store/manage/`)

Auth: portal session or API key (401) · tenant + store scoping (another seller's row is 404) · content never logged.

- **A. Settings and visibility gate** (Task 14). Store visible to buyers (on/off) and `ai_feeds_enabled` (on/off), default currency, storefront languages, country. One indexed query decides **before** any cache is read: if either switch is off, every public channel answers 404 with no body.
- **B. Native catalog and agentic readiness** (Task 09). Deterministic 0–100 checklist per product: HTTPS media 20, brand/GTIN (GS1 mod-10) 15, plain specs with 4+ attributes 25, uses/limits/FAQ 15, English text 10, preflight/trust 15. Closed-world drafting: figures not in the seller's confirmed attributes are refused, as are unsupported medical/pesticide claims. Eligible for feeds only when score ≥ 70, no flagged claim, stock > 0, and a photo exists. The score is the seller's checklist, not a promise of discovery.
- **C. Connected client sites** (Tasks 10, 13). Domain proof by `/.well-known/shadow-warden-verify.txt` or DNS TXT. Fetcher: HTTPS 443 only, pinned to a validated address, private/CGNAT/metadata ranges refused, no cross-host redirects, 2 MiB cap, DTD/entity XML refused. Parsers: Merchant XML, Shopify `products.json` (price kept only after the seller confirms the currency), Schema.org JSON-LD. Off-domain link or injected text quarantines the source and keeps nothing from that read. `connected_sites.eligible_items()` is the only reader that hides pending, paused and quarantined rows.
- **D. Trademark and IP** (Tasks 01–08). USPTO TSDR status lookup, scam/invoice inspector (SHA-256 fingerprints computed in the browser), Brand Registry audit, TMSearch query builder, batch serial check. Nothing it learns reaches any feed (owner decision 2026-12-05).

## 2. Public discovery feeds (Task 11)

Cache 300 s with ETag/304; limits 60/min per (IP, store) and 300/min per store.

| Output | Path under `/s/{slug}/` |
|---|---|
| UCP profile | `.well-known/ucp` (alias `ucp.json`) |
| UCP catalog | `ucp/catalog.json` |
| OpenAI-style product feed | `feeds/openai-products.json` |
| `llms.txt` | `llms.txt` (brackets, URL schemes, control characters stripped) |

Cap 250 items per store. Native items are checkout-eligible; external items are search-only, link to the client's page with a fixed `utm_` query, and appear in the OpenAI feed only when a price and stock were kept.

## 3. Interactive sales layer (Tasks 12–13)

Limits 20/min per (IP, store), 120/min per store, 20 turns per session per hour. Closed world: no model is called, every sentence is built from the same rows the feeds use.

- **On the storefront**: `POST agent/chat`, `POST agent/checkout-plan` (prices from the database, never from text).
- **For outside agents**: `POST mcp` (JSON-RPC 2.0, protocol versions per `sales_agent.MCP_VERSIONS`), tools `search_catalog`, compare, `prepare_checkout_plan`.
- **On a client's site**: `widget.js` (< 12 KB, closed Shadow DOM, `textContent` only, WebMCP only when the browser offers it). Origin must equal the verified domain; this is scoping, not authentication.

Outcome of a checkout plan:
- Native item: `QUOTE_ONLY` (summary from the database; no native checkout exists).
- Client item: `CLIENT_CART_HANDOFF`, a deep link to the client's own cart with `sw_handoff=<ts>.<sig>` (HMAC-SHA256, key via `resolve_key`, fail-closed). No order is created here and no money moves; the client is the merchant.

Attribution (Task 13): `POST agent/attribution/confirm` verifies signature and age (7 days), counts each token once (SHA-256 in SQLite, durable across a Redis flush) and keeps hourly aggregates per (store, source, currency) only. Figures are reported by the client's page and are estimates, not proof of revenue.
