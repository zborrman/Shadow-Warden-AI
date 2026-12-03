# US Patents screen — plan (R8.5e)

Owner request, 2026-12-03: a "US Patent" entry in the portal menu that helps an Amazon
seller with patents: which kind protects what, how Amazon APEX works, the provisional
deadline, fees, and a first look at whether a product reads on someone else's claim.

## What the brief asked for, and what ships

| Asked for | Decision | Why |
|---|---|---|
| Menu entry + screen | **Ships** at `/patent/`, menu `QUICK`, like Account Health | A new portal screen inside the R8 seller-tools exemption (`CLAUDE.md`, Feature Freeze) |
| Patent search through the PatentsView API | **Approved by the owner on 2026-12-03, waiting for an API key.** Until then the screen links out to Google Patents and USPTO Patent Public Search | The Feature Freeze was lifted for this one integration. PatentsView is offline since 2026-03-20; its successor on the USPTO Open Data Portal answers at `api.uspto.gov/api/v1/patent/applications/search` (401 without a key, probed 2026-12-03). Its docs render only with JavaScript, so field names get verified with a real key before any code ships |
| AI drafting of a provisional specification and claims | **Deferred** | Legal drafting; SP-06 (risk, never a verdict). If it comes, it goes through `m2m_store/assist.py` (drafts only, plan budget, screening) |
| DOCX export (37 CFR 1.52 layout) | **Deferred** | New dependency; the screen does not draft a specification |
| `arch-geo-mcp` MCP server and slash commands | **Not built here** | A separate tool, not part of the seller product; nothing in this repo |

## Facts, with sources (checked 2026-12-03)

| Fact | Source |
|---|---|
| Provisional filing fee $325 / $130 / $65 (standard / small / micro), fee code 1005 | USPTO fee schedule, https://www.uspto.gov/learning-and-resources/fees-and-payment/uspto-fee-schedule |
| Non-DOCX filing surcharge $430 / $172 / $86, fee code 1054 (the brief said $400) | same |
| Utility term: 20 years from the US filing date | 35 U.S.C. 154(a)(2) |
| Design term: 15 years from grant for applications filed on or after 2015-05-13, 14 years before | 35 U.S.C. 173 |
| Provisional: 12 months, utility only — no provisional for a design (the brief offered one) | 35 U.S.C. 119(e), 172 |
| APEX: a valid US utility patent and a Brand Registry brand are required; $4,000 deposit from each side, the winner's is returned; sellers get three weeks to join, and a seller who does not take part has the listing removed | Amazon's programme page needs a Seller Central login, so three independent law-firm accounts: https://www.harnessip.com/news-and-awards/amazon-patent-evaluation-express-apex-a-cost-effective-alternative-to-litigation/ , https://www.patenttrademarkblog.com/what-is-amazon-apex/ , https://stockmanporopat.com/blog/amazon-apex-patent-evaluation |
| Design patents: reported with Amazon's Report Infringement form, which is open to rights owners outside Brand Registry too | Amazon Report Infringement |
| PatentsView API moved to the USPTO Open Data Portal on 2026-03-20 | https://www.uspto.gov/subscription-center/2026/patentsview-migrating-uspto-open-data-portal-march-20 |

The brief's "APEX decision in about four months" is left out: no primary source was found.

## The screen (browser only — nothing is sent to us)

1. Patent types table: utility / design / provisional — what each protects, term, APEX.
2. APEX: how it works, and that only a US patent counts on amazon.com.
3. Provisional deadline calculator: filing date + 12 months, attorney brief at month 10,
   the weekend/holiday rule stated (not computed).
4. Patent end-date estimate: utility filing + 20 years, design grant + 15 years, with the
   term-adjustment and maintenance-fee caveat.
5. Dated USPTO fee table with its source.
6. Claim chart worksheet: one independent claim split into elements, Yes / No / Unsure per
   element, a count, and a CSV download. Wording is "marked as present", never
   "infringement risk": a missing element is not a clearance (doctrine of equivalents).
7. Search links: Google Patents with the seller's words, and USPTO Patent Public Search.

Every screen string in 11 languages (`portal/src/lib/i18n/patent.ts`). Fee codes, statute
citations, "APEX" and "Patent Pending" stay as written in English; the CSV stays English,
like the other generated files.

## Checks

- `warden/tests/test_portal_patent.py`: menu entry; no `fetch`/`axios`/API import in the
  screen; fee figures and the source/check date present; the "not legal advice" line in all
  11 languages; no banned verdict words in any language.
- Existing: `test_portal_ui_i18n.py` (11 strings per row, placeholders, unique keys).
- `tsc --noEmit` on the portal (the portal has no lint config).
- Playwright on the dev server: en, ru, ar (right-to-left), 375 px and desktop, light and
  dark; calculator, end date, claim chart, CSV download.
- Claims: a row in `docs/capability-matrix.md`.
- After merge and deploy: the same walk-through on portal.shadow-warden-ai.com.
