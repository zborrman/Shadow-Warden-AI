# Web Interface Guidelines in Shadow Warden AI

Vendored from [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills)
(`skills/web-design-guidelines` v1.1.0, repo commit `5a37a632`). The rules file
`references/command.md` is the pinned upstream snapshot of
[vercel-labs/web-interface-guidelines](https://github.com/vercel-labs/web-interface-guidelines)
commit `434b7f91`, SHA-256 `d246b026…0234` (checked on vendoring, 2026-12-05). MIT; see
`../LICENSE.vercel-web-interface-guidelines`. Markdown only: no scripts, no network.

It is a **review checklist**. Use it on changed UI in `site/`, `portal/` and `dashboard/` before a PR,
next to `impeccable`, `shadow-warden-design` and (for `site/` pages) `design-taste-frontend`.
`CLAUDE.md` wins over this file, and this file wins over `references/command.md`.

## Where our rules differ

| Guideline | In this repo |
|---|---|
| Title Case for headings and buttons | **Sentence case.** Buttons are a verb and an object ("Save brand details", "Check this notice"). Don't report sentence case as a finding. |
| "Second person; avoid first person" | Keep "we" where the platform states what it does or does not do ("We send nothing", "We never open Seller Central"). These lines are commitments, not style. |
| Detect language via `Accept-Language` | The portal keeps the user's own choice (`lib/ui-i18n.ts`, stored locally); the public site has fixed `/fr/…` routes. Don't flag either. |
| `translate="no"` on brand names | Yes, and also on codes the seller copies: serial numbers, FNSKU, GTIN, case IDs, SHA-256. |
| Dark mode: `color-scheme`, `theme-color` | The portal is light by default with a dark toggle; the public storefront `/s/*` is dark. Check both themes. |
| "URL reflects state" / deep-link every tab | Advice only. Store Builder sections are not deep-linked today; report it as a suggestion, not a defect. |
| Destructive actions need confirmation or undo | Already a rule here: deleting a store asks for its slug. Single-row deletes in the Trademark & IP lists are not confirmed today; report those. |
| Placeholders end with `…` | Not for placeholders that are a literal example value (`IL`, `97123456`, `pay.example.com`). |

## Ours on top of it

- Copy also passes the Claims Rule and SP-06 (risk, never a verdict). Run `seller-claims-reviewer` on
  seller-facing copy.
- In the light theme, white text on a filled colour is written as `text-[#fff]`.
- Each translated route keeps all eleven languages in step (site catalogs, portal `ui-i18n.ts`).
