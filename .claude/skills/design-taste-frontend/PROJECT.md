# tasteskill in Shadow Warden AI

Vendored from [leonxlnx/taste-skill](https://github.com/leonxlnx/taste-skill) (tasteskill
2.5.1, commit `952435f6`, MIT; see `../LICENSE.taste-skill`). Only the rules came across:
`SKILL.md`, `references/` and `library/` (owner decision, 2026-12-05). Where this file and
`SKILL.md` disagree, this file wins, and `CLAUDE.md` wins over both.

## Where it applies

- **Use it for public marketing pages in `site/`** (Astro): a new page, a restyle or a review.
  On this site they are software pages, so read `SKILL.md`'s rules for the *software* kind.
- **Do not use it for signed-in screens** in `portal/` or `dashboard/`. Those follow the one
  portal standard (`AppShell`, `shell.css` parity with the site) and `shadow-warden-design`.
- Do not restructure an existing page to its "one section per screen" rule without a task
  that asks for it. Apply its rules to what you are already changing.

## What was not vendored, and what replaces it

`scripts/` and `assets/` (37 MB: photographs, icons, shader effects, scenes, a 1 MB bundled
checker) were left out. They download from the network, and the bundle could not be reviewed.
So `deal.mjs`, `start.mjs`, `moments.mjs`, `photos.mjs`, `icons.mjs`, `copy-lint.mjs`,
`consistency.mjs`, `check.mjs`, `perf.mjs` and `gate.mjs` are **not available**. Do not
download them, and skip the commands that call them. The Stop hook was removed from the
frontmatter for the same reason.

| The skill's step | In this repo |
|---|---|
| Deal a palette and a type pairing | No dealing. Colours and type come from `site/src/styles/tokens.css` and `shell.css`, read with `shadow-warden-design`. |
| `copy-lint.mjs` | Read `references/copy*.md` by hand, then run `seller-claims-reviewer` on the changed copy. |
| `consistency.mjs`, `check.mjs`, `gate.mjs` | The `site-health-check` skill, the site's Playwright e2e and axe/Lighthouse runs, and screenshots at 1440, 1024, 768 and 390 that you look at yourself. |
| `photos.mjs`, `icons.mjs` | Neither exists here. See Pictures below. |

## Our rules win

- **Colour.** Our accent is indigo, by design. The skill bans violet and lavender; that ban
  does not override our brand. It still means: no violet gradients or tints beyond the tokens.
- **Claims Rule.** Nothing on a page may go beyond its row in `docs/capability-matrix.md`.
  There are no customers, so there are no customer logos, quotes, counts or photographs of
  "our users". The skill forbids invented reviews and figures too.
- **SP-06.** A score, a check or a draft is an estimate from the seller's own data, never a
  verdict, and never a promise to prevent a suspension.
- **Pictures.** We sell software. Show our real product UI, live HTML in one frame, which is
  the skill's own rule for software. Never use stock photographs presented as our product,
  our team or our customers.
- **Languages.** `/`, `/sellers`, `/fraud-score` and `/price` ship in eleven languages. If you
  change their English copy, the matching entry in every catalog under `site/i18n/catalog/`
  has to change with it (`node i18n/extract.mjs` lists what is missing). The build refuses a
  half-translated page.
- **Contacts and identity.** The skill's rule 9 agrees with ours: JSON-LD carries the country
  only, and the mailboxes are the ones the pages already publish.
- **Motion.** Respect `prefers-reduced-motion`. For motion craft, the vendored
  `emil-design-eng` and `review-animations` skills apply.
- **`landing/`** must be rebuilt from `site/` after any change (CI checks it).

## What it adds

Use it as a quality bar: plain copy with a noun in every heading, buttons named as a verb and
an object, one system (one button pair, one card style, one radius scale), equal edges, a
hero that says what is sold and to whom, hover and press feedback on every control, and no
fade-in on scroll. The checklist in `SKILL.md` section 5 is the review list. Read each item
yourself, since the scripts that check them are not here.
