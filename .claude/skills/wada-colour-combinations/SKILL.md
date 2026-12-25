---
name: wada-colour-combinations
description: Pick accent, illustration and chart colours for site/, portal/ or dashboard/ from Sanzo Wada's "A Dictionary of Colour Combinations" (348 combinations of 159 colours), measured against our real light and dark surfaces. Use when a screen needs more colour than the tokens give (category or card accents, empty states, illustrations, hero art, a categorical chart palette) and you want a combination that already works together instead of inventing one. Not for text, primary actions or status colours, which stay on the tokens.
---

# Wada colour combinations

Sanzo Wada's *A Dictionary of Colour Combinations* (1933) lists 348 combinations of two,
three or four colours, drawn from 159 named colours. Each combination was composed by eye
to work as a set. This skill turns the book into a source we can query and check against
our own surfaces, so a screen that needs extra colour can take a tested combination
instead of an invented one.

It adds colour to the project's design system. It does not replace it. The tokens in
`portal/src/styles/tokens.css` (copied from `site/src/styles/global.css`) stay the source
of truth for surfaces, ink, the brand blue and status.

## What the book is, measured (2026-12-25)

Run `node scripts/wada.mjs` to check any of these.

- **The 159 colours are mostly warm.** Red/pink 44, yellow 31, orange 20, green 16,
  cyan 15, blue 9, neutral 9, magenta 8, violet 7 (OKLCH hue bands). Our brand is blue,
  so most Wada colours work as warm counterweights to it, not as a second brand colour.
- **They are pigment colours, muted next to ours.** Median OKLCH chroma is 0.097, and
  the highest is 0.225. Our `--acc-blue` `#1d4ed8` is about 0.21. Expect Wada colours to
  sit quieter than the accent tokens.
- **Few of them stand alone on our light surfaces.** Only 51 of the 348 combinations have
  every colour at 3:1 on both `#f6f7f9` and `#ffffff`. On the dark surfaces
  (`#070910`, `#0c1020`) 144 do. On light, most Wada colours are fills that need an ink
  label, not lines or icons.
- **Few work as a chart palette as printed.** Only 11 combinations on light and 37 on
  dark pass all four chart checks: every colour 3:1, adjacent pairs ΔE ≥ 8 under
  simulated colour blindness, ΔE ≥ 15 for normal vision, and no colour that reads as a
  status colour.
- **Many contain a colour that reads as a status colour.** 130 combinations on light and
  176 on dark have a colour within ΔE 10 of our good, warning or critical token. Next to
  status UI, those colours read as state.
- **No combination works as marks in both themes.** None of the 348 has every colour at
  3:1 on both the light and the dark surfaces, without a status look-alike. Excluding
  colours near the brand too leaves 3 combinations on light and 6 on dark, and nearly all of
  them carry a red that our audience reads as a verdict (DESIGN.md, Verdict Reservation
  Rule). In practice, Wada colours on these surfaces are fills with ink labels,
  illustration, or a per-theme pair. They are not a palette for markers that is shared
  across both themes. A chart with one measure takes the brand hue, not Wada.
- **The book's anchor colour is Black** (`#111314`, in 23 combinations), followed by Raw
  Sienna, Pale Lemon Yellow, Sulpher Yellow, Ivory Buff and Turquoise Green. The blues
  nearest our brand are Blue `#006eb8` (12 combinations), Deep Lyons Blue `#1c4286`
  (10), Helvetia Blue `#005b8d` (8) and Antwarp Blue `#007190` (13).

## Rules

1. **Text never takes a Wada colour.** Text uses `--ink-*` / `--sw-fg-*`. A Wada colour
   used as a fill carries a label in the ink that `show` names, at 4.5:1 or better. If
   `show` prints `label NONE`, that colour cannot hold text.
2. **The tokens keep their jobs.** Primary actions, links and focus rings stay on
   `--acc-blue`. Good, warning and critical stay on the status tokens. Status always ships
   with an icon and a label. A combination flagged `status-like` is dropped by default.
   Use it only away from status UI (`--allow-status`).
3. **Each theme gets its own check.** Never invert a light combination for dark. Run
   `show <id> --theme dark` separately. If the dark result fails, choose a second
   combination for dark (often one with the same hues at different lightness), as
   `dataviz` asks.
4. **A chart palette meets the chart bar.** Use `search --graphic --cvd 8`, check that
   `show` reports normal-vision ΔE ≥ 15, then run the `dataviz` skill's validator on the
   final hex list for each theme. Wada fixes the hues. The `dataviz` rules still decide
   the order, the legend, the labels and the cap of eight series.
5. **Scope it, don't promote it.** Declare the colours as custom properties on the
   component or page that uses them (`--wada-1` … from `show`), with the combination
   number in a comment. Do not add them to `:root` or to either `tokens.css`: the
   portal/site parity test compares those files, and a new token is a design-system
   decision for the owner.
6. **Keep to the Feature Freeze.** Use this to colour work you are already doing. It does
   not justify a new screen, a seller-facing theme picker or new storefront theme
   settings. Those need the owner.
7. **Make no claim about the colours.** The hex values are the dataset authors'
   conversion of the book's CMYK figures to sRGB, not measured ink. Public copy must not
   call them "authentic", "original" or "official" Wada colours (Claims Rule). We
   reference the book only as a source of combinations.

## Workflow

```bash
S=.claude/skills/wada-colour-combinations/scripts/wada.mjs

# 1. Shortlist. --brand keeps combinations with a colour near our blue, or a neutral,
#    so the set sits with the brand instead of fighting it.
node $S search --size 3 --brand --theme light --limit 10
node $S search --size 3 --brand --theme dark  --limit 10

# 2. Narrow by intent
node $S search --hue green --graphic --cvd 8 --theme dark   # chart / marks
node $S search --with '#1d4ed8' --size 2                    # sits next to the brand
node $S near '#b45309'                                      # Wada colours near a token

# 3. Inspect each candidate in both themes: contrast on bg and surface, role
#    (graphic or fill), label ink, CVD and normal ΔE, status look-alikes, CSS.
node $S show 135
node $S show 135 --theme dark
```

Then:

4. Paste the printed `--wada-*` lines into the component's own scope. Write a dark
   override if the dark check picked different colours.
5. Render the screen in both themes at the widths the task names and look at it (the
   `run` skill, or Playwright). The script checks colour, not layout.
6. In the PR, name the combination numbers and paste the `show` result for each theme.

`search` filters: `--size 2|3|4`, `--theme light|dark`, `--hue <family>` (red, orange,
yellow, green, cyan, blue, violet, magenta, neutral), `--with <hex>` (a colour within
ΔE 12), `--brand`, `--graphic` (every colour 3:1 on both surfaces), `--cvd <n>`,
`--allow-status`, `--limit <n>`. Results are sorted by colour-blind separation, best
first.

## How the checks work

All of it is in `scripts/wada.mjs`. It has no dependencies, needs no network, and runs
the book in about half a second.

- **Contrast:** WCAG 2.x relative luminance, against the theme's `--sw-bg` and
  `--sw-surf-1`. A colour is `graphic` at 3:1 on both (WCAG 1.4.11 for marks, borders
  and icons), otherwise it is a `fill`.
- **Label:** whichever of the theme ink, `#ffffff` or `#0b1220` reaches 4.5:1 on the
  fill, with the highest ratio.
- **Distance:** OKLab ΔE × 100, the same scale the `dataviz` validator uses.
  Colour-blind separation is the worst case of protanopia, deuteranopia and tritanopia,
  simulated with Machado et al. (2009) at full severity, over every pair in the
  combination.
- **Near brand:** within ΔE 15 of the theme's `--acc-blue`. **Status look-alike:**
  within ΔE 10 of a status token.

When the tokens change, update `THEMES` at the top of the script.
`node $S build` writes a git-ignored cache, `data/palettes.json`, which other scripts
can read. `show` and `search` never read it: they recompute from the current `THEMES`
on every run, so a token change shows up at once. Thresholds compare the exact ΔE;
output shows two decimals.

## Source and licence

`data/colors.json` is vendored unchanged from
[mattdesl/dictionary-of-colour-combinations](https://github.com/mattdesl/dictionary-of-colour-combinations)
(commit `c142bd0b`, SHA-256 `555f11c3…2703b4`). It builds on the open dataset by Dain M.
Blodorn Kim ([dblodorn/sanzo-wada](https://github.com/dblodorn/sanzo-wada)). MIT licence:
`.claude/skills/LICENSE.dictionary-of-colour-combinations`. The book itself is published
by Seigensha Art. No images or text from the book are included.
