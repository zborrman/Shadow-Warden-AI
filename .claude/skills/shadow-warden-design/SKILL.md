---
name: shadow-warden-design
description: Shadow Warden AI's own design system as it ships today. Light theme by default with an opt-in dark theme, a blue brand, ink and accent tokens shared by site/ and portal/, and how portal components written dark-first are mapped to light. Read before writing or restyling any UI in site/, portal/ or dashboard/, and before hand-rolling CSS.
---

# Shadow Warden design system

This file describes what ships. When it disagrees with the code, the code wins: fix this
file. The source of truth is in three places:

| What | File |
|---|---|
| Shell tokens: surfaces, ink, accents, shadows. **Light is the default; `html.dark` is opt-in.** | `site/src/styles/global.css`, mirrored in `portal/src/styles/tokens.css`. Not a byte copy: `test_portal_shell_parity.py` compares the custom-property declarations of `:root` and `html.dark` (not `--color-*`) and fails on drift |
| Radii, spacing, fonts, type scale | `site/src/styles/tokens.css` |
| Sidebar and top bar shell | `site/src/styles/shell.css` = `portal/src/styles/shell.css` (byte copy) |
| Portal light map for components written dark-first | `portal/src/app/globals.css` (`[data-theme="light"] …`) |

`dashboard/` (internal SOC) themes through `data-theme` on `<html>`, with its own Tailwind
palette. Do not assume portal values there: read the dashboard's own surface colours first.

## Tokens

```
                     light (default)            dark (html.dark)
surface  --sw-bg     #f6f7f9                    #070910
         --sw-surf-1 #ffffff                    #0c1020
         --sw-surf-2 #ffffff                    #111827
         --sw-surf-3 #eef1f5                    #1a2236
         --sw-side   #fbfbfc                    #090c16
border   --sw-border rgba(15,23,42,.09)         rgba(128,180,253,.09)
         -strong     rgba(15,23,42,.16)         rgba(128,180,253,.20)
         -hover      rgba(29,78,216,.35)        rgba(128,180,253,.32)
ink      --ink-1     #0b1220  (headings)        #f1f5f9
         --ink-2     #263142                    #cbd5e1
         --ink-3     #445063  (body, --sw-fg-2) #94a3b8
         --ink-4     #556072  (labels)          #7b8aa0
         --ink-5     #667085  (muted)           #64748b
         --on-acc    #ffffff                    #070910   (text on a filled accent)
brand    --acc-blue  #1d4ed8                    #80b4fd   (= --sw-blue; links, focus, primary)
         --acc-blue-2 #2563eb                   #4d9cfc
status   --acc-green #047857 (good)             #34d399
         --acc-amber #b45309 (warning)          #fbbf24
         --acc-red   #be123c (critical)         #f87171
other    --acc-cyan  #0e7490                    #38bdf8
         --acc-violet #7c3aed                   #bf5af2
         --acc-orange #c2410c                   #fb923c
shadow   --sw-shadow-sm / -md / -lg (soft slate in light, black in dark)
```

Radii: `--sw-r-sm` 3px, `-md` 6px, `-lg` 8px, `-xl` 10px, `-pill` 100px. Portal buttons use
9px, and portal cards (`.card`) use `rounded-2xl`. Spacing runs on a 4px base
(`--sw-sp-1` 4px … `--sw-sp-16` 64px). Fonts: `--sw-font-sans` Inter, `--sw-font-mono`
JetBrains Mono. Type: body `--sw-text-body` 14px, small 13px, xs 12px, labels 11px,
micro 10px; h1 24px, h2 20px, h3 16px; display `clamp(2rem,4.5vw,3.5rem)`.

## Rules that are easy to break

- **Use tokens and never type a hex** for surfaces, ink, the brand or status. Mid-tone
  colours in light, and the light ink in dark, were chosen to reach 4.5:1. A typed hex
  silently breaks the other theme.
- **White on a filled colour is `text-[#fff]`, not `text-white`.** The portal light map
  rewrites `text-white` to ink (`#0b1220`), which turns a white label on a blue button
  dark. The same map rewrites `text-slate-*`, `border-white/*`, `bg-white/*`, `.card`,
  `.input` and the signal shades (`text-red-400` and so on). A portal component written
  with those dark-first classes is correct in light only through that map. If you add a
  new dark-first class, add its light row to `globals.css`.
- **Status colours mean status.** Green, amber and red are for good, warning and critical
  only, always with an icon and a label. Do not colour series 4 or a category red.
- **Primary action:** solid `#2563eb` with `text-[#fff]` (5.2:1), hover `#1d4ed8`, and
  `active:scale-[0.97]` as the press, in both themes (`components/ui/Button.tsx`). It is
  fixed on purpose and not `--acc-blue`: in the dark theme `--acc-blue` is a light blue
  (`#80b4fd`) that white text cannot sit on. No gradient buttons, no glow shadows, no hover zoom.
- **Motion:** animate `transform` and `opacity` by default; they stay off the layout and
  paint path. A colour transition (`background-color`, `border-color`) is allowed for a
  hover or state change when it is short; any other property needs a stated reason. Never
  `all`. Easing: `cubic-bezier(0.23,1,0.32,1)`. Respect `prefers-reduced-motion`.
- **Check both themes.** Every UI change is looked at in light and in dark, and checked
  for contrast in each.
- **One portal shell.** Every signed-in screen sits in `components/layout/AppShell.tsx`
  and appears in the `Sidebar.tsx` menu, or it does not ship. The public storefront
  `/s/*` stays dark; on its dark surfaces, text must be `slate-400` or lighter.

## Colour beyond the tokens

The tokens cover surfaces, ink, the brand and status. When a screen needs more (category
or card accents, empty-state art, illustrations, a categorical chart palette):

1. Read the `dataviz` skill first if it is a chart. Many "chart colour" problems are really
   a single measure coloured by rank, which wants one brand hue, not a palette.
2. Pick colours from the `wada-colour-combinations` skill. It checks each of Sanzo Wada's
   348 combinations against the surfaces above for both themes: contrast, label ink,
   colour-blind separation, and status look-alikes.
3. Scope the colours to the component. Never add them to either `tokens.css`.

## Patterns that exist

- **Shell:** `.sw-side` sidebar (`.sw-brand`, `.sw-quick`, `.sw-item`, `.sw-hub` sections,
  `.sw-badge`), `.sw-topbar` with `.sw-crumbs`, `.sw-main`, `.sw-banner`. Read
  `shell.css` before building navigation.
- **Portal UI kit** (`portal/src/components/ui/`): `Button` (cva variants primary,
  secondary, outline, ghost, destructive and link; sizes sm/md/lg/icon), `Metric`
  (stat card), `Modal`, `Barcode`, `ThemeProvider` (sets `data-theme` and `html.dark`).
- **Cards:** `.card`, with a surface fill, a 1px token border and a 2xl radius. Change
  the border colour on hover rather than lifting the card with a shadow.
- **Metrics row:** label at 13px in `--ink-4`, value at 28–30px semibold with
  `tabular-nums`, sub-line at 12px in `--ink-5`.
