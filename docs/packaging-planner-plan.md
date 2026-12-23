# Packaging & Pallets: design and sources

Owner request, 2026-12-23. A portal screen (`/packaging/`) that turns a product's size and
weight into a corrugated box, a pallet pattern and a container load, in US or metric units.

## What it does

1. **Box.** Tries every way to arrange the chosen number of pieces and ranks the results by
   pieces per container. Shows inside and outside size, packed weight, empty space and the
   flat blank. Styles: FEFCO 0201 (RSC), 0203 (full overlap), 0200 (half slotted).
2. **Pallet.** Layer pattern, number of layers, and what stopped it: height, weight or strength.
3. **Container.** Pallet positions in 20 ft, 40 ft, 40 ft high cube and 45 ft high cube, with
   door height, roof clearance and payload applied. One or two pallets high.
4. **Checks** against Amazon's published box and pallet limits (US, EU, UK).
5. **Files.** A PDF packing plan and a full-size DXF of the blank (layers CUT and CREASE, mm).

Browser only: no fetch, no API, no AI, nothing stored. Code: `portal/src/lib/packaging.ts`
(arithmetic), `portal/src/lib/packagingPdf.ts`, `portal/src/app/packaging/`. Tests:
`portal/e2e/packaging.test.mjs` (numbers) and `warden/tests/test_portal_packaging.py` (rules).
The screen is English only; the menu label is translated, except in Russian (owner decision).

## Sources (checked 2026-12-23)

| Fact | Value used | Source |
|---|---|---|
| Amazon US box | 36 × 25 × 25 in, 50 lb; minimum 6 × 4 × 1 in, 1 lb | sellercentral.amazon.com/help/hub/reference/external/G200141510 |
| Amazon US pallet | 40 × 48 in, 72 in high with the pallet, 1,500 lb, no overhang; 6 in free to the container roof, about 8 in at the doors, 3 in along the walls | same site, G200978400 |
| Amazon EU and UK box | 63.5 cm on any side, 23 kg; label over 15 kg; minimum 15.2 × 10 × 2.5 cm, 0.15 kg | sellercentral.amazon.es, G200141510 (en_ES) |
| Amazon EU and UK pallet | 800 × 1200 mm (UK also 1000 × 1200), 1.8 m, 500 kg gross | same page |
| Containers | inside, door and payload per type | hapag-lloyd.com, cargo fleet pages |
| EPAL 1, EPAL 3 | size, 144 mm, 25 and 30 kg, 1,500 kg working load | epal-pallets.org |
| Box strength | simplified McKee: 5.874 × ECT × √(thickness × perimeter) | okgopackaging.com, packcalc.com (both quote McKee, 1963) |
| Storage, humidity and layer losses | Fibre Box Association factors; interlocked layers lose 40-60%, 50% used | same pages |
| US board thickness | 32, 44 ECT single wall and 48, 51, 61 ECT double wall | packcalc.com |
| EU empty space | 50% ceiling; the measuring method is still to be adopted | Regulation (EU) 2025/40, Art. 24, read through a secondary source (erwaysolutions.com) |

## Assumptions the seller can change, or the box maker settles

- European board thickness and edge crush are typical starting values, not a standard.
- The 48 × 40 in pallet's height, tare and working load are common values, not a standard.
- Board weights (g/m²) are approximate and only feed the empty-box weight.
- Crease allowances (about one board thickness) and the 35 mm glue flap are a first draft.
- Safety margin: 2 by default, on top of the loss factors. This is our choice.
- Boxes taller than twice their width, or longer than three times it, rank last: our rule of thumb.
- The pattern search is a strong heuristic (four blocks, all sizes), not a proven maximum.

## Not covered

- Dangerous goods, cold chain, drop or vibration tests, axle loads, load securing calculations.
- US Item 222 / Rule 41 box certificate limits: only one row could be confirmed from two sources.
- Floor-loaded containers without pallets, and mixed products on one pallet.
- Amazon's double-stacking height limits. The screen applies the container's height only.
