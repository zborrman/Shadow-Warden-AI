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
4. **Air freight** (owner request, 2026-12-24). Real weight against volume weight for five
   services: pallets on a passenger plane, pallets on a cargo plane, loose boxes, and couriers
   billing in kg or in lb. Pallets are rebuilt under the aircraft's height. With the seller's
   own rate and fixed fees it also gives the cost of the shipment and of one piece.
5. **Checks** against Amazon's published box and pallet limits (US, EU, UK).
6. **Files.** A PDF packing plan and a full-size DXF of the blank (layers CUT and CREASE, mm).

Browser only: no fetch, no API, no AI, nothing stored. Code: `portal/src/lib/packaging.ts`
(arithmetic), `portal/src/lib/packagingPdf.ts`, `portal/src/app/packaging/`. Tests:
`portal/e2e/packaging.test.mjs` (numbers) and `warden/tests/test_portal_packaging.py` (rules).
The screen is English only; the menu label is translated, except in Russian (owner decision).

## Package designer (owner request, 2026-12-24)

Second view of the same screen. Thirty parametric styles in five groups: shipping, cartons, drawer
boxes, many-sided, kraft and gift. The list is our selection of common styles; nobody ranks them, so
no copy may say "the 30 most used". Code: `portal/src/lib/packStyles.ts`,
`portal/src/app/packaging/_components/{designer,fold,marks}.tsx`.

- A blank is a tree of panels joined at creases. The same tree gives the flat lines and the folded
  view. `portal/e2e/pack-styles.test.mjs` checks every style in every material and ten sizes: no
  panels overlap when flat, the outline is closed, and the folded size matches the size asked for.
  The pillow box and the paper bag have hand-written flat lines, so the overlap test skips them.
- Files: a full-size PDF with a page per blank, and a DXF.
- Material thickness and weight are typical values. Locks, glue areas and creases are a first draft:
  nothing has been cut or folded from them yet.

### Marks

`portal/src/lib/packMarks.ts`: handling, recycling, regulatory, seller data and licensed logos. Each
carries a rule: general information, only if it applies, or licence needed. Drawings are our own
simplifications. **Logos that belong to someone (FSC, Green Dot, How2Recycle, Triman, UKCA) are never
drawn**, only a labelled frame. Marks print on the outside, so the print page is the mirrored blank.

| Fact (checked 2026-12-24) | Source |
|---|---|
| ISO 780 symbols, 100, 150 or 200 mm high, smaller where the package requires it | iteh.ai sample of ISO 780:1997, UNECE CTU Code appendix 1 |
| CE at least 5 mm high, proportions kept, only where a rule requires it | europa.eu, Your Europe, CE marking |
| Estimated sign (3 mm), PAP 20, 21, 22, glass and fork, crossed bin (7 mm), period after opening, US origin marking, barcode size | from the acts and standards named on each mark; **not re-read on the check date**, so confirm before relying on them |

Dangerous goods labels are left out on purpose.

### Colours and patterns (owner request, 2026-12-25)

`portal/src/lib/packLook.ts`: outside and inside colour, five patterns and ten ready schemes for any
package. A pattern is read in the coordinates of the blank, so it runs across creases and is the same in
the folded preview, on the print side and in the PDF (tested). The PDF holds RGB screen colours: the
screen tells the seller to agree a Pantone or CMYK colour and a proof with the printer. A printed inside
has a page of its own, seen from the inside: one colour over the whole sheet.

### Text, logo and pictures (owner request, 2026-12-25)

`portal/src/lib/packArt.ts`: up to 12 pieces on any package, also inside a set. Each has a panel, a size,
a place on the panel and a quarter turn; text has three typefaces and its own colour if wanted.

- PNG, JPG, WebP and SVG up to 10 MB are drawn anew on a canvas (2,400 pixels at most), so scripts in an
  SVG and camera data in a photo are dropped. Files stay in the open tab.
- The preview places print through the same map from blank to panel as the patterns, pixel by pixel
  against the depth buffer, so flaps and contents in front cover it. Bag and pillow box included.
- The screen warns when a piece runs over an edge or a hole, and below 200 dots per inch.
- In the PDF, Latin text stays text; other alphabets go in as pictures at up to 400 dots per inch.
  Handling and regulatory marks are drawn last, so a picture never hides them.
- Not in the DXF: that file holds cut and crease lines only.

### Sides and barcodes (owner request, 2026-12-25)

Sides are named by the way they look on the closed package (Front, Back right, Lid: Top) and are picked
from a list or by a click on the 3D picture or the blank. A side can have its own colour and pattern;
the inside colour is one for the whole package. Changing the style clears the looks of single sides.

`portal/src/lib/packBarcode.ts` draws EAN-13 and UPC-A in the proportions of the GS1 General
Specifications (0.330 mm bars and 37.29 × 25.93 mm at 100%, allowed from 80% to 200%, margins included)
and Code 128 for an FNSKU or SKU. Bars are vector shapes, black on a white field, printed over pictures.

- A number with a wrong check digit is refused and blocks the PDF. **A right check digit does not show
  that GS1 licensed the number to the seller**, and the screen says so.
- The screen warns about a size out of range, a shop-only number, an edge or hole under the barcode, and
  a mark or second barcode that touches it.
- The tests read the bars of the shop barcodes back to their numbers. No printed sample has been scanned.

### Ready designs (owner request, 2026-12-26)

`lib/packDesigns.ts` holds 20 designs of our own: colours, a layout, an ornament, a typeface and sample
words. A design is laid out in shares of a side, not in millimetres, so it suits any style and size.
`compose()` finds the main side, its opposite, the narrow sides and the lid, sets the pieces out, and makes
a piece smaller, or leaves it out, when it would cross an edge or a hole. The ornaments (`lib/packShapes.ts`)
are vector outlines and can be added by hand as well.

- The result is ordinary print: every piece can be moved, recoloured or removed.
- A design follows the size and the words until the seller edits its print. Colours changed by hand stay.
- Sample words name a kind of product and nothing more. No claims (organic, recyclable, safe), because a
  seller may leave them in.
- The barcode and maker fields on the back are empty places, not data.
- In the PDF the ground colours run 3 mm past the cut lines (bleed). Patterns, blocks and pictures end at the
  cut, so the printer still has to extend them.

## Nested sets (owner request, 2026-12-25)

Third view of the same screen, `portal/src/lib/packSets.ts`. A set is a tree of up to 12 packages and
5 levels. The seller sizes only the innermost ones; every package around them takes its inside size from
its contents plus the room asked for. Many-sided packages are fitted to the real outline of what they
hold, not to its bounding box.

- Five styles cannot hold others: double drawer, hexagonal drawer, pyramid, pillow box and envelope.
- Groups lie side by side, one behind another or in a stack; "Smallest package" tries all three.
- `portal/e2e/pack-sets.test.mjs` puts every style, lying in four ways, into every style that can hold
  it, and checks that nothing passes a wall or overlaps.
- Not counted: board that bulges, inserts, cushioning, and the weight on the lower packages of a stack.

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

## Sources (air freight, checked 2026-12-24)

| Fact | Value used | Source |
|---|---|---|
| Air cargo volume weight | cm³ ÷ 6,000, compared over the whole shipment, rounded up to 0.5 kg | IATA programme handbook as quoted by freightsuite.com; primecargopeople.com. The IATA tariff itself is paid and was not read |
| Courier volume weight | cm³ ÷ 5,000 per piece, or in³ ÷ 139 | dhlexpress.ee, volumetric weight calculator |
| Courier rounding | each piece up to 0.5 kg; in pounds, sides up to a whole inch and weight up to a whole lb | whole inches: tcs-i.com (secondary, on UPS). The weight steps are common practice, not read on a carrier's page |
| Pallet height, passenger wide-body hold | 160 cm with the shipping pallet | loadoptima.com, everyloading.com (secondary) |
| Pallet height, cargo plane | 244 cm; some positions take 300 cm | same pages |

No freight rate is suggested: rates have no public source. The seller types the one quoted.

## Assumptions the seller can change, or the box maker settles

- European board thickness and edge crush are typical starting values, not a standard.
- The 48 × 40 in pallet's height, tare and working load are common values, not a standard.
- Board weights (g/m²) are approximate and only feed the empty-box weight.
- Crease allowances (about one board thickness) and the 35 mm glue flap are a first draft.
- Safety margin: 2 by default, on top of the loss factors. This is our choice.
- Boxes taller than twice their width, or longer than three times it, rank last: our rule of thumb.
- The pattern search is a strong heuristic (four blocks, all sizes), not a proven maximum.

## Not covered

- Air: minimum charges, rate breaks by weight, duty and tax, courier size and weight limits,
  narrow-body aircraft (about 1.1 m high), and how pallets are arranged on an aircraft pallet.
  A last box that is not full counts as a full one.
- Dangerous goods, cold chain, drop or vibration tests, axle loads, load securing calculations.
- US Item 222 / Rule 41 box certificate limits: only one row could be confirmed from two sources.
- Floor-loaded containers without pallets, and mixed products on one pallet.
- Amazon's double-stacking height limits. The screen applies the container's height only.
