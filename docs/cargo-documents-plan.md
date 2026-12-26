# Cargo Documents: design and sources

Owner request, 2026-12-26. A portal screen (`/cargo-documents/`) for international trade papers.
The seller fills in one shipment, and every document is made from it, so names, HS codes, weights,
quantities and sums cannot differ between them.

## What it does

1. **Shipment details.** Parties, numbers and dates, goods, packing, Incoterms rule, transport,
   payment, contract terms. The seller's company name and products can be copied from the store.
2. **Documents.** Twenty entries in six groups, each with who issues it and what it is for.
   - The parties write it: we make the document (contract, specification, order, proforma, invoice,
     packing list).
   - Somebody else issues it: we make shipping instructions, a data sheet or a request, with a line
     that says it is not the document itself.
   - Payment orders, guarantees and bills of exchange: explained only.
3. **Draft, then final.** Every file is a draft until nothing is empty or contradictory and the
   seller ticks that the draft was agreed. A later change to the content withdraws that tick.
   The other side's own document can only be a draft.
4. **Check a received draft.** The seller types what the carrier's, chamber's or bank's draft says,
   and the screen shows each field that differs. Numbers we cannot read are reported, never guessed.

5. **Projects** (owner request, 2026-12-26). A project is a name with shipments under it, and each
   shipment lists its documents and their state. All drafts of a project come out as one PDF. Deleting
   a project keeps its shipments under "No project". At most 50 projects and 100 shipments. The name
   is for the seller and is not printed.

## Data

Nothing about the shipments is sent. The projects sit in the tab's session storage under the account's tenant
id, `logout()` removes them, and the seller can save them to a file.
Closing the tab clears them too. Opening a file adds to what is on the screen and replaces nothing;
projects with the same name become one. The screen warns when browser storage is full or blocked. The store is read through existing
GET routes. Prices are never converted: a product without a price in the deal's currency comes
without one.

## Known limits

- English only. Text in other alphabets is printed as a picture, so it cannot be selected in the PDF.
- The contract text is our own starting draft. No lawyer has reviewed it.
- The seller types HS codes, origin and weights: the store does not keep them.
- The screen does not know which certificates a product needs in a country.
- Volume with pallets is not calculated, only the volume of the packages.

## Sources

| Fact (checked 2026-12-26) | Source |
|---|---|
| Eleven Incoterms 2020 rules; FAS, FOB, CFR and CIF only for sea and inland waterway; the named place of each rule | trade.gov/know-your-incoterms |
| What a proforma invoice contains | trade.gov/pro-forma-invoice |
| Commercial invoice, packing list, certificate of origin; the air waybill and a straight bill of lading are not negotiable, an order bill is | trade.gov/common-export-documents |
| CMR note: three originals signed by sender and carrier, and its contents | CMR Convention, articles 5 and 6, unece.org |
| CIF: seller insures for 110% of the price | U.S. Grains Council, Shipping Terms (grains.org), read as a search extract |
| Default cover: Institute Cargo Clauses (C) under CIF and (A) under CIP; FCA suits containers better than FOB | ICC Incoterms 2020 checklist, read only as quoted by others: the ICC file did not load |

The last two rows, and the split of carriage and clearance duties in `TERMS`, should be read against
the ICC book before `CHECKED` is moved.
