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
6. **Incoterms 2020** (owner request, 2026-12-26). For the chosen rule the screen shows the exact wording
   (rule, place, edition), who pays carriage, insurance, clearance and unloading, and where the risk
   passes; a table compares all eleven. It warns about sea rules for containers or other transport, a
   named place that contradicts the route, freight on the invoice when the buyer pays the carriage,
   EXW export clearance and DDP import clearance. Advice only, except a sea rule with other transport
   and a place typed together with the rule, which are errors.
7. **Help Assistant** (owner request, 2026-12-26). The store's Help Assistant has a Cargo Documents view under
   "Explain a screen": for each shipment the next step (correct, fill in, agree) and a link that opens it.
   It uses the same checks as this screen, in the browser, and changes nothing. Ask the Assistant (the chat)
   knows that the screen exists but cannot see shipments.
8. **Dictionary** (owner request, 2026-12-26). About 120 trade terms with short explanations, a search that takes
   short forms (B/L, D/P, HS), words from the explanations and a one-letter typo, a topic filter and related
   terms. It is part of the page (`portal/src/lib/tradeTerms.ts`) and a search is sent nowhere. Rules and
   documents are explained by the same text as the rest of the screen. The other explanations are our own words
   from general trade knowledge: no expert has reviewed them.
9. **Fraud check** (owner request, 2026-12-26). Fixed rules, for the buyer and for the seller, in
   `portal/src/lib/dealRisk.ts`. From the shipment: how it is paid and who controls the goods, IBAN check
   digits, the country of the bank against the seller's, the container check digit (ISO 6346), free mail
   addresses, another receiver, a received draft that differs. From a pasted message: another account than in
   the shipment, a look-alike mail domain, an amount above the total, and known phrases (changed bank details,
   silence, fees first, overpayment). Each signal says who can lose, why and what to do. A suspicious text is
   shown in a red frame with the places marked, and under it the proof: what the document says against what the
   shipment or the arithmetic says. The frame says “Strong signs of fraud” only for a contradiction in facts or
   two serious signs, and never states that it is fraud.
   Limits: only pasted text, no PDF or picture; phrases in English only; no register, sanctions list, carrier or
   bank is asked, and store orders are not scored. The rules are our own reading of common schemes and have not
   been measured against real cases, so no detection rate may be stated. Pasted text is not saved or sent.
10. **Warnings** (owner request, 2026-12-26). Rules against common mistakes, for the seller and for the buyer, by the
    moment when they can still be put right: vague descriptions, no HS code, zero price, the consignee's name, EXW
    and sea rules for containers, an expired proforma, a letter of credit with little time, permits, drafts not
    checked, late originals (`portal/src/lib/docWarnings.ts`). A checklist of up to seven steps is saved with the
    shipment; a tick is withdrawn when what was checked has changed. The rules follow the owner's reference and
    general trade knowledge; the numbers of days (7, 14, 21, 30) are our own choice, not a legal limit.
    The screen warns only while it is open: no email or push is sent.
11. **Goods and HS code check** (owner request, 2026-12-26), before money is paid (`portal/src/lib/hsCheck.ts`). Per item: is
    the code a real heading of HS 2022, does its chapter go with the words of the description, what does the
    description still not say; then the open points of the proforma or invoice, and a request to the broker to copy.
    Heading numbers come from the UN Statistics Division list (`comtradeapi.un.org/files/v1/app/reference/H6.json`,
    read on 2026-12-26); names and the list of everyday goods are our own. The check stops at the heading: a wrong
    fifth or sixth digit, or a national extension (2 to 7 more digits are accepted), is not noticed. It never confirms a code. English descriptions only.

12. **Shared containers, consolidation** (owner request, 2026-12-27). A container holds several shipments of the account, in
    loading order (`portal/src/lib/consolidation.ts`). Goods, packages and weights are read from the shipments, never typed
    again. Five documents: a warehouse receiving list, a load plan, a list of house shipments, shipping instructions for the
    master bill and the data for the verified gross mass. None shows a price, and only the list of house shipments names the
    customers. The same draft and final rule applies: a change in the goods or packing of any shipment withdraws the tick.
    Checks: container number (ISO 6346), number, seal and vessel in the shipments, volume, weight, the door, marks of different
    receivers, house and master bill numbers, air shipments; notes on dangerous goods, letters of credit, pallets, countries.
    One button writes the number, seal and vessel into the shipments.
    Limits: volume is a sum, not a packing calculation, and pallets are not in it. The 85% warning is our own choice. Road
    limits are not known. We issue no bill, no VGM declaration and no packing certificate, file nothing with customs.
    Dangerous goods are found by English words only.
    **Split of the freight** (owner request, 2026-12-27). The freight and other shared costs are divided between the shipments
    by volume or weight, whichever is more (1 m³ counts as 1,000 kg, the usual sea rule), or by one of the two. The parts add up
    to the total to the last minor unit. It is on the screen only, for the seller: no document reads it and nothing is sent. The
    amounts are kept in the sealed record, so they are in the account export and in a file saved from the screen. It is a
    calculation, not the forwarder's bill: minimum charges, pallets' volume and other weight rules are not in it.

## Data

**On the server, encrypted** (owner decision, 2026-12-26). All projects and shipments of an account are one
record in `m2m_cargo_documents`: AES-256-GCM, key derived from `VAULT_MASTER_KEY`, bound to the tenant.
Without the key the routes answer 503 and nothing is stored. They hold partners' details and bank accounts,
so only an owner or admin can open them, the content is never logged, and no model reads it. They are kept
until the seller deletes them or closes the account, and are part of the account export.

**Saving.** The screen saves by itself about a second after an edit. A save names the revision it started
from; when another tab or colleague saved in between, it is refused and the edits stay on the screen until
the seller loads the saved version. The whole record is saved at once, so two people working at the same
time will meet this. Nothing is sent before a load has succeeded, so a failed load cannot erase the saved
copy. The record is limited to 4 MB.
Signing out saves once more. If that does not work, the seller is asked before the edits are lost. After an
account is closed, a mark (tenant id and time, one day) stops a save that was already under way. A save that
needs more than five minutes from its start to the write is refused, so none can come after the mark is gone.

**Files.** Everything can also be saved to a file. Opening one adds to what is there and replaces nothing;
projects with the same name become one. A file over a limit is refused with the limit named, never cut. Browser storage is not used. The store is read through existing
GET routes. Prices are never converted: a product without a price in the deal's currency comes without one.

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
| Where the risk passes under each rule, who unloads under DAP and DPU, containers and the sea rules, DDP | certifpros.com, Incoterms 2020: the 11 rules at a glance (a training firm, not the ICC) |
| Who contracts carriage and who clears customs under each rule; CIF clauses (C), CIP clauses (A) | itl-legalconsultants.com, New Incoterms 2020 (a law firm) |
| What a proforma invoice contains | trade.gov/pro-forma-invoice |
| Commercial invoice, packing list, certificate of origin; the air waybill and a straight bill of lading are not negotiable, an order bill is | trade.gov/common-export-documents |
| CMR note: three originals signed by sender and carrier, and its contents | CMR Convention, articles 5 and 6, unece.org |
| CIF: seller insures for 110% of the price | U.S. Grains Council, Shipping Terms (grains.org), read as a search extract |
| Default cover: Institute Cargo Clauses (C) under CIF and (A) under CIP; FCA suits containers better than FOB | ICC Incoterms 2020 checklist, read only as quoted by others: the ICC file did not load |

| Shared containers (read 2026-12-27) | Source |
|---|---|
| Volume, empty weight, highest gross weight, door and inside length of 20', 40' and 40' high cube: an example of one fleet | hapag-lloyd.com, container pages |
| The shipper on the carrier's bill answers for the VGM, also in a consolidated container; cargo, dunnage, securing and tare are added in method 2 | TT Club, VGM supplementary industry FAQs, C8, C11 and A35; IMO MSC.1/Circ.1475, read as a search extract |
| US security filing: at the lowest bill level, with the place of packing and the consolidator | 19 CFR 149.3 (ecfr.gov), read as a search extract |
| EU ICS2: data for each lowest house bill, six-digit HS code, full description, seller and buyer | dockflow.com guide, read as a search extract; not checked against the Commission's own text |
| Master bill to the consolidator, house bill to each shipper | shippingazette.com, read as a search extract |
| Dangerous goods: near the doors, no incompatible goods, packing certificate at sea | CTU Code (unece.org) and hazcheck.com, read as search extracts |

The rule that the authority must approve method 2, and the advice to ask the bank about house bills, are general trade knowledge.

The Incoterms rows that do not come from trade.gov, and `does`, `risk` and `unloads` in `TERMS`, should be
read against the ICC book. Loading and unloading under the other rules come from the owner's reference
and general trade knowledge. Do this before `CHECKED` is moved.
