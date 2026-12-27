// The dictionary on the Cargo Documents screen: trade terms in our own short words, and the search over them.
// Pure and offline: the words are part of the page and a search is never sent anywhere. The Incoterms rules
// and the documents come from cargoDocs.ts, so a term is explained in one way on the whole screen.
import type { Entry, Term } from './cargoDocs'

export const TOPICS = ['Incoterms 2020', 'Documents', 'Transport', 'Packing and weight', 'Customs', 'Payment', 'Insurance', 'Contract'] as const
export type Topic = (typeof TOPICS)[number]
/** `also`: short forms and other names people type. `see`: names of related entries. */
export type Word = { name: string; topic: Topic; text: string; also: string[]; see: string[] }

const w = (topic: Topic, name: string, text: string, also: string[] = [], see: string[] = []): Word => ({ name, topic, text, also, see })

const OWN: Word[] = [
  w('Incoterms 2020', 'Incoterms', 'Eleven rules of the International Chamber of Commerce that say who pays for carriage, insurance and customs, and where the risk passes from the seller to the buyer. They do not decide who owns the goods or when they are paid for. Name the rule, the place and the edition together.', ['delivery terms', 'trade terms', 'delivery basis'], ['Named place', 'Transfer of risk']),
  w('Incoterms 2020', 'Named place', 'The exact place written after the Incoterms rule. Under some rules it is where the seller delivers, under others it is the destination up to which the seller pays.', ['place of delivery', 'place of destination'], ['Incoterms']),
  w('Incoterms 2020', 'Transfer of risk', 'The moment from which loss of or damage to the goods is the buyer’s problem. Under CPT, CIP, CFR and CIF it comes long before the place up to which the seller pays the carriage.', ['risk passes'], ['Incoterms', 'Cargo insurance policy']),

  w('Documents', 'Original documents', 'Signed papers that a bank, carrier or customs office may want to see on paper. Agree in the contract which ones, how many copies and who sends them.', ['originals', 'full set'], ['Bill of lading (B/L)']),
  w('Documents', 'Master and house bill of lading', 'The carrier gives the master bill to the freight forwarder, and the forwarder gives a house bill to each of its customers. The numbers differ, so say which one you mean.', ['MBL', 'HBL', 'master B/L', 'house B/L'], ['Bill of lading (B/L)', 'Freight forwarder']),
  w('Documents', 'Clean bill of lading', 'A bill of lading without a note that the goods or packages looked damaged. Letters of credit usually ask for one.', ['clean B/L'], ['Claused bill of lading', 'Bill of lading (B/L)', 'Letter of credit']),
  w('Documents', 'Claused bill of lading', 'A bill of lading on which the carrier noted something wrong with the goods or packages, such as wet boxes or missing pieces. It is the opposite of a clean bill, and a bank usually refuses it under a letter of credit.', ['claused bill', 'claused B/L', 'unclean bill', 'dirty bill', 'foul bill'], ['Clean bill of lading', 'Letter of credit']),
  w('Documents', 'On board bill of lading', 'A bill of lading that shows the goods were loaded on the named ship and on which date.', ['shipped on board', 'on board date'], ['Bill of lading (B/L)']),
  w('Documents', 'Telex release', 'The shipper hands the original bills back at the place of loading, and the carrier tells its office at destination to release the goods without them.', ['surrendered bill', 'surrender B/L', 'express release'], ['Bill of lading (B/L)', 'Sea waybill']),
  w('Documents', 'Document of title', 'A paper that stands for the goods: whoever holds it properly can claim them. A negotiable bill of lading is one. A sea waybill, air waybill and CMR note are not.', ['negotiable document', 'to order'], ['Bill of lading (B/L)', 'Sea waybill']),
  w('Documents', 'Safety data sheet', 'A paper from the manufacturer about the hazards of a chemical product and how to handle it. Carriers ask for it for batteries, paints, cosmetics and other goods that may be dangerous.', ['SDS', 'MSDS'], ['Dangerous goods']),
  w('Documents', 'CE marking', 'A mark by which the manufacturer states that a product meets the EU rules that apply to it. Only some product groups need it, and it is backed by a declaration of conformity.', ['CE', 'declaration of conformity', 'DoC'], ['Product certificates and permits']),
  w('Documents', 'Phytosanitary certificate', 'Issued by the plant health authority of the exporting country for plants, seeds, wood and many plant products.', ['phyto', 'plant health certificate'], ['ISPM 15', 'Product certificates and permits']),

  w('Transport', 'Shipper', 'The party that hands the goods to the carrier and is named as the sender. Usually the seller or its forwarder.', ['consignor', 'sender'], ['Consignee']),
  w('Transport', 'Consignee', 'The party named in the transport document to receive the goods. It can be the buyer, its agent or, with a letter of credit, a bank.', ['receiver', 'recipient'], ['Notify party', 'Shipper']),
  w('Transport', 'Notify party', 'Whom the carrier tells that the goods are arriving. Being named here gives no right to the goods.', ['notify'], ['Consignee']),
  w('Transport', 'Freight forwarder', 'A company that arranges carriage for you: it books space, combines legs and often prepares documents. It is not always the carrier.', ['forwarder', 'freight agent'], ['NVOCC', 'Customs broker']),
  w('Documents', 'Container load plan', 'The packing list of a whole container: which packages of which shipment are inside, in what order, with weights, sizes and marks.', ['CLP', 'load plan', 'stuffing plan', 'container packing list'], ['Consolidation', 'Packing list']),
  w('Documents', 'Cargo manifest', 'A list of all shipments in a container or on a ship, for the carrier, the agent at destination and customs. A house manifest lists the house bills under one master bill.', ['manifest', 'house manifest', 'consolidation manifest'], ['Master and house bill of lading', 'Consolidation']),
  w('Documents', 'Container packing certificate', 'For dangerous goods at sea: whoever packs the container signs that goods which must be kept apart are not together, and that everything is packed, marked and secured as the rules ask.', ['vehicle packing certificate', 'dangerous goods packing certificate'], ['Dangerous goods', 'Consolidator']),
  w('Transport', 'NVOCC', 'A company that sells sea carriage under its own bill of lading without running ships itself. The letters stand for non-vessel operating common carrier.', ['non-vessel operating common carrier'], ['Freight forwarder', 'Master and house bill of lading']),
  w('Transport', 'FCL', 'Full container load: one shipper’s goods have the container to themselves.', ['full container load'], ['LCL', 'Container']),
  w('Transport', 'LCL', 'Less than container load: your goods share a container with other shippers’ goods. Usually priced by volume or weight.', ['less than container load', 'groupage'], ['FCL', 'CFS', 'Consolidation']),
  w('Transport', 'Consolidation', 'Putting several shipments into one container. The carrier makes one master bill for the container, and each shipment gets its own house bill, invoice and packing list. Taking them apart again at destination is called deconsolidation.', ['consolidated shipment', 'groupage container', 'deconsolidation', 'consol'], ['LCL', 'Master and house bill of lading', 'Container load plan']),
  w('Transport', 'Consolidator', 'The company that packs goods of several shippers or orders into one container, or has them packed. It is usually the shipper on the carrier’s master bill, so it also answers for the verified gross mass.', ['groupage operator', 'stuffer'], ['Consolidation', 'NVOCC', 'VGM']),
  w('Transport', 'Buyer’s consolidation', 'One buyer has goods from several suppliers packed into one container. The buyer pays for a full container and gets everything together.', ['buyers consolidation', 'buyer consolidation'], ['Consolidation', 'FCL']),
  w('Transport', 'CFS', 'Container freight station: the warehouse where shared containers are packed and unpacked.', ['container freight station'], ['LCL', 'CY']),
  w('Transport', 'CY', 'Container yard: the area of a port or terminal where full containers are handed over and collected.', ['container yard'], ['CFS']),
  w('Transport', 'Container', 'A standard steel box for sea, rail and road. The usual sizes are 20 and 40 feet, and the 40-foot high cube is taller. Doors, floor load and road limits decide how much really fits.', ['20GP', '40GP', '40HC', 'high cube', 'dry container'], ['TEU', 'Reefer', 'Seal number']),
  w('Transport', 'TEU', 'A measure of container space: one 20-foot container. A 40-foot container counts as two.', ['twenty-foot equivalent unit', 'FEU'], ['Container']),
  w('Transport', 'Reefer', 'A container or truck with cooling, for goods that need a set temperature.', ['refrigerated container'], ['Container']),
  w('Transport', 'Seal number', 'The number on the lock of a closed container. It should be the same in the documents and on the door.', ['container seal'], ['Container']),
  w('Transport', 'Port of loading', 'Where the goods go on board the ship.', ['POL'], ['Port of discharge']),
  w('Transport', 'Port of discharge', 'Where the goods leave the ship. It may differ from the final destination.', ['POD', 'unloading port'], ['Port of loading', 'Transhipment']),
  w('Transport', 'Proof of delivery', 'A signed or electronic record that the goods were handed to the receiver. The short form POD is also used for port of discharge.', ['POD', 'delivery note'], ['Consignee']),
  w('Transport', 'Transhipment', 'Moving the goods from one ship, plane or truck to another on the way. A letter of credit may forbid it.', ['transshipment'], ['Port of discharge']),
  w('Transport', 'Partial shipment', 'Sending an order in more than one delivery. Say in the contract whether it is allowed.', ['split shipment', 'part shipment'], ['Letter of credit']),
  w('Transport', 'ETD and ETA', 'The estimated time of departure and of arrival. Estimates, not promises.', ['ETD', 'ETA', 'estimated time'], ['Lead time']),
  w('Transport', 'Cut-off', 'The latest time to hand over the goods or the documents for a departure. After it the shipment waits for the next one.', ['closing time', 'SI cut-off'], ['Shipping instructions']),
  w('Transport', 'Shipping instructions', 'What the shipper tells the carrier to write in the transport document: parties, goods, packages, weights, marks. Mistakes here end up in the bill of lading.', ['SI'], ['Bill of lading (B/L)']),
  w('Transport', 'Freight prepaid and freight collect', 'Prepaid: the freight is paid at the place of departure, usually by the seller. Collect: it is paid at destination, usually by the buyer. It should fit the Incoterms rule.', ['prepaid', 'collect'], ['Incoterms']),
  w('Transport', 'Demurrage', 'A charge for leaving a full container in the port or terminal longer than the free time.', ['port storage charge'], ['Detention', 'Free time']),
  w('Transport', 'Detention', 'A charge for keeping the carrier’s container outside the terminal longer than the free time.', ['per diem'], ['Demurrage', 'Free time']),
  w('Transport', 'Free time', 'The days for which the carrier asks no demurrage or detention. Agree on it before you book.', ['free days'], ['Demurrage', 'Detention']),
  w('Transport', 'THC', 'Terminal handling charge: what a terminal takes for moving a container. It can apply at both ends, so ask whether a quote includes it.', ['terminal handling charge'], ['Surcharge']),
  w('Transport', 'Surcharge', 'An amount on top of the basic freight, for example for fuel (BAF), currency (CAF) or a busy season (PSS).', ['BAF', 'CAF', 'PSS', 'bunker adjustment factor', 'currency adjustment factor', 'peak season surcharge'], ['THC']),
  w('Transport', 'Multimodal transport', 'Carriage by more than one kind of transport, for example truck, ship and rail, often under one contract.', ['intermodal', 'combined transport'], ['Bill of lading (B/L)']),
  w('Transport', 'Dangerous goods', 'Goods with a hazard in transport, such as lithium batteries, aerosols, paint and perfume. They need their own classification, packing, marks and declaration, and some carriers refuse them.', ['DG', 'hazmat', 'hazardous', 'IMDG', 'ADR', 'UN number', 'lithium battery'], ['Safety data sheet']),

  w('Packing and weight', 'Net weight', 'The weight of the goods without packaging.', ['NW', 'N.W.'], ['Gross weight', 'Tare weight']),
  w('Packing and weight', 'Gross weight', 'The weight of the goods with their packaging. The weight of the container is not part of it.', ['GW', 'G.W.'], ['Net weight', 'VGM']),
  w('Packing and weight', 'Tare weight', 'The weight of the empty packaging, container or vehicle.', ['tare'], ['Gross weight', 'VGM']),
  w('Packing and weight', 'VGM', 'Verified gross mass: the weight of a packed container including the container itself. The shipper must give it before a container is loaded on a ship.', ['verified gross mass', 'SOLAS'], ['Gross weight', 'Tare weight']),
  w('Packing and weight', 'CBM', 'Cubic metre, the usual unit of volume: length × width × height in metres.', ['cubic metre', 'cubic meter', 'm3', 'volume'], ['Chargeable weight']),
  w('Packing and weight', 'Chargeable weight', 'The weight the carrier bills: the real weight or the weight worked out from the volume, whichever is higher. The formula depends on the carrier and the transport.', ['volumetric weight', 'dimensional weight', 'DIM weight'], ['CBM']),
  w('Packing and weight', 'Shipping marks', 'What is written on the outside of the packages so that they can be matched with the documents: for example the consignee, order number, destination and package number.', ['marks and numbers', 'case marks'], ['Packing list']),
  w('Packing and weight', 'Pallet', 'A flat base for stacking goods. Sizes differ between regions, for example 1200 × 800 mm for the EUR pallet.', ['skid', 'EUR pallet'], ['ISPM 15']),
  w('Packing and weight', 'ISPM 15', 'The international standard for wood packaging: pallets and crates of solid wood are treated against pests and stamped. Many countries refuse wood without the stamp.', ['wood packaging', 'fumigation', 'heat treated', 'HT stamp'], ['Pallet', 'Phytosanitary certificate']),

  w('Customs', 'HS code', 'The number of a product in the Harmonized System. The first six digits are the same in most countries, and each country adds its own. The duty rate and many import rules depend on it.', ['harmonized system', 'tariff code', 'commodity code', 'HTS', 'CN code', 'customs code'], ['Customs duty', 'Binding tariff information']),
  w('Customs', 'Binding tariff information', 'A written decision by customs on the code of your product, asked for in advance. Other countries have similar rulings under other names.', ['BTI', 'advance ruling', 'binding ruling'], ['HS code']),
  w('Customs', 'Customs duty', 'A tax on goods that cross a border, most often a percentage of their customs value.', ['import duty', 'tariff', 'ad valorem'], ['Customs value', 'HS code']),
  w('Customs', 'Customs value', 'The amount on which duty is worked out. It starts from the price paid, and countries differ on whether freight and insurance are added.', ['dutiable value', 'customs valuation'], ['Customs duty', 'Commercial invoice']),
  w('Customs', 'Import VAT', 'Value added tax or a similar tax charged when goods come in. A registered business can often recover it.', ['VAT', 'GST', 'import tax'], ['Customs duty']),
  w('Customs', 'Country of origin', 'The country where the goods were made in the sense of customs rules, not the country they were shipped from.', ['origin', 'made in'], ['Certificate of origin', 'Preferential origin']),
  w('Customs', 'Preferential origin', 'Origin that meets the rules of a trade agreement, so that a lower duty or none applies. It needs the proof that the agreement names, for example EUR.1 or a statement on the invoice.', ['EUR.1', 'free trade agreement', 'FTA', 'rules of origin', 'GSP'], ['Country of origin', 'Certificate of origin']),
  w('Customs', 'Customs broker', 'A person or company that lodges declarations for you. You stay responsible for the facts you give.', ['customs agent', 'declarant'], ['Import declaration', 'Export declaration']),
  w('Customs', 'Customs clearance', 'Everything that has to be done before customs lets goods in or out: declaration, documents, checks, duty and taxes.', ['customs release'], ['Customs broker']),
  w('Customs', 'EORI', 'The number that identifies a business to customs in the EU. The United Kingdom has its own EORI numbers.', ['economic operators registration and identification'], ['Import declaration']),
  w('Customs', 'Importer of record', 'The party that is responsible to customs for an import: correct declaration, duty and taxes. Under DDP the seller takes on this side, which is not possible for a foreign seller in every country.', ['IOR'], ['Import declaration', 'DDP']),
  w('Customs', 'AEO', 'Authorised economic operator: a business that customs has checked and trusts, with some simpler procedures.', ['authorised economic operator', 'authorized economic operator'], ['Customs clearance']),
  w('Customs', 'Entry summary declaration', 'Data about goods sent to customs of the European Union before they arrive, in a system called ICS2. For a shared container they are given for each house bill, with a six-digit HS code and a full description.', ['ENS', 'ICS2', 'advance cargo filing'], ['HS code', 'Cargo manifest']),
  w('Customs', 'Importer Security Filing', 'Data the importer sends to customs of the United States before goods are loaded on a ship. It is made for each house bill, and it also names where the container was packed and by whom.', ['ISF', '10+2'], ['Consolidator', 'Cargo manifest']),
  w('Customs', 'Bonded warehouse', 'A warehouse under customs control. Duty and import taxes wait until the goods leave it for the local market.', ['customs warehouse', 'in bond'], ['Customs duty']),
  w('Customs', 'Transit', 'Carrying goods through a territory under customs control without paying duty there.', ['T1', 'customs transit', 'TIR'], ['Bonded warehouse']),
  w('Customs', 'ATA Carnet', 'A customs document for bringing goods in for a time and taking them out again, such as samples or fair equipment, without paying duty.', ['carnet', 'temporary import'], ['Customs clearance']),
  w('Customs', 'Duty drawback', 'Getting import duty back when the goods, or what was made of them, are exported.', ['drawback'], ['Customs duty']),
  w('Customs', 'Anti-dumping duty', 'An extra duty on certain goods from certain countries or makers that were found to be sold too cheaply. It can be much higher than the normal duty, so check before you order.', ['AD duty', 'countervailing duty', 'trade defence'], ['Customs duty', 'HS code']),
  w('Customs', 'Tariff quota', 'A limited quantity that may come in at a lower duty in a period. After that the normal rate applies.', ['TRQ', 'import quota'], ['Customs duty']),
  w('Customs', 'Export control', 'Rules that ask for a licence for certain goods, technology, buyers or countries. Dual-use goods are ordinary goods that can also serve a military purpose.', ['dual-use', 'dual use', 'export licence', 'export license'], ['Sanctions']),
  w('Customs', 'Sanctions', 'Bans on trade with certain countries, companies, people or goods. Check your partner, its bank, the ship and the final user before you sign.', ['embargo', 'restricted party', 'denied party'], ['Export control']),

  w('Payment', 'Advance payment', 'The buyer pays all or part before shipment. Safe for the seller. The buyer carries the risk of not getting the goods.', ['prepayment', 'deposit', 'down payment', 'T/T in advance'], ['Proforma invoice', 'Bank guarantee or bill of exchange']),
  w('Payment', 'Open account', 'The seller ships first and the buyer pays later, for example 30 days after the invoice. The seller carries the risk.', ['net 30', 'deferred payment', 'credit terms'], ['Export credit insurance']),
  w('Payment', 'Documentary collection', 'The seller’s bank sends the documents to the buyer’s bank, which hands them over against payment (D/P) or against a promise to pay later (D/A). The banks do not promise to pay.', ['D/P', 'D/A', 'CAD', 'cash against documents', 'documents against payment', 'documents against acceptance'], ['Letter of credit', 'Bill of exchange']),
  w('Payment', 'Confirmed letter of credit', 'A second bank, often in the seller’s country, adds its own promise to pay. Useful when the buyer’s bank or country is a risk.', ['confirmation', 'confirming bank'], ['Letter of credit']),
  w('Payment', 'Sight and usance', 'At sight means payment when correct documents are presented. Usance means payment later, for example 60 days after the bill of lading date.', ['sight L/C', 'usance L/C', 'deferred L/C', 'tenor'], ['Letter of credit']),
  w('Payment', 'Standby letter of credit', 'A letter of credit used as a safety net: it is drawn only if the other side does not pay or perform.', ['SBLC', 'standby L/C'], ['Letter of credit', 'Bank guarantee or bill of exchange']),
  w('Payment', 'Issuing bank and advising bank', 'The issuing bank opens the letter of credit for the buyer. The advising bank passes it to the seller and checks that it is genuine, without a promise to pay.', ['issuing bank', 'advising bank', 'opening bank'], ['Letter of credit']),
  w('Payment', 'Applicant and beneficiary', 'In a letter of credit the applicant is the buyer who asks for it, and the beneficiary is the seller who is to be paid.', ['applicant', 'beneficiary'], ['Letter of credit']),
  w('Payment', 'Discrepancy', 'A difference between the documents and the letter of credit, such as another spelling, date or weight. The bank may refuse to pay until it is corrected or accepted.', ['discrepant documents'], ['Letter of credit', 'UCP 600']),
  w('Payment', 'UCP 600', 'The rules of the International Chamber of Commerce that most letters of credit follow.', ['uniform customs and practice'], ['Letter of credit']),
  w('Payment', 'Bill of exchange', 'A written order to pay a sum at sight or on a date. Once the buyer accepts it by signing, it is a promise to pay.', ['draft', 'bank draft', 'trade draft'], ['Documentary collection', 'Sight and usance']),
  w('Payment', 'SWIFT code and IBAN', 'The SWIFT code (BIC) names the bank, and the IBAN names the account. The United States and some other countries do not use the IBAN. When bank details change by email, call your partner on a number you already know before you pay.', ['BIC', 'IBAN', 'SWIFT', 'bank details'], ['Payment order and SWIFT copy']),
  w('Payment', 'Bank charges: OUR, SHA, BEN', 'Who pays for a transfer. OUR: the payer pays all. SHA: each side pays its own bank. BEN: the receiver pays all, so less arrives.', ['OUR', 'SHA', 'BEN', 'transfer fees'], ['Payment order and SWIFT copy']),
  w('Payment', 'Export credit insurance', 'Insurance against a buyer who does not pay. Offered by private insurers and state export agencies.', ['trade credit insurance', 'export credit agency', 'ECA'], ['Open account']),
  w('Payment', 'Factoring', 'Selling your unpaid invoices to a finance company, so that money comes earlier and for a fee.', ['invoice finance'], ['Open account']),

  w('Insurance', 'Institute Cargo Clauses', 'Standard wordings of cargo insurance. (A) covers the most, (C) only major accidents, and (B) lies between. All of them have exclusions, for example poor packing.', ['ICC A', 'ICC B', 'ICC C', 'all risks'], ['Cargo insurance policy', 'CIF', 'CIP']),
  w('Insurance', 'Insured value', 'The amount for which the goods are insured. Under CIF and CIP it is at least the contract price plus 10 percent.', ['sum insured', '110 percent', '110%'], ['Cargo insurance policy']),
  w('Insurance', 'General average', 'When goods or ship are sacrificed on purpose to save the voyage, all cargo owners share the loss, also those whose goods arrived safely. Without insurance you may have to pay before you get your goods.', ['GA', 'York-Antwerp'], ['Cargo insurance policy']),
  w('Insurance', 'Deductible', 'The part of a loss that you carry yourself.', ['excess', 'franchise'], ['Cargo insurance policy']),
  w('Insurance', 'Carrier’s liability', 'What the carrier owes for loss or damage. It is limited, usually by weight or package, and is often far below the value of the goods. It does not replace insurance.', ['carrier liability', 'limitation of liability'], ['Cargo insurance policy']),

  w('Contract', 'CISG', 'The United Nations convention on contracts for the international sale of goods. It often applies by itself when both sides are in member countries, unless the contract excludes it.', ['Vienna convention', 'UN sales convention'], ['Governing law']),
  w('Contract', 'Governing law', 'The country whose law decides questions that the contract leaves open. It is separate from the place where disputes are heard.', ['applicable law', 'choice of law'], ['Arbitration', 'CISG']),
  w('Contract', 'Arbitration', 'Settling a dispute before arbitrators in place of a court. Name the institution, seat, language and number of arbitrators. Awards can be enforced in most countries.', ['arbitration clause', 'dispute resolution'], ['Governing law']),
  w('Contract', 'Force majeure', 'Events outside a party’s control, such as war, disaster or an export ban, that excuse a delay. The contract says what counts and how soon to tell the other side.', ['act of god', 'hardship'], ['Sales contract']),
  w('Contract', 'Claim period', 'The time in which the buyer has to report missing or faulty goods. Note visible damage on the transport document at once.', ['notice of defects', 'claims'], ['Sales contract']),
  w('Contract', 'Late delivery charge', 'An amount agreed in advance for each day or week of delay, usually with a cap. How far it holds depends on the governing law.', ['penalty', 'liquidated damages'], ['Sales contract']),
  w('Contract', 'Retention of title', 'The seller stays the owner until the goods are paid for. Whether it works against others depends on the law of the country where the goods are.', ['ownership', 'reservation of title'], ['Sales contract']),
  w('Contract', 'MOQ', 'Minimum order quantity: the smallest order a supplier accepts.', ['minimum order quantity'], ['Purchase order']),
  w('Contract', 'Lead time', 'The time from order to shipment or delivery. Ask which one is meant and when it starts, for example on receipt of the advance.', ['production time'], ['ETD and ETA']),
  w('Contract', 'Quantity tolerance', 'An allowed difference between the quantity ordered and shipped, for example 5 percent more or less. Common for bulk goods.', ['more or less'], ['Specification to the contract']),
]

const side = { seller: 'The seller', buyer: 'The buyer' }
const DOC_TOPIC: Record<string, Topic> = { swift: 'Payment', lc: 'Payment', guarantee: 'Payment', cover: 'Insurance' }
const DOC_ALSO: Record<string, string[]> = {
  contract: ['agreement'], spec: ['annex'], po: ['PO', 'order'], proforma: ['PI', 'pro forma', 'quotation'], invoice: ['CI', 'bill'], packing: ['PL'],
  bl: ['B/L', 'BOL', 'order bill', 'straight bill'], swb: ['SWB', 'waybill'], awb: ['AWB', 'MAWB', 'HAWB', 'waybill'], cmr: ['CMR', 'truck waybill'], railnote: ['CIM', 'SMGS'],
  origin: ['CO', 'COO', 'C/O'], cover: ['insurance certificate'], inspection: ['PSI', 'surveyor', 'quality control'], lc: ['L/C', 'LC', 'documentary credit'], swift: ['MT103', 'wire transfer', 'T/T'], guarantee: ['BG', 'performance bond'],
}

/** Every entry, by name. */
export function dictionary(rules: Record<string, Term>, docs: Entry[]): Word[] {
  const incoterms = Object.entries(rules).map(([code, r]) => w('Incoterms 2020', code,
    `${r.name}. The seller: ${r.does[0].toLowerCase()}${r.does.slice(1)} The risk passes ${r.risk}. ${side[r.carriage]} pays the main carriage, ${side[r.exports].toLowerCase()} clears export and ${side[r.imports].toLowerCase()} clears import.${r.insures ? ' The seller also insures the goods for the buyer.' : ''}${r.seaOnly ? ' Only for sea and inland waterway, and not meant for containers.' : ''}`,
    [r.name], ['Incoterms', 'Transfer of risk']))
  const papers = docs.map(d => w(DOC_TOPIC[d.id] ?? 'Documents', d.name, d.what, DOC_ALSO[d.id] ?? []))
  return [...incoterms, ...papers, ...OWN].sort((a, b) => a.name.localeCompare(b.name, 'en'))
}

const words = (s: string) => s.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean)
/** One edit apart: a letter missing, added, changed or two swapped. */
function near(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false
  let i = 0, j = 0
  while (i < a.length && a[i] === b[i]) i++
  while (j < Math.min(a.length, b.length) - i && a[a.length - 1 - j] === b[b.length - 1 - j]) j++
  const x = a.slice(i, a.length - j), y = b.slice(i, b.length - j)
  return x.length <= 1 && y.length <= 1 || x.length === 2 && y === x[1] + x[0]
}

/** The entries that answer a question, best first. Every word has to match; a name counts more than a
 *  text. `typo` is true when nothing matched as typed and a name one letter away was taken. */
export function look(all: Word[], question: string): { found: Word[]; typo: boolean } {
  const asked = words(question), joined = asked.join('')
  if (!asked.length) return { found: all, typo: false }
  const rank = (hit: (x: Word) => number) => all.map(x => [x, hit(x)] as const).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).map(([x]) => x)
  const found = rank(x => {
    const names = [x.name, ...x.also], name = names.flatMap(words), text = words(x.text)
    if (names.some(n => words(n).join('') === joined)) return words(x.name).join('') === joined ? 1000 : 900
    let sum = 0
    for (const q of asked) {
      const n = name.includes(q) ? 40 : (q.length > 1 || asked.length === 1) && name.some(v => v.startsWith(q)) ? 25 : text.includes(q) ? 5 : q.length > 2 && text.some(v => v.startsWith(q)) ? 3 : 0
      if (!n) return joined.length > 2 && names.some(v => words(v).join('').startsWith(joined)) ? 30 : 0
      sum += n
    }
    return sum / asked.length + (words(x.name)[0]?.startsWith(asked[0]) ? 10 : 0)
  })
  if (found.length) return { found, typo: false }
  const close = rank(x => { const name = [x.name, ...x.also].flatMap(words); return asked.every(q => name.some(v => v.startsWith(q) || (q.length > 3 && near(q, v)))) ? 1 : 0 })
  return { found: close, typo: close.length > 0 }
}
