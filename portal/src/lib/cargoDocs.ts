// Cargo Documents: one shipment, every trade document from it. Pure functions with no imports and
// no network, so nothing here can send what the seller types. Numbers are kept as the text that was
// typed and calculated as scaled integers, never as floats. Sources: docs/cargo-documents-plan.md.

/** Day the facts in this file were last read against their sources. */
export const CHECKED = '2026-12-26'

export type Role = 'seller' | 'buyer'
export type Side = Role | 'both'
export type Mode = 'sea' | 'air' | 'road' | 'rail' | 'courier' | 'multi'
export type Payment = 'advance' | 'lc' | 'collection' | 'open' | 'other'

export const MODES: [Mode, string][] = [
  ['sea', 'Sea or inland waterway'], ['air', 'Air'], ['road', 'Road'], ['rail', 'Rail'],
  ['courier', 'Courier or post'], ['multi', 'More than one (multimodal)'],
]
export const PAYMENTS: [Payment, string][] = [
  ['advance', 'Advance, then the balance'], ['lc', 'Letter of credit'],
  ['collection', 'Documentary collection'], ['open', 'Open account'], ['other', 'Other, in my own words'],
]
export const BALANCES = ['before shipment', 'against copies of the shipping documents', 'on delivery'] as const
const WAYBILL = 'Sea waybill'
/** The sea document the deal uses. A shipment has a bill of lading or a sea waybill, not both. */
export const BL_KINDS = [['', 'Not decided yet'], ['Negotiable, to order', 'Bill of lading, negotiable (to order)'], ['Straight, not negotiable', 'Bill of lading, straight (not negotiable)'], [WAYBILL, 'Sea waybill']] as const
export const CISG = [['', 'Not decided yet'], ['applies', 'The CISG applies'], ['excluded', 'The CISG is excluded']] as const

/** Decimal places of each currency on offer. */
export const CURRENCIES: Record<string, number> = {
  USD: 2, EUR: 2, GBP: 2, CNY: 2, CHF: 2, CAD: 2, AUD: 2, ILS: 2, AED: 2, TRY: 2, PLN: 2, INR: 2, SGD: 2, HKD: 2, JPY: 0, KRW: 0,
}

/** Who does what under each Incoterms 2020 rule. `insures` is a duty to the other side; under the
 *  other rules nobody owes insurance, and the side that carries the risk decides. `does` and `risk`
 *  are our own short words, not the text of the ICC rules. */
export type Term = { name: string; place: string; seaOnly?: true; carriage: Role; exports: Role; imports: Role; insures?: 'A' | 'C'; unloads: Role | 'carriage'; does: string; risk: string }
export const TERMS: Record<string, Term> = {
  EXW: { name: 'Ex Works', place: 'Place of delivery', carriage: 'buyer', exports: 'buyer', imports: 'buyer',
    unloads: 'buyer', does: 'Makes the goods available at the named place. The buyer loads them.', risk: 'when the goods are ready for the buyer at the named place, not yet loaded' },
  FCA: { name: 'Free Carrier', place: 'Place of delivery', carriage: 'buyer', exports: 'seller', imports: 'buyer',
    unloads: 'buyer', does: 'Hands the goods to the buyer’s carrier at the named place, and loads them if that place is its own premises.', risk: 'when the goods are handed to the buyer’s carrier at the named place' },
  CPT: { name: 'Carriage Paid To', place: 'Place of destination', carriage: 'seller', exports: 'seller', imports: 'buyer',
    unloads: 'carriage', does: 'Pays the carriage to the named destination.', risk: 'when the goods are handed to the first carrier, long before they reach the destination' },
  CIP: { name: 'Carriage and Insurance Paid To', place: 'Place of destination', carriage: 'seller', exports: 'seller', imports: 'buyer', insures: 'A',
    unloads: 'carriage', does: 'Pays the carriage and the insurance to the named destination.', risk: 'when the goods are handed to the first carrier, long before they reach the destination' },
  DAP: { name: 'Delivered at Place', place: 'Place of destination', carriage: 'seller', exports: 'seller', imports: 'buyer',
    unloads: 'buyer', does: 'Brings the goods to the named place, ready for unloading.', risk: 'when the goods are at the named place, ready for unloading' },
  DPU: { name: 'Delivered at Place Unloaded', place: 'Place of destination', carriage: 'seller', exports: 'seller', imports: 'buyer',
    unloads: 'seller', does: 'Brings the goods to the named place and unloads them.', risk: 'when the goods are unloaded at the named place' },
  DDP: { name: 'Delivered Duty Paid', place: 'Place of destination', carriage: 'seller', exports: 'seller', imports: 'seller',
    unloads: 'buyer', does: 'Brings the goods to the named place, cleared for import and with duty and taxes paid.', risk: 'when the goods are at the named place, ready for unloading' },
  FAS: { name: 'Free Alongside Ship', place: 'Port of loading', seaOnly: true, carriage: 'buyer', exports: 'seller', imports: 'buyer',
    unloads: 'buyer', does: 'Places the goods next to the ship at the port of loading.', risk: 'when the goods are next to the ship at the port of loading' },
  FOB: { name: 'Free on Board', place: 'Port of loading', seaOnly: true, carriage: 'buyer', exports: 'seller', imports: 'buyer',
    unloads: 'buyer', does: 'Loads the goods on board the ship that the buyer has booked.', risk: 'when the goods are on board the ship at the port of loading' },
  CFR: { name: 'Cost and Freight', place: 'Port of destination', seaOnly: true, carriage: 'seller', exports: 'seller', imports: 'buyer',
    unloads: 'carriage', does: 'Loads the goods on board and pays the freight to the port of destination.', risk: 'when the goods are on board the ship at the port of loading' },
  CIF: { name: 'Cost, Insurance and Freight', place: 'Port of destination', seaOnly: true, carriage: 'seller', exports: 'seller', imports: 'buyer', insures: 'C',
    unloads: 'carriage', does: 'Loads the goods on board, pays the freight and insures the goods to the port of destination.', risk: 'when the goods are on board the ship at the port of loading' },
}

/** The rule as a contract should name it: rule, place, edition. */
export const termText = (d: Deal, place = d.place.trim() || `[${TERMS[d.term].place.toLowerCase()}]`) => `${d.term} ${place}, Incoterms® 2020`
/** Why a rule does not suit this shipment, or nothing. */
export const unfit = (term: string, d: Deal): string =>
  !TERMS[term].seaOnly ? '' : d.mode !== 'sea' ? 'Only for sea and inland waterway' : d.container.trim() ? 'Not meant for containers' : ''

export const PRODUCT_PAPERS = [
  'EU declaration of conformity and test reports (CE marking)', 'Quality certificate', 'Material safety data sheet (SDS)',
  'Phytosanitary certificate', 'Veterinary or health certificate', 'Wood packaging mark (ISPM 15)', 'Export or import licence',
] as const

export type Party = { name: string; address: string; country: string; taxId: string; contact: string; email: string; phone: string }
export type Line = { id: string; sku: string; name: string; hs: string; origin: string; qty: string; unit: string; price: string }
/** A run of identical packages. `shared` means the goods travel inside the packages of the row above. */
export type Pack = { id: string; line: string; shared: boolean; kind: string; count: string; each: string; net: string; gross: string; l: string; w: string; h: string; marks: string }
/** What a document drawn up by somebody else says, typed in by the seller. */
export type Received = { source: string; description: string; hs: string; packages: string; gross: string; net: string; volume: string; amount: string; currency: string; invoiceNo: string; container: string; consignee: string }

const TEXTS = [
  'notify', 'contractNo', 'contractDate', 'contractPlace', 'poNo', 'poDate', 'proformaNo', 'proformaDate', 'proformaValid', 'invoiceNo', 'invoiceDate',
  'place', 'carrier', 'vessel', 'loading', 'discharge', 'shipDate', 'exportCountry', 'importCountry', 'container', 'seal', 'pallets', 'palletKg',
  'advancePct', 'payDays', 'payText', 'bankName', 'bankAccount', 'bankSwift', 'discount', 'freight', 'insurance',
  'blKind', 'law', 'forum', 'claimDays', 'penaltyPct', 'penaltyCap', 'insuredPct', 'risks', 'inspector', 'inspectScope', 'extra',
] as const
type Texts = Record<(typeof TEXTS)[number], string>
export type Deal = Texts & {
  role: Role; mode: Mode; term: string; currency: string; payment: Payment; balance: string; cisg: string
  seller: Party; buyer: Party; consignee: Party; consigneeIsBuyer: boolean
  lines: Line[]; packs: Pack[]; papers: string[]; received: Received
  /** Document id to the fingerprint of the draft the partner agreed to. */
  agreed: Record<string, string>
  /** Checklist step to the fingerprint of what was checked (docWarnings.ts). */
  steps: Record<string, string>
}

export const LIMITS = { lines: 200, packs: 300, text: 2000 }
let made = 0
export const newId = () => `${Date.now().toString(36)}${(++made).toString(36)}`
export const blankParty = (): Party => ({ name: '', address: '', country: '', taxId: '', contact: '', email: '', phone: '' })
export const blankLine = (): Line => ({ id: newId(), sku: '', name: '', hs: '', origin: '', qty: '', unit: 'pcs', price: '' })
export const blankPack = (line = ''): Pack => ({ id: newId(), line, shared: false, kind: 'Carton', count: '', each: '', net: '', gross: '', l: '', w: '', h: '', marks: '' })
/** Removes packing rows. When the row that holds the package goes, the next one sharing it takes the package over,
 *  with the marks of both: they are written on the same package. Null when both do not fit in one field:
 *  a longer text could be saved but not opened again, and cutting it would lose marks. */
export function dropPacks(packs: Pack[], gone: (k: Pack) => boolean): Pack[] | null {
  let lost: Pack | null = null
  const left = packs.flatMap((k, i) => {
    const head = !k.shared || i === 0
    if (head) lost = null
    if (gone(k)) { if (head) lost = k; return [] }
    if (!lost || head) return [k]
    const { kind, count, gross, l, w, h, marks } = lost
    lost = null
    return [{ ...k, shared: false, kind, count, gross, l, w, h, marks: [...new Set([marks, k.marks].map(m => m.trim()).filter(Boolean))].join('; ') }]
  })
  return left.some(k => k.marks.length > LIMITS.text) ? null : left
}
/** Item rows nobody has typed in, neither in the item nor in its packing. */
function untouchedLines(d: Deal): Set<string> {
  const same = (a: object, b: object) => JSON.stringify(a) === JSON.stringify(b)
  return new Set(d.lines.filter(l => same(l, { ...blankLine(), id: l.id }) && d.packs.every(k => k.line !== l.id || same(k, { ...blankPack(l.id), id: k.id }))).map(l => l.id))
}
/** How many items can still be added when the untouched rows make room. */
export const roomForGoods = (d: Deal) => LIMITS.lines - d.lines.length + untouchedLines(d).size
/** Adds items, each with an empty packing row, in place of the untouched ones. */
export function addGoods(d: Deal, goods: Line[]): Deal {
  const empty = untouchedLines(d), lines = goods.slice(0, roomForGoods(d))
  return { ...d, lines: [...d.lines.filter(l => !empty.has(l.id)), ...lines], packs: [...(dropPacks(d.packs, k => empty.has(k.line)) ?? d.packs), ...lines.map(l => blankPack(l.id))].slice(0, LIMITS.packs) }
}
const blankReceived = (): Received => ({ source: '', description: '', hs: '', packages: '', gross: '', net: '', volume: '', amount: '', currency: '', invoiceNo: '', container: '', consignee: '' })
export function blankDeal(): Deal {
  const line = blankLine()
  return {
    ...(Object.fromEntries(TEXTS.map(k => [k, ''])) as Texts),
    role: 'seller', mode: 'sea', term: 'FCA', currency: 'USD', payment: 'advance', balance: BALANCES[0], cisg: '',
    advancePct: '30', payDays: '30', claimDays: '30', insuredPct: '110',
    seller: blankParty(), buyer: blankParty(), consignee: blankParty(), consigneeIsBuyer: true,
    lines: [line], packs: [blankPack(line.id)], papers: [], received: blankReceived(), agreed: {}, steps: {},
  }
}

// ── Numbers ──────────────────────────────────────────────────────────────────

const pow = (n: number) => BigInt(10) ** BigInt(n)
const ZERO = BigInt(0)

/** "12.5" with `places` 3 is 12500. Null for anything else: a comma is refused, never guessed. */
export function scaled(s: string, places: number): bigint | null {
  const m = /^(\d{1,12})(?:\.(\d+))?$/.exec(s.trim())
  if (!m || (m[2] ?? '').length > places) return null
  return BigInt(m[1] + (m[2] ?? '').padEnd(places, '0'))
}
export function show(v: bigint, places: number, keep: number): string {
  const s = v.toString().padStart(places + 1, '0')
  const whole = (places ? s.slice(0, -places) : s).replace(/\B(?=(\d{3})+$)/g, ',')
  let frac = places ? s.slice(-places) : ''
  while (frac.length > keep && frac.endsWith('0')) frac = frac.slice(0, -1)
  return frac ? `${whole}.${frac}` : whole
}
const half = (v: bigint, by: bigint) => (v + by / BigInt(2)) / by
const digitsOf = (d: Deal) => CURRENCIES[d.currency] ?? 2
/** Minor units as "1,234.50". */
export const money = (v: bigint, d: Deal) => show(v, digitsOf(d), digitsOf(d))
/** Grams as "12.5" kilograms. */
export const kilos = (g: bigint) => show(g, 3, 0)
export const count = (v: bigint) => show(v, 0, 0)
/** Cubic millimetres as cubic metres with three decimals, rounded. */
export const cubic = (mm3: bigint) => show(half(mm3, pow(6)), 3, 3)

export const lineTotal = (l: Line, d: Deal): bigint | null => {
  const q = scaled(l.qty, 3), p = scaled(l.price, 4)
  return q === null || p === null ? null : half(q * p, pow(7 - digitsOf(d)))
}
export function totals(d: Deal) {
  const rows = d.lines.map(l => lineTotal(l, d))
  const extra = (s: string) => (s.trim() ? scaled(s, digitsOf(d)) : ZERO)
  const discount = extra(d.discount), freight = extra(d.freight), insurance = extra(d.insurance)
  const goods = rows.length && rows.every(r => r !== null) ? rows.reduce<bigint>((a, r) => a + r!, ZERO) : null
  const total = goods === null || discount === null || freight === null || insurance === null ? null : goods - discount + freight + insurance
  return { rows, goods, discount, freight, insurance, total: total !== null && total < ZERO ? null : total }
}

export type Packed = { pack: Pack; line?: Line; range: string; count: bigint | null; pieces: bigint | null; net: bigint | null; gross: bigint | null; volume: bigint | null; size: string }
/** The packing rows worked out, with totals. A total is null while a number it needs is missing. */
export function packing(d: Deal) {
  let head: Pack | null = null, from = BigInt(1), range = ''
  const times = (a: bigint | null, b: bigint | null) => (a === null || b === null ? null : a * b)
  const rows: Packed[] = d.packs.map(p => {
    const inside = p.shared && head !== null
    if (!inside) head = p
    const n = scaled(head!.count, 0)
    if (!inside) {
      range = n && n > ZERO ? (n === BigInt(1) ? count(from) : `${count(from)}-${count(from + n - BigInt(1))}`) : ''
      if (n) from += n
    }
    const [l, w, h] = [p.l, p.w, p.h].map(v => scaled(v, 1))
    return {
      pack: p, line: d.lines.find(x => x.id === p.line), range, count: n,
      pieces: times(n, scaled(p.each, 3)), net: times(n, scaled(p.net, 3)),
      gross: inside ? ZERO : times(n, scaled(p.gross, 3)),
      volume: inside ? ZERO : times(n, l === null || w === null || h === null ? null : l * w * h),
      size: inside ? '' : l && w && h ? [p.l, p.w, p.h].map(v => v.trim()).join(' × ') : '',
    }
  })
  const sum = (get: (r: Packed) => bigint | null) => (rows.length && rows.every(r => get(r) !== null) ? rows.reduce((a, r) => a + get(r)!, ZERO) : null)
  const pallets = d.pallets.trim() ? scaled(d.pallets, 0) : ZERO
  const palletGrams = pallets === ZERO ? ZERO : times(pallets, scaled(d.palletKg, 3))
  const boxes = sum(r => r.gross)
  return {
    rows, packages: sum(r => (r.pack.shared && r !== rows[0] ? ZERO : r.count)), net: sum(r => r.net),
    gross: boxes === null || palletGrams === null ? null : boxes + palletGrams, volume: sum(r => r.volume), pallets, palletGrams,
  }
}

export const hsDigits = (s: string) => s.replace(/[\s.-]/g, '')
/** Six international digits, then two to seven national ones (EU 2 or 4, Japan 3). Seven in all is a slip:
 *  no country we know adds a single digit. The national part is not checked. */
export const HS_CODE = /^\d{6}(?:\d{2,7})?$/

// ── The list of documents ────────────────────────────────────────────────────

export type Maker = Side | 'carrier' | 'customs' | 'chamber' | 'authority' | 'insurer' | 'inspector' | 'bank'
export type Entry = {
  id: string; group: string; name: string; maker: Maker
  /** `document`: the parties write it. `data`: somebody else issues it, we make the request. `none`: only explained. */
  gives: 'document' | 'data' | 'none'
  what: string; modes?: Mode[]
}
export const GROUPS = ['Legal', 'Commercial', 'Transport', 'Customs and permits', 'Insurance and inspection', 'Finance'] as const
export const DOCS: Entry[] = [
  { id: 'contract', group: 'Legal', name: 'Sales contract', maker: 'both', gives: 'document', what: 'The main document of the deal: price, delivery, payment, claims and disputes. Signed before money or goods move, and asked for by banks and customs in many countries.' },
  { id: 'spec', group: 'Legal', name: 'Specification to the contract', maker: 'both', gives: 'document', what: 'Exact items, quantities and prices for one delivery under a framework contract, so the contract is signed only once.' },
  { id: 'po', group: 'Legal', name: 'Purchase order', maker: 'buyer', gives: 'document', what: 'The buyer’s order with items, prices and delivery terms. The seller confirms it.' },
  { id: 'proforma', group: 'Commercial', name: 'Proforma invoice', maker: 'seller', gives: 'document', what: 'A quote in the form of an invoice, sent before shipment. The buyer uses it to pay an advance, open a letter of credit or apply for an import licence.' },
  { id: 'invoice', group: 'Commercial', name: 'Commercial invoice', maker: 'seller', gives: 'document', what: 'The bill for the goods. Customs uses it to work out duties and taxes, and the bank uses it to check the payment.' },
  { id: 'packing', group: 'Commercial', name: 'Packing list', maker: 'seller', gives: 'document', what: 'What is in each package, with net and gross weight and size. It has no prices. Used for loading, customs checks and receiving.' },
  { id: 'bl', group: 'Transport', name: 'Bill of lading (B/L)', maker: 'carrier', gives: 'data', modes: ['sea', 'multi'], what: 'Issued by the sea carrier. A negotiable bill (“to order”) stands for the goods: the holder of the original can claim them. A straight bill names one consignee and is not negotiable.' },
  { id: 'swb', group: 'Transport', name: 'Sea waybill', maker: 'carrier', gives: 'data', modes: ['sea', 'multi'], what: 'Issued by the sea carrier. Not a document of title: the goods go to the named consignee without original papers. Suits partners who trust each other.' },
  { id: 'awb', group: 'Transport', name: 'Air waybill (AWB)', maker: 'carrier', gives: 'data', modes: ['air', 'courier', 'multi'], what: 'Issued by the airline or its agent. It confirms that the cargo was accepted, and it is not negotiable.' },
  { id: 'cmr', group: 'Transport', name: 'Road consignment note (CMR)', maker: 'carrier', gives: 'data', modes: ['road', 'multi'], what: 'Made out in three originals signed by the sender and the carrier: one for the sender, one with the goods, one for the carrier.' },
  { id: 'railnote', group: 'Transport', name: 'Rail consignment note (CIM or SMGS)', maker: 'carrier', gives: 'data', modes: ['rail', 'multi'], what: 'Confirms the shipment and its route by rail. The railway tells you which of the two forms applies.' },
  { id: 'exportdec', group: 'Customs and permits', name: 'Export declaration', maker: 'customs', gives: 'data', what: 'Lodged by the exporter or a customs broker when the goods leave. The seller often needs proof of export for zero-rated VAT.' },
  { id: 'importdec', group: 'Customs and permits', name: 'Import declaration', maker: 'customs', gives: 'data', what: 'Lodged by the importer or a customs broker when the goods arrive. Duties and taxes are worked out from it.' },
  { id: 'origin', group: 'Customs and permits', name: 'Certificate of origin', maker: 'chamber', gives: 'data', what: 'Shows where the goods were made, usually confirmed by a chamber of commerce. A trade agreement may need its own form for a lower duty.' },
  { id: 'papers', group: 'Customs and permits', name: 'Product certificates and permits', maker: 'authority', gives: 'data', what: 'Safety, quality, plant or animal health papers that the country of import asks for. Which ones apply depends on the product and the country.' },
  { id: 'cover', group: 'Insurance and inspection', name: 'Cargo insurance policy', maker: 'insurer', gives: 'data', what: 'Covers loss or damage on the way. Under CIF and CIP the seller must insure the goods for the buyer. Under the other rules, the side that carries the risk decides.' },
  { id: 'inspection', group: 'Insurance and inspection', name: 'Pre-shipment inspection certificate', maker: 'inspector', gives: 'data', what: 'A report by an independent inspection company on quantity and quality before loading. Useful when you pay in advance or by letter of credit.' },
  { id: 'lc', group: 'Finance', name: 'Letter of credit', maker: 'bank', gives: 'data', what: 'The buyer’s bank promises to pay when the documents match its terms. Banks compare the documents with those terms, so small differences can delay payment.' },
  { id: 'swift', group: 'Finance', name: 'Payment order and SWIFT copy', maker: 'bank', gives: 'none', what: 'Comes from the paying bank and shows that a transfer was sent. Check that the money has arrived in your account before you ship.' },
  { id: 'guarantee', group: 'Finance', name: 'Bank guarantee or bill of exchange', maker: 'bank', gives: 'none', what: 'Lowers the risk of non-payment or non-delivery. The wording has legal effect, so take it from your bank or lawyer.' },
]
export const MAKER: Record<Maker, string> = {
  seller: 'Issued by the seller', buyer: 'Issued by the buyer', both: 'Signed by both sides', carrier: 'Issued by the carrier', customs: 'Lodged with customs',
  chamber: 'Issued by a chamber of commerce', authority: 'Issued by an authority, laboratory or manufacturer', insurer: 'Issued by the insurer', inspector: 'Issued by the inspection company', bank: 'Issued by a bank',
}
export const entry = (id: string) => DOCS.find(x => x.id === id)!
export const suitsMode = (e: Entry, d: Deal) => !e.modes || e.modes.includes(d.mode)
/** A document that the other side issues: we may prepare a draft for them, never the final paper. */
export const theirs = (e: Entry, d: Deal) => (e.maker === 'seller' || e.maker === 'buyer') && e.maker !== d.role

/** Why this document matters for this deal, or '' when it is optional. */
export function wanted(e: Entry, d: Deal): string {
  const t = TERMS[d.term], you = (r: Role) => (r === d.role ? 'You arrange' : `The ${r} arranges`)
  if (['contract', 'invoice', 'packing'].includes(e.id)) return 'Needed for almost every shipment.'
  if (e.id === (d.blKind === WAYBILL ? 'bl' : 'swb')) return ''
  if (e.group === 'Transport') return suitsMode(e, d) && d.mode !== 'multi' ? `${you(t.carriage)} the main carriage under ${d.term}.` : ''
  if (e.id === 'exportdec') return `${you(t.exports)} export clearance under ${d.term}.`
  if (e.id === 'importdec') return `${you(t.imports)} import clearance under ${d.term}.`
  if (e.id === 'cover' && t.insures) return `The seller must insure the goods under ${d.term}: at least 110% of the price, Institute Cargo Clauses (${t.insures}) unless you agree otherwise.`
  if (e.id === 'lc' && d.payment === 'lc') return 'Your payment terms use a letter of credit.'
  return ''
}

// ── Checks ───────────────────────────────────────────────────────────────────

const PACKED = ['packing', 'bl', 'swb', 'awb', 'cmr', 'railnote', 'exportdec', 'importdec', 'origin', 'cover', 'inspection']
const PRICED = ['contract', 'spec', 'po', 'proforma', 'invoice', 'exportdec', 'importdec', 'cover', 'lc']
const PAPER = DOCS.filter(x => x.gives !== 'none').map(x => x.id)
export type Problem = { level: 'error' | 'note'; text: string; docs: string[] }
export const real = (s: string) => {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s)
  return !!m && new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).toISOString().slice(0, 10) === s
}

/** Contradictions inside the shipment. Empty fields are not listed here: each document names its own gaps. */
export function problems(d: Deal): Problem[] {
  const out: Problem[] = []
  const err = (text: string, docs = PAPER) => out.push({ level: 'error', text, docs })
  const note = (text: string, docs = PAPER) => out.push({ level: 'note', text, docs })
  const t = TERMS[d.term]
  const number = (s: string, places: number, what: string, docs: string[]) => {
    if (s.trim() && scaled(s, places) === null) err(`${what}: “${s.trim()}” is not a number we can read. Use a point for decimals${places ? `, up to ${places} of them,` : ''} and no spaces or commas.`, docs)
  }
  d.lines.forEach((l, i) => {
    const n = `Item ${i + 1}`
    number(l.qty, 3, `${n}, quantity`, PAPER); number(l.price, 4, `${n}, price`, PRICED)
    if (scaled(l.qty, 3) === ZERO) err(`${n}: the quantity is zero.`)
    if (l.hs.trim() && !HS_CODE.test(hsDigits(l.hs))) err(`${n}: an HS code has 6 digits, and countries add from 2 to 7 more. “${l.hs.trim()}” does not fit.`)
  })
  const places = digitsOf(d)
  for (const [k, what] of [['discount', 'Discount'], ['freight', 'Freight'], ['insurance', 'Insurance']] as const) number(d[k], places, what, PRICED)
  const sums = totals(d)
  if (sums.goods !== null && sums.discount !== null && sums.freight !== null && sums.insurance !== null && sums.total === null) err('The discount is larger than the price.', PRICED)
  for (const [k, what, docs] of [['advancePct', 'Advance, percent', PRICED], ['penaltyPct', 'Late delivery, percent a week', ['contract']], ['penaltyCap', 'Late delivery, highest percent', ['contract']], ['insuredPct', 'Insured share, percent', ['cover']]] as const) number(d[k], 2, what, [...docs])
  for (const [k, what, docs] of [['payDays', 'Days to pay', PRICED], ['claimDays', 'Days to claim', ['contract']], ['pallets', 'Pallets', PACKED]] as const) number(d[k], 0, what, [...docs])
  number(d.palletKg, 3, 'Weight of an empty pallet', PACKED)
  const pct = scaled(d.advancePct, 2)
  if (d.payment === 'advance' && pct !== null && (pct === ZERO || pct > BigInt(10000))) err('The advance must be more than 0 and at most 100 percent.', PRICED)

  // Packing against the invoice.
  const p = packing(d)
  p.rows.forEach((r, i) => {
    const n = `Packing row ${i + 1}`, k = r.pack
    if (!k.shared || i === 0) number(k.count, 0, `${n}, packages`, PACKED)
    number(k.each, 3, `${n}, quantity in each`, PACKED); number(k.net, 3, `${n}, net weight`, PACKED); number(k.gross, 3, `${n}, gross weight`, PACKED)
    for (const v of [k.l, k.w, k.h]) number(v, 1, `${n}, size`, PACKED)
    if (k.shared && i === 0) err(`${n}: there is no package above it to share.`, PACKED)
    if (!k.shared || i === 0) {
      let net = scaled(k.net, 3) ?? ZERO
      for (let j = i + 1; j < p.rows.length && p.rows[j].pack.shared; j++) net += scaled(p.rows[j].pack.net, 3) ?? ZERO
      const gross = scaled(k.gross, 3)
      if (gross !== null && net > gross) err(`${n}: the net weight (${kilos(net)} kg) is more than the gross weight (${kilos(gross)} kg).`, PACKED)
      else if (gross !== null && net > ZERO && net === gross) note(`${n}: net and gross weight are the same. The gross weight includes the packaging.`, PACKED)
    }
  })
  if (p.pallets && p.palletGrams === null && !d.palletKg.trim()) err('Enter the weight of an empty pallet, so that the gross weight includes the pallets.', PACKED)
  d.lines.forEach((l, i) => {
    const mine = p.rows.filter(r => r.pack.line === l.id), qty = scaled(l.qty, 3)
    if (qty === null || !mine.length || mine.some(r => r.pieces === null)) return
    const packed = mine.reduce((a, r) => a + r.pieces!, ZERO)
    if (packed !== qty) err(`Item ${i + 1}: the invoice has ${show(qty, 3, 0)}, the packing list has ${show(packed, 3, 0)}.`, [...PACKED, 'invoice'])
  })

  // Delivery terms.
  if (t.seaOnly && d.mode !== 'sea') err(`${d.term} is only for sea and inland waterway transport. For other transport use FCA, CPT or CIP.`)
  else if (t.seaOnly && d.container.trim()) note(`${d.term} is meant for goods loaded straight onto a ship. For containers handed over at a terminal, FCA, CPT or CIP usually fits better.`, ['contract', 'spec', 'po', 'proforma', 'invoice'])
  if (/incoterms/i.test(d.place) || new RegExp(`^\\s*(${Object.keys(TERMS).join('|')})\\b`, 'i').test(d.place)) err(`${t.place}: enter the place only. The rule and “Incoterms® 2020” are added for you.`)
  const plain = (v: string) => v.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
  const same = (a: string, b: string) => { const x = plain(a), y = plain(b); return !!x && !!y && (` ${x} `.includes(` ${y} `) || ` ${y} `.includes(` ${x} `)) }
  const ends = t.place.includes('destination'), right = ends ? d.discharge : d.loading, wrong = ends ? d.loading : d.discharge
  if (plain(d.place) && !same(d.place, right)) {
    if (same(d.place, wrong)) note(`${d.term} names the ${t.place.toLowerCase()}, but “${d.place.trim()}” is your place of ${ends ? 'loading' : 'discharge'}.`)
    else if (t.seaOnly && plain(right)) note(`${d.term} names the ${t.place.toLowerCase()} “${d.place.trim()}”, but the place of ${ends ? 'discharge' : 'loading'} is “${right.trim()}”.`)
  }
  if (t.seaOnly && ends && !d.loading.trim()) note(`Under ${d.term} the risk passes at the port of loading, not at the destination. Fill in the place of loading, so that the contract names it.`, ['contract'])
  if (t.carriage === 'buyer' && d.freight.trim() && scaled(d.freight, places) !== ZERO) note(`Under ${d.term} the buyer pays the main carriage, but the invoice has freight on it. Check that the buyer does not pay twice.`, PRICED)
  if (d.term === 'EXW') note('Under EXW the buyer clears the goods for export, which a buyer from abroad often cannot do. FCA leaves this to the seller.', ['contract', 'exportdec'])
  if (d.term === 'DDP') note('Under DDP the seller clears the goods for import and pays the duty. Check that the seller can do this in the buyer’s country.', ['contract', 'importdec'])
  if (t.insures) {
    const share = scaled(d.insuredPct, 2)
    if (share !== null && share < BigInt(11000)) note(`${d.term} asks for insurance of at least 110% of the price, unless you agree otherwise.`, ['contract', 'cover'])
  }

  // Dates.
  const dates: [keyof Texts, string][] = [['contractDate', 'Contract date'], ['poDate', 'Order date'], ['proformaDate', 'Proforma date'], ['proformaValid', 'Proforma valid until'], ['invoiceDate', 'Invoice date'], ['shipDate', 'Shipment date']]
  for (const [k, what] of dates) if (d[k] && !real(d[k])) err(`${what}: “${d[k]}” is not a date.`)
  if (real(d.proformaDate) && real(d.proformaValid) && d.proformaValid < d.proformaDate) err('The proforma invoice expires before its own date.', ['proforma'])
  if (real(d.contractDate) && real(d.invoiceDate) && d.invoiceDate < d.contractDate) note('The invoice is dated before the contract. Banks and customs may ask why.', ['invoice', 'contract'])

  if (d.bankAccount.trim() || d.bankName.trim()) note('Before the first payment, confirm the bank details by phone on a number you already know. Changed bank details in an email are a common fraud.', ['contract', 'proforma', 'invoice'])
  return out
}

// ── Documents ────────────────────────────────────────────────────────────────

export type Table = { title?: string; head: string[]; right: number[]; wide: number; rows: string[][]; foot?: string[] }
export type Doc = {
  id: string; title: string; notice: string; number: string
  parties: { label: string; lines: string[] }[]
  facts: [string, string][]; tables: Table[]; sums: [string, string][]
  clauses: { title: string; text: string[] }[]; sign: string[]
  /** Fields this document needs that are still empty. They show as [name] in the text. */
  missing: string[]
}

export const say = (s: string) => s.trim().replace(/[ \t]+/g, ' ')
/** A company as a document prints it. `need` marks what is still empty. */
export const partyLines = (p: Party, who: string, need: (v: string, label: string) => string): string[] => [
  need(p.name, `${who}: name`), ...need(p.address, `${who}: address`).split('\n').map(say).filter(Boolean), need(p.country, `${who}: country`),
  ...(say(p.taxId) ? [`Tax or registration no. ${say(p.taxId)}`] : []),
  ...[p.contact, p.email, p.phone].map(say).filter(Boolean),
]

export function paymentText(d: Deal, need: (v: string, label: string) => string): string {
  const days = () => need(d.payDays, 'days to pay')
  switch (d.payment) {
    case 'advance': {
      if (scaled(d.advancePct, 2) === BigInt(10000)) return `100% in advance, within ${days()} days of the proforma invoice.`
      return `${need(d.advancePct, 'advance, percent')}% in advance, within ${days()} days of the proforma invoice. The balance is paid ${d.balance}.`
    }
    case 'lc': return 'By irrevocable letter of credit payable at sight, subject to the ICC Uniform Customs and Practice for Documentary Credits (UCP 600).'
    case 'collection': return 'By documentary collection, documents against payment (D/P), subject to the ICC Uniform Rules for Collections (URC 522).'
    case 'open': return `Within ${days()} days of the invoice date.`
    default: return need(d.payText, 'payment terms')
  }
}

/** Builds one document from the shipment. Null for the ones we only explain. */
export function build(d: Deal, id: string): Doc | null {
  const e = entry(id)
  if (e.gives === 'none') return null
  const missing: string[] = []
  const gap = (label: string) => { if (!missing.includes(label)) missing.push(label); return `[${label}]` }
  const need = (v: string, label: string) => say(v) || gap(label)
  const party = (p: Party, who: string) => partyLines(p, who, need)
  const consignee = d.consigneeIsBuyer ? d.buyer : d.consignee
  const consigneeName = d.consigneeIsBuyer ? 'Buyer' : 'Consignee'
  const seller = () => ({ label: 'Seller', lines: party(d.seller, 'Seller') })
  const buyer = () => ({ label: 'Buyer', lines: party(d.buyer, 'Buyer') })
  const receiver = () => ({ label: 'Consignee', lines: party(consignee, consigneeName) })
  const both = () => (d.consigneeIsBuyer ? [seller(), buyer()] : [seller(), buyer(), receiver()])
  const maybe = (label: string, v: string): [string, string][] => (say(v) ? [[label, say(v)]] : [])
  const t = TERMS[d.term], sums = totals(d), p = packing(d)
  const cash = (v: bigint | null, label: string) => (v === null ? gap(label) : money(v, d))
  const total = () => `${cash(sums.total, 'total price')} ${d.currency}`
  const rule = () => termText(d, need(d.place, t.place.toLowerCase()))
  const mode = MODES.find(m => m[0] === d.mode)![1]
  const named = (l: Line, i: number) => need(l.name, `item ${i + 1}: description`) + (say(l.sku) ? `\nItem no. ${say(l.sku)}` : '')
  const measured = (l: Line, i: number) => `${scaled(l.qty, 3) === null ? gap(`item ${i + 1}: quantity`) : show(scaled(l.qty, 3)!, 3, 0)} ${say(l.unit)}`
  const code = (l: Line, i: number, must: boolean) => say(l.hs) || (must ? gap(`item ${i + 1}: HS code`) : '')
  const from = (l: Line, i: number, must: boolean) => say(l.origin) || (must ? gap(`item ${i + 1}: country of origin`) : '')

  /** Items with prices. `must`: HS code and origin are needed, not optional. */
  const priced = (must: boolean): Table => ({
    head: ['No.', 'Description of goods', 'HS code', 'Origin', 'Quantity', `Unit price, ${d.currency}`, `Amount, ${d.currency}`], right: [4, 5, 6], wide: 1,
    rows: d.lines.map((l, i) => {
      const price = scaled(l.price, 4)
      return [String(i + 1), named(l, i), code(l, i, must), from(l, i, must), measured(l, i), price === null ? gap(`item ${i + 1}: price`) : show(price, 4, digitsOf(d)), cash(sums.rows[i], 'total price')]
    }),
  })
  const amounts = (): [string, string][] => {
    const plain = !d.discount.trim() && !d.freight.trim() && !d.insurance.trim()
    return [
      ...(plain ? [] : [['Goods', `${cash(sums.goods, 'total price')} ${d.currency}`] as [string, string]]),
      ...(d.discount.trim() ? [['Discount', `-${cash(sums.discount, 'discount')} ${d.currency}`] as [string, string]] : []),
      ...(d.freight.trim() ? [['Freight', `${cash(sums.freight, 'freight')} ${d.currency}`] as [string, string]] : []),
      ...(d.insurance.trim() ? [['Insurance', `${cash(sums.insurance, 'insurance')} ${d.currency}`] as [string, string]] : []),
      [`Total, ${d.term} ${say(d.place)}`.trim(), total()],
    ]
  }
  const unpriced = (): Table => ({
    head: ['No.', 'Description of goods', 'HS code', 'Origin', 'Quantity'], right: [4], wide: 1,
    rows: d.lines.map((l, i) => [String(i + 1), named(l, i), code(l, i, true), from(l, i, true), measured(l, i)]),
  })
  const weights = (): [string, string][] => [
    ['Packages', p.packages === null ? gap('number of packages') : count(p.packages)],
    ...(p.pallets ? [['Pallets', count(p.pallets)] as [string, string]] : []),
    ['Net weight', `${p.net === null ? gap('net weight') : kilos(p.net)} kg`],
    [p.pallets ? 'Gross weight with pallets' : 'Gross weight', `${p.gross === null ? gap('gross weight') : kilos(p.gross)} kg`],
    [p.pallets ? 'Volume of the packages, without pallets' : 'Volume', `${p.volume === null ? gap('size of the packages') : cubic(p.volume)} m³`],
  ]
  const packed = (): Table => ({
    title: 'Packages',
    head: ['Package no.', 'Type', 'Contents', 'In each', 'Quantity', 'Net, kg', 'Gross, kg', 'Size of each, cm'], right: [3, 4, 5, 6], wide: 2,
    rows: p.rows.map((r, i) => {
      const at = `packing row ${i + 1}`, k = r.pack, inside = k.shared && i > 0
      const num = (v: bigint | null, what: string, places = 3) => (v === null ? gap(`${at}: ${what}`) : show(v, places, 0))
      return [
        r.range || gap(`${at}: packages`), inside ? 'same packages' : need(k.kind, `${at}: type`),
        (r.line ? need(r.line.name, `item ${d.lines.indexOf(r.line) + 1}: description`) : gap(`${at}: item`)) + (say(k.marks) ? `\nMarks: ${say(k.marks)}` : ''),
        num(scaled(k.each, 3), 'quantity in each'), num(r.pieces, 'quantity in each'), num(r.net, 'net weight'), inside ? '' : num(r.gross, 'gross weight'), inside ? '' : r.size || gap(`${at}: size`),
      ]
    }),
  })
  // An item that no package holds would silently vanish from the packing list.
  const isPacked = (l: Line) => d.packs.some(k => k.line === l.id)
  const allPacked = () => d.lines.forEach((l, i) => { if (!isPacked(l)) gap(`item ${i + 1}: packing`) })
  const route = (must: boolean): [string, string][] => [
    ['Transport', mode], ...maybe('Carrier or forwarder', d.carrier), ...maybe('Vessel, flight or vehicle', d.vessel),
    ...(must ? [['Place of loading', need(d.loading, 'place of loading')], ['Place of discharge or delivery', need(d.discharge, 'place of discharge')]] as [string, string][]
      : [...maybe('Place of loading', d.loading), ...maybe('Place of discharge or delivery', d.discharge)]),
    ...maybe('Shipment date', d.shipDate), ...maybe('Container no.', d.container), ...maybe('Seal no.', d.seal),
  ]
  const pay = (): [string, string] => ['Payment', paymentText(d, need)]
  const bank = (must: boolean): { title: string; text: string[] }[] => {
    const text = [
      ...(must || say(d.bankName) ? [`Bank: ${must ? need(d.bankName, 'bank name') : say(d.bankName)}`] : []),
      ...(must || say(d.bankAccount) ? [`Account or IBAN: ${must ? need(d.bankAccount, 'bank account') : say(d.bankAccount)}`] : []),
      ...(say(d.bankSwift) ? [`SWIFT/BIC: ${say(d.bankSwift)}`] : []),
    ]
    return text.length ? [{ title: 'Seller’s bank', text }] : []
  }
  const contractRef = () => maybe('Contract', [say(d.contractNo), say(d.contractDate)].filter(Boolean).join(' of '))
  const extra = () => (say(d.extra) ? [{ title: 'Remarks', text: d.extra.split('\n').map(say).filter(Boolean) }] : [])
  const make = (x: Partial<Doc> & Pick<Doc, 'title'>): Doc => ({ id, notice: '', number: '', parties: [], facts: [], tables: [], sums: [], clauses: [], sign: [], ...x, missing })
  const me = d.role === 'seller' ? d.seller : d.buyer, mine = d.role === 'seller' ? 'Seller' : 'Buyer'
  const signer = () => [`${need(me.name, `${mine}: name`)}, name, date and signature`]

  switch (id) {
    case 'contract': return make({
      title: 'Sales contract', number: need(d.contractNo, 'contract number'),
      notice: 'Starting draft. Have a lawyer check it before you sign.',
      facts: [['Date', need(d.contractDate, 'contract date')], ...maybe('Place', d.contractPlace)], parties: both(),
      tables: [{ ...priced(false), title: 'Goods' }], sums: amounts(),
      clauses: contractClauses(d, need, total, rule), sign: ['For the seller: name, position, date, signature', 'For the buyer: name, position, date, signature'],
    })
    case 'spec': return make({
      title: 'Specification', number: `to contract ${need(d.contractNo, 'contract number')}`,
      facts: [['Contract date', need(d.contractDate, 'contract date')], ['Delivery', rule()], ['Shipment date', need(d.shipDate, 'shipment date')], pay()],
      parties: both(), tables: [priced(false)], sums: amounts(),
      clauses: [{ title: 'Status', text: ['This specification is part of the contract named above. The terms of the contract apply to everything that is not agreed here.'] }, ...extra()],
      sign: ['For the seller: name, position, date, signature', 'For the buyer: name, position, date, signature'],
    })
    case 'po': return make({
      title: 'Purchase order', number: need(d.poNo, 'order number'),
      facts: [['Date', need(d.poDate, 'order date')], ...contractRef(), ['Delivery', rule()], ['Shipment date', need(d.shipDate, 'shipment date')], pay()],
      parties: both(), tables: [priced(false)], sums: amounts(), clauses: [{ title: 'Confirmation', text: ['Please confirm this order in writing.'] }, ...extra()],
      sign: ['For the buyer: name, position, date, signature'],
    })
    case 'proforma': return make({
      title: 'Proforma invoice', number: need(d.proformaNo, 'proforma number'), notice: 'Not a final invoice. Not for customs value or tax records.',
      facts: [['Date', need(d.proformaDate, 'proforma date')], ['Valid until', need(d.proformaValid, 'proforma valid until')], ...contractRef(), ...maybe('Buyer’s order', d.poNo), ['Delivery', rule()], ...maybe('Expected shipment', d.shipDate), pay()],
      parties: both(), tables: [priced(false)], sums: [...amounts(), ...(p.gross !== null && d.lines.every(isPacked) ? [['Gross weight', `${kilos(p.gross)} kg`] as [string, string]] : [])],
      clauses: [...bank(true), ...extra()], sign: ['For the seller: name, date, signature'],
    })
    case 'invoice': allPacked(); return make({
      title: 'Commercial invoice', number: need(d.invoiceNo, 'invoice number'),
      facts: [['Date', need(d.invoiceDate, 'invoice date')], ...contractRef(), ...maybe('Buyer’s order', d.poNo), ['Delivery', rule()], ...route(false), pay()],
      parties: both(), tables: [priced(true)], sums: [...amounts(), ...weights()], clauses: [...bank(true), ...extra()], sign: ['For the seller: name, date, signature'],
    })
    case 'packing': allPacked(); return make({
      title: 'Packing list', number: `to invoice ${need(d.invoiceNo, 'invoice number')}`,
      facts: [['Date', need(d.invoiceDate, 'invoice date')], ...contractRef(), ...route(false)], parties: both(), tables: [packed()], sums: weights(), sign: ['For the seller: name, date, signature'],
    })
    case 'bl': case 'swb': case 'awb': case 'cmr': case 'railnote': {
      allPacked()
      const order = id === 'bl'
      return make({
        title: 'Shipping instructions', number: `for: ${e.name}`,
        notice: 'This is not a transport document. The carrier issues it from these data.',
        parties: [{ label: 'Shipper', lines: party(d.seller, 'Seller') }, receiver(), ...(say(d.notify) ? [{ label: 'Notify party', lines: d.notify.split('\n').map(say).filter(Boolean) }] : [])],
        facts: [...route(true), ...(order ? [['Type of bill', need(d.blKind === WAYBILL ? '' : d.blKind, 'type of bill of lading')] as [string, string]] : []), ['Delivery terms', rule()], ['Freight', t.carriage === 'seller' ? 'Prepaid' : 'Collect'], ...maybe('Invoice', d.invoiceNo), ...(id === 'cmr' ? [['Takeover date', need(d.shipDate, 'shipment date')] as [string, string]] : [])],
        tables: [{ ...unpriced(), title: 'Goods' }, packed()], sums: weights(),
        clauses: [{ title: 'Instructions', text: [
          'Please send a draft for approval before you issue the document.',
          ...(id === 'cmr' ? ['List the documents handed to the carrier and any instructions for customs. Dangerous goods must be named as such.'] : []),
          ...(id === 'awb' ? ['Lithium batteries, aerosols, magnets and many liquids are dangerous goods by air. Declare them before booking.'] : []),
        ] }, ...extra()], sign: signer(),
      })
    }
    case 'exportdec': case 'importdec': {
      allPacked()
      const out = id === 'exportdec'
      return make({
        title: out ? 'Data for the export declaration' : 'Data for the import declaration', number: maybe('', d.invoiceNo).map(x => `invoice ${x[1]}`).join(''),
        notice: 'For your customs broker. This is not a declaration.',
        parties: [{ label: 'Exporter', lines: party(d.seller, 'Seller') }, { label: 'Importer', lines: party(d.buyer, 'Buyer') }],
        facts: [['Country of export', need(d.exportCountry, 'country of export')], ['Country of import', need(d.importCountry, 'country of import')], ...route(true), ['Delivery terms', rule()], ['Clearance under this rule', `by the ${out ? t.exports : t.imports}`], ['Invoice', `${need(d.invoiceNo, 'invoice number')} of ${need(d.invoiceDate, 'invoice date')}`], ...contractRef()],
        tables: [priced(true)], sums: [...amounts(), ...weights()],
        clauses: [{ title: 'For the broker', text: ['Please confirm the HS codes for the country of the declaration: only the first six digits are shared between countries.', 'Please confirm the customs value, any licences, and the documents you need.'] }, ...extra()], sign: signer(),
      })
    }
    case 'origin': allPacked(); return make({
      title: 'Data for the certificate of origin', number: maybe('', d.invoiceNo).map(x => `invoice ${x[1]}`).join(''), notice: 'For the application to the chamber of commerce. This is not a certificate.',
      parties: [{ label: 'Exporter', lines: party(d.seller, 'Seller') }, receiver()],
      facts: [['Country of import', need(d.importCountry, 'country of import')], ...route(false), ['Invoice', `${need(d.invoiceNo, 'invoice number')} of ${need(d.invoiceDate, 'invoice date')}`]],
      tables: [unpriced(), packed()], sums: weights(),
      clauses: [{ title: 'To attach', text: ['Proof of origin for every item, for example the manufacturer’s declaration.', 'If a trade agreement applies, ask which form it needs: an ordinary certificate does not lower the duty.'] }], sign: signer(),
    })
    case 'papers': return make({
      title: 'Request for product documents', notice: 'A request. Which documents the law asks for depends on the product and on the country of import.',
      parties: both(), facts: [['Country of import', need(d.importCountry, 'country of import')], ...maybe('Invoice', d.invoiceNo)], tables: [unpriced()],
      clauses: [{ title: 'Please send copies of', text: d.papers.length ? d.papers : [gap('documents to request')] }, { title: 'Before you send them', text: ['Check that the product name, model and manufacturer in each document match the invoice, and that the document is still valid.'] }], sign: signer(),
    })
    case 'cover': {
      allPacked()
      const share = scaled(d.insuredPct, 2)
      const insured = sums.total === null || share === null ? null : half(sums.total * share, BigInt(10000))
      return make({
        title: 'Request for cargo insurance', notice: 'For the insurer or broker. This is not a policy, and the goods are not insured by it.',
        parties: [{ label: 'Asks for cover', lines: party(me, mine) }, { label: 'Insured in favour of', lines: party(t.insures ? d.buyer : me, t.insures ? 'Buyer' : mine) }],
        facts: [...route(true), ['Delivery terms', rule()], ['Price of the goods as invoiced', total()], ['Insured share', `${need(d.insuredPct, 'insured share, percent')}%`], ['Amount to insure', `${cash(insured, 'total price')} ${d.currency}`], ['Cover', say(d.risks) || (t.insures ? `Institute Cargo Clauses (${t.insures})` : gap('risks to cover'))]],
        tables: [unpriced(), packed()], sums: weights(), clauses: extra(), sign: signer(),
      })
    }
    case 'inspection': allPacked(); return make({
      title: 'Request for pre-shipment inspection', notice: 'For the inspection company. This is not an inspection report.',
      parties: [{ label: 'Asks for the inspection', lines: party(me, mine) }, { label: 'Goods held by', lines: party(d.seller, 'Seller') }],
      facts: [...maybe('Inspection company', d.inspector), ...contractRef(), ['Goods ready by', need(d.shipDate, 'shipment date')], ['Place of loading', need(d.loading, 'place of loading')]],
      tables: [unpriced(), packed()], sums: weights(), clauses: [{ title: 'Please check', text: need(d.inspectScope, 'what to inspect').split('\n').map(say).filter(Boolean) }], sign: signer(),
    })
    case 'lc': return make({
      title: 'Data for the letter of credit', notice: 'For the buyer’s application to the bank. This is not a letter of credit.',
      parties: [{ label: 'Applicant', lines: party(d.buyer, 'Buyer') }, { label: 'Beneficiary', lines: party(d.seller, 'Seller') }],
      facts: [['Amount', total()], ['Payable', 'At sight, unless you agree otherwise'], ...contractRef(), ['Delivery terms', rule()], ...route(true), ['Latest shipment', need(d.shipDate, 'shipment date')]],
      tables: [{ head: ['No.', 'Description of goods', 'Quantity'], right: [2], wide: 1, rows: d.lines.map((l, i) => [String(i + 1), named(l, i), measured(l, i)]) }],
      clauses: [...bank(true), { title: 'Before the bank issues it', text: ['Agree the draft with the other side: every document it lists must be one the seller can really get.', 'Use the same goods description as in the contract and the invoice.', 'Leave enough days between shipment and expiry to collect and present the documents.'] }], sign: ['For the buyer: name, date, signature'],
    })
  }
  return null
}

function contractClauses(d: Deal, need: (v: string, label: string) => string, total: () => string, rule: () => string): { title: string; text: string[] }[] {
  const t = TERMS[d.term], list: { title: string; text: string[] }[] = []
  const add = (title: string, ...text: string[]) => list.push({ title: `${list.length + 1}. ${title}`, text })
  add('Subject', 'The seller sells and the buyer buys the goods listed above. A signed specification may add further deliveries on the terms of this contract.')
  add('Price', `The total price is ${total()}. It is based on the delivery terms in clause 3.`)
  add('Delivery', `The goods are delivered ${rule()}.`, `The goods are shipped by ${need(d.shipDate, 'shipment date')}.`,
    ...(t.seaOnly && t.carriage === 'seller' && say(d.loading) ? [`The port of loading is ${say(d.loading)}.`] : []), 'The risk passes to the buyer as this Incoterms rule says.')
  add('Payment', paymentText(d, need), `Bank of the seller: ${need(d.bankName, 'bank name')}, account ${need(d.bankAccount, 'bank account')}${d.bankSwift.trim() ? `, SWIFT/BIC ${say(d.bankSwift)}` : ''}.`,
    'New bank details are valid only after the buyer has confirmed them by calling a contact it already knows.')
  add('Packing and marking', 'The seller packs the goods so that they withstand normal carriage by the agreed transport. The marks on the packages match the packing list.')
  add('Documents', 'The seller provides the commercial invoice, the packing list and the other documents that the delivery terms and the payment terms call for.',
    'The seller sends drafts first. The final documents are issued after the buyer has agreed to the drafts.')
  add('Inspection and claims', `The buyer inspects the goods on arrival and reports visible defects and missing goods in writing within ${need(d.claimDays, 'days to claim')} days, with evidence. Hidden defects are reported promptly after they are found.`,
    'If the claim is justified, the seller repairs or replaces the goods, or lowers the price, as the parties agree.')
  add('Title', 'Title to the goods passes to the buyer when the full price has been paid.')
  if (d.penaltyPct.trim()) add('Late delivery', `For each full week of delay caused by the seller, the seller pays ${say(d.penaltyPct)}% of the price of the late goods, up to ${need(d.penaltyCap, 'late delivery, highest percent')}%.`)
  if (t.insures) add('Insurance', `The seller insures the goods in favour of the buyer for ${need(d.insuredPct, 'insured share, percent')}% of the price. Cover: ${say(d.risks) || `Institute Cargo Clauses (${t.insures})`}.`)
  add('Force majeure', 'A party is not liable for a failure caused by an event beyond its control that it could not reasonably foresee or avoid. It tells the other party without delay.', 'If the event lasts longer than 90 days, either party may end the contract for the goods not yet delivered.')
  add('Sanctions and export control', 'Each party confirms that it is not subject to sanctions that forbid this sale. A party may suspend performance if sanctions or export control rules forbid it.', 'The buyer does not resell or send the goods to persons or places to which those rules forbid delivery.')
  add('Law', `This contract is governed by the law of ${need(d.law, 'governing law')}.`,
    d.cisg === 'applies' ? 'The United Nations Convention on Contracts for the International Sale of Goods (CISG) applies.' : d.cisg === 'excluded' ? 'The United Nations Convention on Contracts for the International Sale of Goods (CISG) does not apply.' : need('', 'whether the CISG applies'))
  add('Disputes', `The parties first try to settle a dispute by negotiation. If they cannot, it is decided by ${need(d.forum, 'court or arbitration')}.`)
  add('Final terms', 'Changes are valid only in writing and signed by both parties. If one term is invalid, the others stay in force.', 'The contract is signed in two originals, one for each party.')
  if (say(d.extra)) add('Other terms', ...d.extra.split('\n').map(say).filter(Boolean))
  return list
}

/** A short code for the exact content of a draft, so a later change can be noticed. */
export function fingerprint(doc: unknown): string {
  let a = 0xdeadbeef, b = 0x41c6ce57
  for (const ch of JSON.stringify(doc)) {
    const c = ch.codePointAt(0)!
    a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677)
  }
  a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909)
  b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909)
  return ((b >>> 0).toString(36) + (a >>> 0).toString(36))
}

export type State = { doc: Doc; errors: string[]; agreed: 'no' | 'yes' | 'changed'; theirs: boolean; final: boolean }
/** Whether the final version may be made: nothing empty, nothing contradictory, draft agreed, and ours to issue. */
export function stateOf(d: Deal, id: string, list = problems(d)): State | null {
  const doc = build(d, id)
  if (!doc) return null
  const errors = list.filter(p => p.level === 'error' && p.docs.includes(id)).map(p => p.text)
  const was = Object.hasOwn(d.agreed, id) ? d.agreed[id] : ''
  const agreed = !was ? 'no' : was === fingerprint(doc) ? 'yes' : 'changed'
  const other = theirs(entry(id), d)
  return { doc, errors, agreed, theirs: other, final: !other && agreed === 'yes' && !errors.length && !doc.missing.length }
}

// ── Checking somebody else's draft ───────────────────────────────────────────

export type Compared = { label: string; ours: string; theirs: string; result: 'same' | 'case' | 'differs' | 'unread' | 'nothing' }
/** Compares what the other document says with the shipment. Rows the seller left empty are skipped. */
export function compare(d: Deal): Compared[] {
  const r = d.received, p = packing(d), s = totals(d), out: Compared[] = []
  const flat = (v: string) => v.trim().replace(/\s+/g, ' ')
  const text = (label: string, ours: string, theirsText: string) => {
    if (!flat(theirsText)) return
    const a = flat(ours), b = flat(theirsText)
    out.push({ label, ours: a, theirs: b, result: !a ? 'nothing' : a === b ? 'same' : a.toLowerCase() === b.toLowerCase() ? 'case' : 'differs' })
  }
  const num = (label: string, ours: bigint | null, theirsText: string, places: number, print: (v: bigint) => string) => {
    if (!theirsText.trim()) return
    const b = scaled(theirsText, places)
    out.push({ label, ours: ours === null ? '' : print(ours), theirs: theirsText.trim(), result: ours === null ? 'nothing' : b === null ? 'unread' : a(ours, b) })
  }
  const a = (x: bigint, y: bigint) => (x === y ? 'same' as const : 'differs' as const)
  text('Consignee', (d.consigneeIsBuyer ? d.buyer : d.consignee).name, r.consignee)
  text('Goods description', d.lines.map(l => flat(l.name)).filter(Boolean).join('; '), r.description.split('\n').map(flat).filter(Boolean).join('; '))
  if (r.hs.trim()) {
    const set = (v: string[]) => [...new Set(v.map(hsDigits).filter(Boolean))].sort()
    const ours = set(d.lines.map(l => l.hs)), got = set(r.hs.split(/[,;\n]/))
    out.push({ label: 'HS codes', ours: ours.join(', '), theirs: got.join(', '), result: !ours.length ? 'nothing' : ours.join() === got.join() ? 'same' : 'differs' })
  }
  num('Packages', p.packages, r.packages, 0, count)
  num('Gross weight, kg', p.gross, r.gross, 3, kilos)
  num('Net weight, kg', p.net, r.net, 3, kilos)
  num('Volume, m³', p.volume === null ? null : half(p.volume, pow(6)), r.volume, 3, v => show(v, 3, 3))
  num('Total amount', s.total, r.amount, digitsOf(d), v => money(v, d))
  text('Currency', d.currency, r.currency.toUpperCase())
  text('Invoice no.', d.invoiceNo, r.invoiceNo)
  text('Container no.', d.container.replace(/[\s-]/g, ''), r.container.replace(/[\s-]/g, ''))
  return out
}

// ── Reading a saved shipment ─────────────────────────────────────────────────

/** Turns saved data into a shipment, taking only what we know. Null when it is something else. */
export function readDeal(raw: unknown): Deal | null {
  if (!isRecord(raw) || !isRecord(raw.seller) || !isRecord(raw.buyer) || !Array.isArray(raw.lines) || !Array.isArray(raw.packs)) return null
  const base = blankDeal()
  const str = (v: unknown, or = '') => (typeof v === 'string' ? v.slice(0, LIMITS.text) : or)
  const texts = <T extends Record<string, unknown>>(blank: T, v: unknown): T => {
    const src = isRecord(v) ? v : {}
    return Object.fromEntries(Object.entries(blank).map(([k, x]) => [k, typeof x === 'boolean' ? src[k] === true : str(src[k])])) as T
  }
  const pick = <T extends string>(v: unknown, from: readonly T[], or: T): T => (from.includes(v as T) ? v as T : or)
  // Rows get new ids, so a file with repeated ones cannot tie two rows together.
  const ids = new Map<string, string>()
  const lines = raw.lines.slice(0, LIMITS.lines).map(v => {
    const l = texts(blankLine(), v), id = newId()
    if (!ids.has(l.id)) ids.set(l.id, id)
    return { ...l, id }
  })
  const packs = raw.packs.slice(0, LIMITS.packs).map(v => { const p = texts(blankPack(), v); return { ...p, id: newId(), line: ids.get(p.line) ?? '' } })
  return {
    ...base, ...(Object.fromEntries(TEXTS.map(k => [k, str(raw[k])])) as Texts),
    role: pick(raw.role, ['seller', 'buyer'], base.role), mode: pick(raw.mode, MODES.map(m => m[0]), base.mode), term: pick(raw.term, Object.keys(TERMS), base.term),
    currency: pick(raw.currency, Object.keys(CURRENCIES), base.currency), payment: pick(raw.payment, PAYMENTS.map(x => x[0]), base.payment),
    balance: pick(raw.balance, [...BALANCES], base.balance), cisg: pick(raw.cisg, CISG.map(x => x[0]), ''),
    seller: texts(blankParty(), raw.seller), buyer: texts(blankParty(), raw.buyer), consignee: texts(blankParty(), raw.consignee), consigneeIsBuyer: raw.consigneeIsBuyer !== false,
    lines: lines.length ? lines : base.lines, packs: lines.length ? packs : base.packs,
    papers: PRODUCT_PAPERS.filter(x => Array.isArray(raw.papers) && raw.papers.includes(x)),
    received: texts(blankReceived(), raw.received),
    agreed: Object.fromEntries(DOCS.flatMap(x => (isRecord(raw.agreed) && Object.hasOwn(raw.agreed, x.id) && typeof raw.agreed[x.id] === 'string' ? [[x.id, (raw.agreed[x.id] as string).slice(0, 40)]] : []))),
    steps: isRecord(raw.steps) ? Object.fromEntries(Object.entries(raw.steps).flatMap(([k, v]) => (/^[a-z]{1,20}$/.test(k) && typeof v === 'string' ? [[k, v.slice(0, 40)]] : [])).slice(0, 20)) : {},
  }
}
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

// ── Projects ─────────────────────────────────────────────────────────────────

export type Project = { id: string; name: string }
/** `project` is empty for a shipment that is in no project. */
export type Shipment = { id: string; project: string; deal: Deal }
/** Everything on the screen. There is always at least one shipment, and `current` is one of them. */
export type Book = { projects: Project[]; shipments: Shipment[]; containers: Container[]; current: string }

export const BOOK = { projects: 50, shipments: 100, containers: 50, name: 80 }
const blankShipment = (project = ''): Shipment => ({ id: newId(), project, deal: blankDeal() })
export function blankBook(): Book {
  const s = blankShipment()
  return { projects: [], shipments: [s], containers: [], current: s.id }
}
export const shipmentOf = (b: Book) => b.shipments.find(s => s.id === b.current) ?? b.shipments[0]
/** A short name for a shipment: its number, or else its first goods, and the other company. */
export function shipmentName(d: Deal): string {
  const flatten = (s: string) => s.trim().replace(/\s+/g, ' ')
  const what = [d.invoiceNo, d.contractNo, d.poNo, d.proformaNo, d.lines[0]?.name ?? ''].map(flatten).find(Boolean)
  const who = flatten((d.role === 'seller' ? d.buyer : d.seller).name)
  return [what, who].filter(Boolean).join(', ') || 'Shipment without a number'
}
const tidy = (name: string) => name.trim().replace(/\s+/g, ' ').slice(0, BOOK.name)
/** Why a project cannot have this name, or '' when it can. `self` is the project being renamed. */
export function nameProblem(b: Book, name: string, self = ''): string {
  if (!tidy(name)) return 'Type a name for the project.'
  if (b.projects.some(p => p.id !== self && p.name.toLowerCase() === tidy(name).toLowerCase())) return 'You already have a project with this name.'
  return !self && b.projects.length >= BOOK.projects ? `There is room for ${BOOK.projects} projects.` : ''
}
export const addProject = (b: Book, name: string): Book => (nameProblem(b, name) ? b : { ...b, projects: [...b.projects, { id: newId(), name: tidy(name) }] })
export const renameProject = (b: Book, id: string, name: string): Book =>
  (nameProblem(b, name, id) ? b : { ...b, projects: b.projects.map(p => (p.id === id ? { ...p, name: tidy(name) } : p)) })
/** The project goes, its shipments stay without a project. */
export const removeProject = (b: Book, id: string): Book =>
  ({ ...b, projects: b.projects.filter(p => p.id !== id), shipments: b.shipments.map(s => (s.project === id ? { ...s, project: '' } : s)) })
export function addShipment(b: Book, project = ''): Book {
  if (b.shipments.length >= BOOK.shipments) return b
  const s = blankShipment(project)
  return { ...b, shipments: [...b.shipments, s], current: s.id }
}
export const moveShipment = (b: Book, id: string, project: string): Book => ({ ...b, shipments: b.shipments.map(s => (s.id === id ? { ...s, project } : s)) })
export const editShipment = (b: Book, id: string, f: (d: Deal) => Deal): Book => ({ ...b, shipments: b.shipments.map(s => (s.id === id ? { ...s, deal: f(s.deal) } : s)) })
export function removeShipment(b: Book, id: string): Book {
  const shipments = b.shipments.filter(s => s.id !== id)
  if (!shipments.length) shipments.push(blankShipment())
  return { ...b, shipments, containers: without(b.containers, id), current: shipments.some(s => s.id === b.current) ? b.current : shipments[0].id }
}

// ── Shared containers ────────────────────────────────────────────────────────
// Only what is stored. The checks and the documents are in consolidation.ts.

export const BOX_SIZES = [['20', '20-foot standard'], ['40', '40-foot standard'], ['40HC', '40-foot high cube'], ['other', 'Another kind']] as const
export type BoxSize = (typeof BOX_SIZES)[number][0]
export const FREIGHT = [['', 'Not decided yet'], ['Prepaid', 'Prepaid, at the place of departure'], ['Collect', 'Collect, at destination']] as const
const BOX_TEXTS = ['label', 'container', 'seal', 'booking', 'masterNo', 'carrier', 'vessel', 'loading', 'discharge', 'shipDate', 'cutoff', 'stuffing', 'tare', 'maxGross', 'dunnage', 'weighed', 'remarks', 'cost', 'costOther'] as const
/** How shared costs are split. Sea freight for part of a container is usually charged by the first one. */
export const SPLITS = [['wm', 'Volume or weight, whichever is more (1 m³ counts as 1,000 kg)'], ['volume', 'Volume only'], ['weight', 'Gross weight only']] as const
/** A shipment in a container: its house bill number, and whether it holds dangerous goods. */
export type Item = { shipment: string; house: string; danger: boolean }
export type Container = Record<(typeof BOX_TEXTS)[number], string> & {
  id: string; size: BoxSize; freight: string
  /** The seller's own sums (`cost`, `costOther`): shown on the screen only, in no document. */
  currency: string; split: (typeof SPLITS)[number][0]
  /** How the verified gross mass is found: the packed container is weighed, or its parts are added up. */
  method: 'sum' | 'scale'
  /** The shipper and the receiver on the carrier's own (master) bill. */
  shipper: Party; agent: Party
  /** In loading order. A shipment is in one container at most. */
  items: Item[]
  agreed: Record<string, string>
}
export const blankContainer = (): Container => ({
  ...(Object.fromEntries(BOX_TEXTS.map(k => [k, ''])) as Record<(typeof BOX_TEXTS)[number], string>),
  id: newId(), size: '40HC', freight: '', currency: 'USD', split: 'wm', method: 'sum', shipper: blankParty(), agent: blankParty(), items: [], agreed: {},
})
/** The same list when the shipment is in none of them, so that nothing counts as an edit. */
const without = (list: Container[], shipment: string): Container[] =>
  (list.some(c => c.items.some(i => i.shipment === shipment)) ? list.map(c => ({ ...c, items: c.items.filter(i => i.shipment !== shipment) })) : list)
export const addContainer = (b: Book, c = blankContainer()): Book => (b.containers.length >= BOOK.containers ? b : { ...b, containers: [...b.containers, c] })
export const editContainer = (b: Book, id: string, f: (c: Container) => Container): Book => ({ ...b, containers: b.containers.map(c => (c.id === id ? f(c) : c)) })
/** The container goes, its shipments stay. */
export const removeContainer = (b: Book, id: string): Book => ({ ...b, containers: b.containers.filter(c => c.id !== id) })
/** Puts a shipment last in a container and takes it out of any other, with its house bill and dangerous goods mark. */
export function putIn(b: Book, id: string, shipment: string): Book {
  if (!b.shipments.some(s => s.id === shipment) || !b.containers.some(c => c.id === id)) return b
  const item = b.containers.flatMap(c => c.items).find(i => i.shipment === shipment) ?? { shipment, house: '', danger: false }
  return editContainer({ ...b, containers: without(b.containers, shipment) }, id, c => ({ ...c, items: [...c.items, item] }))
}
export const takeOut = (b: Book, shipment: string): Book => ({ ...b, containers: without(b.containers, shipment) })
/** Moves a shipment one place earlier (-1) or later (1) in the loading order. */
export function moveItem(c: Container, at: number, by: -1 | 1): Container {
  const items = [...c.items], to = at + by
  if (!items[at] || !items[to]) return c
  ;[items[at], items[to]] = [items[to], items[at]]
  return { ...c, items }
}
/** Reads saved containers. `ids` leads from the saved shipment ids to the present ones; a shipment that is
 *  gone, or already in an earlier container, is left out. Null when a part is something else. */
function readContainers(raw: unknown, ids: Map<string, string>): Container[] | null {
  if (raw === undefined) return [] // saved before there were containers
  if (!Array.isArray(raw)) return null
  const out: Container[] = [], used = new Set<string>()
  const str = (v: unknown) => (typeof v === 'string' ? v : '')
  const party = (v: unknown) => Object.fromEntries(Object.keys(blankParty()).map(k => [k, isRecord(v) ? str(v[k]) : ''])) as Party
  for (const c of raw) {
    if (!isRecord(c) || !Array.isArray(c.items)) return null
    const items = c.items.flatMap((i): Item[] => {
      const shipment = isRecord(i) ? ids.get(str(i.shipment)) : undefined
      if (!isRecord(i) || !shipment || used.has(shipment)) return []
      used.add(shipment)
      return [{ shipment, house: str(i.house), danger: i.danger === true }]
    })
    out.push({
      ...blankContainer(), ...(Object.fromEntries(BOX_TEXTS.map(k => [k, str(c[k])])) as Record<(typeof BOX_TEXTS)[number], string>),
      id: typeof c.id === 'string' && /^[a-z0-9]{1,40}$/.test(c.id) && !out.some(x => x.id === c.id) ? c.id : newId(),
      size: BOX_SIZES.find(x => x[0] === c.size)?.[0] ?? 'other', freight: FREIGHT.find(x => x[0] === c.freight)?.[0] ?? '', method: c.method === 'scale' ? 'scale' : 'sum',
      currency: typeof c.currency === 'string' && Object.hasOwn(CURRENCIES, c.currency) ? c.currency : 'USD', split: SPLITS.find(x => x[0] === c.split)?.[0] ?? 'wm',
      shipper: party(c.shipper), agent: party(c.agent), items,
      agreed: isRecord(c.agreed) ? Object.fromEntries(Object.entries(c.agreed).flatMap(([k, v]) => (/^[a-z]{1,20}$/.test(k) && typeof v === 'string' ? [[k, v.slice(0, 40)]] : [])).slice(0, 20)) : {},
    })
  }
  return out
}

/** The documents that belong to a shipment, with the state of each. */
export function documentsOf(d: Deal): { entry: Entry; state: State }[] {
  const list = problems(d)
  return DOCS.flatMap(entry => { const state = wanted(entry, d) ? stateOf(d, entry.id, list) : null; return state ? [{ entry, state }] : [] })
}

export type Advice = {
  /** What to do next: fill in a first field, resolve contradictions, fill gaps, agree the drafts, or nothing. */
  step: 'start' | 'correct' | 'fill' | 'agree' | 'done'
  ready: number; documents: number; errors: string[]; notes: string[]
  /** Empty fields with the number of documents that wait for each, the most needed first. */
  missing: [string, number][]
  /** Complete documents whose draft still has to be agreed. */
  agree: string[]
}
/** What the Help Assistant says about a shipment: the screen's own checks in the order to act on them.
 *  A document the other side issues is only ever a draft here, so it never holds a shipment back. */
export function adviceOf(d: Deal): Advice {
  const plain = (x: Deal) => JSON.stringify(x, (k, v) => (k === 'id' || k === 'line' ? undefined : v))
  const docs = documentsOf(d), ours = docs.filter(x => !x.state.theirs), list = problems(d), gaps = new Map<string, number>()
  for (const x of ours) for (const m of new Set(x.state.doc.missing)) gaps.set(m, (gaps.get(m) ?? 0) + 1)
  const errors = list.filter(p => p.level === 'error').map(p => p.text)
  const agree = ours.filter(x => !x.state.final && !x.state.errors.length && !x.state.doc.missing.length).map(x => x.entry.name)
  return {
    step: plain(d) === plain(blankDeal()) ? 'start' : errors.length ? 'correct' : gaps.size ? 'fill' : agree.length ? 'agree' : 'done',
    ready: docs.filter(x => x.state.final).length, documents: docs.length,
    errors, notes: list.filter(p => p.level === 'note').map(p => p.text),
    missing: [...gaps].sort((a, b) => b[1] - a[1]), agree,
  }
}

/** The limit a file goes over, in words, or ''. Reading it would cut something off. */
export function overLimit(raw: unknown): string {
  if (!isRecord(raw) || !Array.isArray(raw.projects) || !Array.isArray(raw.shipments)) return ''
  const long = (v: unknown, depth: number): boolean => typeof v === 'string' ? v.length > LIMITS.text : depth > 0 && typeof v === 'object' && v !== null && Object.values(v).some(x => long(x, depth - 1))
  const over = (k: 'lines' | 'packs') => (raw.shipments as unknown[]).some(s => isRecord(s) && isRecord(s.deal) && Array.isArray(s.deal[k]) && s.deal[k].length > LIMITS[k])
  if (raw.shipments.length > BOOK.shipments) return `more than ${BOOK.shipments} shipments`
  if (raw.projects.length > BOOK.projects) return `more than ${BOOK.projects} projects`
  if (raw.projects.some(p => isRecord(p) && typeof p.name === 'string' && p.name.trim().replace(/\s+/g, ' ').length > BOOK.name)) return `a project name longer than ${BOOK.name} characters`
  if (over('lines')) return `a shipment with more than ${LIMITS.lines} items`
  if (over('packs')) return `a shipment with more than ${LIMITS.packs} packing rows`
  if (Array.isArray(raw.containers)) {
    if (raw.containers.length > BOOK.containers) return `more than ${BOOK.containers} containers`
    if (raw.containers.some(c => long(c, 3))) return `a text longer than ${LIMITS.text} characters`
  }
  // deal → rows → row → field
  return raw.shipments.some(s => isRecord(s) && long(s.deal, 3)) ? `a text longer than ${LIMITS.text} characters` : ''
}

/** Turns saved data into projects and shipments. A shipment keeps its id, so a link to it still works after
 *  the book is loaded again; a missing or repeated id is replaced. Null when any part is something else:
 *  a file is opened whole or not at all, so nothing in it is lost without a word. */
export function readBook(raw: unknown): Book | null {
  if (!isRecord(raw) || !Array.isArray(raw.projects) || !Array.isArray(raw.shipments)) return null
  if (!raw.shipments.length || overLimit(raw)) return null
  const ids = new Map<string, string>(), kept = new Map<string, string>(), projects: Project[] = []
  for (const p of raw.projects) {
    if (!isRecord(p) || typeof p.id !== 'string' || typeof p.name !== 'string' || !tidy(p.name)) return null
    const same = projects.find(x => x.name.toLowerCase() === tidy(p.name as string).toLowerCase())
    const mine = same ?? { id: newId(), name: tidy(p.name) }
    if (!same) projects.push(mine)
    ids.set(p.id, mine.id)
  }
  const shipments: Shipment[] = []
  let current = ''
  for (const s of raw.shipments) {
    const deal = isRecord(s) ? readDeal(s.deal) : null
    if (!isRecord(s) || !deal) return null
    const id = typeof s.id === 'string' && /^[a-z0-9]{1,40}$/.test(s.id) && !shipments.some(x => x.id === s.id) ? s.id : newId()
    if (s.id === raw.current) current = id
    if (typeof s.id === 'string' && !kept.has(s.id)) kept.set(s.id, id)
    shipments.push({ id, project: typeof s.project === 'string' ? ids.get(s.project) ?? '' : '', deal })
  }
  const containers = readContainers(raw.containers, kept)
  return containers && { projects, shipments, containers, current: current || shipments[0].id }
}
const untouched = (d: Deal) => {
  const plain = (x: Deal) => JSON.stringify({ ...x, lines: x.lines.map(l => ({ ...l, id: '' })), packs: x.packs.map(p => ({ ...p, id: '', line: '' })) })
  return plain(d) === plain(blankDeal())
}
/** Adds an opened file to what is on the screen. Projects with the same name become one. Null when it does not fit. */
export function joinBooks(b: Book, more: Book): Book | null {
  const kept = b.shipments.filter(s => s.project || b.containers.some(c => c.items.some(i => i.shipment === s.id)) || !untouched(s.deal))
  const projects = [...b.projects], ids = new Map<string, string>()
  for (const p of more.projects) {
    const same = projects.find(x => x.name.toLowerCase() === p.name.toLowerCase())
    if (!same) projects.push(p)
    ids.set(p.id, (same ?? p).id)
  }
  if (projects.length > BOOK.projects || kept.length + more.shipments.length > BOOK.shipments || b.containers.length + more.containers.length > BOOK.containers) return null
  // The same file may be opened twice, so what is added gets new ids.
  const added = more.shipments.map(s => ({ ...s, id: newId(), project: ids.get(s.project) ?? '' }))
  const now = new Map(more.shipments.map((s, i) => [s.id, added[i].id]))
  const containers = [...b.containers, ...more.containers.map(c => ({ ...c, id: newId(), items: c.items.map(i => ({ ...i, shipment: now.get(i.shipment)! })) }))]
  return { projects, shipments: [...kept, ...added], containers, current: added[Math.max(0, more.shipments.findIndex(s => s.id === more.current))].id }
}
