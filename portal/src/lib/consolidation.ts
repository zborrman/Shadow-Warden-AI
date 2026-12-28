// Several shipments in one container: what does not fit together, and the documents for the warehouse, the
// forwarder and the carrier. Weights, packages and goods come from the shipments and are never typed again,
// and no price is ever passed on. Pure: nothing is sent or stored here. Sources: docs/cargo-documents-plan.md, point 12.
import {
  BOX_SIZES, CURRENCIES, count, cubic, fingerprint, kilos, packing, partyLines, problems, real, say, scaled, shipmentName, show,
  type Book, type BoxSize, type Container, type Deal, type Doc, type Item, type Problem, type State, type Table,
} from './cargoDocs'
import { containerFits } from './dealRisk'

/** Examples from one carrier's fleet (Hapag-Lloyd, read 2026-12-27). Containers differ, so the door plate decides.
 *  Volume in dm³, weights in grams, the door and the inside length in mm. */
export const BOXES: Partial<Record<BoxSize, { volume: number; tare: number; maxGross: number; door: [number, number]; length: number }>> = {
  '20': { volume: 33200, tare: 2350000, maxGross: 30480000, door: [2340, 2292], length: 5900 },
  '40': { volume: 67700, tare: 3750000, maxGross: 32500000, door: [2340, 2292], length: 12032 },
  '40HC': { volume: 76300, tare: 3900000, maxGross: 32500000, door: [2340, 2597], length: 12032 },
}
const ZERO = BigInt(0), MM3 = BigInt(1000000) // cubic millimetres in a dm³

export type Load = { item: Item; deal: Deal; packed: ReturnType<typeof packing>; ref: string }
export function loads(c: Container, b: Book): Load[] {
  const used = new Set<string>()
  return c.items.flatMap((item, i) => {
    const deal = b.shipments.find(s => s.id === item.shipment)?.deal
    if (!deal) return []
    // Two suppliers may use the same invoice number, and the papers must still tell their goods apart.
    const own = [deal.invoiceNo, deal.contractNo, deal.poNo, deal.proformaNo].map(say).find(Boolean) ?? `Shipment ${i + 1}`
    let ref = own
    for (let n = 2; used.has(ref); n++) ref = `${own} (${n})`
    used.add(ref)
    return [{ item, deal, packed: packing(deal), ref }]
  })
}
/** Items that no package holds, counted from 1. Their weight and volume are in no sum. */
const unpacked = (d: Deal) => d.lines.flatMap((x, i) => (d.packs.some(k => k.line === x.id) ? [] : [i + 1]))
/** The contents added up, and the mass of the packed container. A sum is null while a number it needs is missing. */
export function sums(c: Container, list: Load[]) {
  const add = (get: (l: Load) => bigint | null) => (list.length && list.every(l => get(l) !== null) ? list.reduce((a, l) => a + get(l)!, ZERO) : null)
  const gross = add(l => l.packed.gross), dunnage = scaled(c.dunnage, 3), tare = scaled(c.tare, 3), weighed = scaled(c.weighed, 3)
  const added = gross === null || dunnage === null || tare === null ? null : gross + dunnage + tare
  return { packages: add(l => l.packed.packages), net: add(l => l.packed.net), gross, volume: add(l => l.packed.volume), dunnage, tare, weighed, added, vgm: c.method === 'scale' ? weighed : added }
}
export type Share = { load: Load; units: string; percent: string; amount: string }
export type Split = { shares: Share[]; total: string; problem: string }
/** The shared costs divided between the shipments. For the seller's eyes only: no document calls this.
 *  Whole minor units, and the parts always add up to the total: what rounding leaves goes to the largest remainders. */
export function splitCosts(c: Container, list: Load[]): Split {
  const no = (problem: string): Split => ({ shares: [], total: '', problem }), digits = CURRENCIES[c.currency] ?? 2
  const sum = (v: string) => (v.trim() ? scaled(v, digits) : ZERO), freight = sum(c.cost), other = sum(c.costOther)
  if (!list.length) return no('Add a shipment first.')
  if (freight === null || other === null) return no(`We cannot read the costs. Use a point for decimals${digits ? `, up to ${digits} of them,` : ''} and no spaces or commas.`)
  const total = freight + other
  if (total === ZERO) return no('Type the costs to see the shares.')
  const lacks = list.filter(l => (c.split !== 'weight' && l.packed.volume === null) || (c.split !== 'volume' && l.packed.gross === null) || unpacked(l.deal).length).map(l => l.ref)
  if (lacks.length) return no(`Fill in the packages, sizes and weights first: ${lacks.join(', ')}.`)
  // In mm³ or grams. By volume or weight, a gram counts as 1,000 mm³: that makes 1,000 kg one cubic metre.
  const units = list.map(l => {
    if (c.split === 'weight') return l.packed.gross!
    const volume = l.packed.volume!, heavy = c.split === 'wm' ? l.packed.gross! * BigInt(1000) : ZERO
    return heavy > volume ? heavy : volume
  })
  const all = units.reduce((a, u) => a + u, ZERO)
  if (all === ZERO) return no('The shipments have no volume or weight to split by.')
  const parts = (whole: bigint) => {
    const got = units.map(u => whole * u / all), left = Number(whole - got.reduce((a, g) => a + g, ZERO))
    const order = units.map((u, i) => [whole * u % all, i] as const).sort((a, b) => (a[0] === b[0] ? a[1] - b[1] : a[0] > b[0] ? -1 : 1))
    for (const [, i] of order.slice(0, left)) got[i] += BigInt(1)
    return got
  }
  const amounts = parts(total), percents = parts(BigInt(10000))
  return { problem: '', total: show(total, digits, digits), shares: list.map((load, i) => ({
    load, units: c.split === 'weight' ? `${kilos(units[i])} kg` : `${cubic(units[i])} m³`, percent: `${show(percents[i], 2, 2)}%`, amount: show(amounts[i], digits, digits),
  })) }
}
export const boxName = (c: Container) => say(c.label) || say(c.container) || say(c.booking) || 'Container without a name'
const receiver = (d: Deal) => (d.consigneeIsBuyer ? d.buyer : d.consignee)

const bare = (s: string) => s.replace(/[^0-9a-z]/gi, '').toUpperCase()
const plain = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
/** What the container and each of its shipments must say alike. */
const ALIKE = [['container', 'container number', bare], ['seal', 'seal number', bare], ['vessel', 'vessel', plain]] as const
/** Writes the container's number, seal and vessel into its shipments, and the rest of the voyage where it is empty. */
export function copyToShipments(b: Book, id: string): Book {
  const c = b.containers.find(x => x.id === id)
  if (!c) return b
  const inside = new Set(c.items.map(i => i.shipment))
  return { ...b, shipments: b.shipments.map(s => {
    if (!inside.has(s.id)) return s
    const deal = { ...s.deal }
    for (const [k] of ALIKE) if (c[k].trim()) deal[k] = c[k]
    for (const k of ['carrier', 'loading', 'discharge', 'shipDate'] as const) if (!deal[k].trim()) deal[k] = c[k]
    return { ...s, deal }
  }) }
}

// ── Documents ────────────────────────────────────────────────────────────────

export type BoxEntry = { id: string; name: string; to: string; what: string }
export const BOX_DOCS: BoxEntry[] = [
  { id: 'receiving', name: 'Warehouse receiving list', to: 'For the warehouse that packs the container', what: 'What the warehouse should expect from each shipment, with room to write down what came in and in what state. A difference found here can still be put right.' },
  { id: 'plan', name: 'Container load plan', to: 'For the people who pack and unpack the container', what: 'Which packages go in, in what order, with weights, sizes and marks. It is the packing list of the whole container.' },
  { id: 'manifest', name: 'List of house shipments', to: 'For the forwarder, its agent at destination and the customs brokers', what: 'One entry for each house bill: shipper, consignee, buyer, goods, HS codes, packages and weight. The advance customs filings of the EU and the USA are made for each house bill.' },
  { id: 'master', name: 'Shipping instructions for the master bill', to: 'For the carrier or its agent', what: 'The carrier issues one master bill for the whole container, between the consolidator and its agent at destination. Your customers get house bills from the forwarder.' },
  { id: 'vgm', name: 'Data for the verified gross mass (VGM)', to: 'For the carrier and the terminal', what: 'A container is loaded on a ship only when its verified gross mass is known. The shipper named on the carrier’s bill is responsible for it, also when other companies’ goods are inside.' },
]
const ALL = BOX_DOCS.map(d => d.id)

export function buildBox(c: Container, b: Book, id: string): Doc {
  const missing: string[] = [], list = loads(c, b), s = sums(c, list)
  const gap = (label: string) => { if (!missing.includes(label)) missing.push(label); return `[${label}]` }
  const need = (v: string, label: string) => say(v) || gap(label)
  const maybe = (label: string, v: string): [string, string][] => (say(v) ? [[label, say(v)]] : [])
  const kg = (v: bigint | null, label: string) => (v === null ? gap(label) : kilos(v))
  const size = BOX_SIZES.find(x => x[0] === c.size)![1]
  const goods = (l: Load) => l.deal.lines.map((x, i) => `${need(x.name, `${l.ref}, item ${i + 1}: description`)}, HS ${need(x.hs, `${l.ref}, item ${i + 1}: HS code`)}`).join('\n')
  const packages = (l: Load) => (l.packed.packages === null ? gap(`${l.ref}: number of packages`) : count(l.packed.packages))
  const volume = (v: bigint | null, label: string) => (v === null ? gap(label) : cubic(v))
  if (!list.length) gap('shipments in the container')

  // A function: only the documents that print the route ask for the two places.
  const route = (): [string, string][] => [['Place of loading', need(c.loading, 'place of loading')], ['Place of discharge', need(c.discharge, 'place of discharge')], ...maybe('Vessel', c.vessel), ...maybe('Departure', c.shipDate)]
  const box = (packed = true): [string, string][] => [
    ['Container', size], ['Container no.', need(c.container, 'container number')], ['Seal no.', packed ? need(c.seal, 'seal number') : say(c.seal) || '____________________'], // the plan comes before the seal
    ...maybe('Booking no.', c.booking),
  ]
  const stuffing = (): [string, string] => ['Packed at', need(c.stuffing.replace(/\s*\n\s*/g, ', '), 'where the container is packed')]
  const contents = (): [string, string][] => [
    ['Shipments', String(list.length)], ['Packages', s.packages === null ? gap('number of packages') : count(s.packages)],
    ['Gross weight of the cargo', `${kg(s.gross, 'gross weight')} kg`], ['Volume of the packages', `${volume(s.volume, 'size of the packages')} m³`],
  ]
  /** One row for each shipment. */
  const shipments = (house: boolean): Table => ({
    title: 'Shipments', head: ['No.', house ? 'House bill' : 'Reference', 'Goods', 'Packages', 'Gross, kg', 'Volume, m³'], right: [3, 4, 5], wide: 2,
    rows: list.map((l, i) => [String(i + 1), house ? need(l.item.house, `${l.ref}: house bill number`) : l.ref, goods(l) + (l.item.danger ? '\nDANGEROUS GOODS' : ''), packages(l), kg(l.packed.gross, `${l.ref}: gross weight`), volume(l.packed.volume, `${l.ref}: size of the packages`)]),
  })
  /** One row for each packing row, in loading order. `blank`: room to write on. */
  const rows = (blank: boolean): Table => ({
    title: 'Packages in the order of loading', wide: 2, right: [3, 4],
    head: ['Reference', 'Package no.', 'Contents and marks', 'Packages', 'Gross, kg', 'Size of each, cm', ...(blank ? ['Received', 'Damage or difference'] : [])],
    rows: list.flatMap(l => l.packed.rows.map((r, i) => {
      const inside = r.pack.shared && i > 0, at = `${l.ref}, packing row ${i + 1}`
      const what = r.line ? need(r.line.name, `${at}: description`) : gap(`${at}: item`)
      return [
        l.ref, r.range || gap(`${at}: packages`), (inside ? `${what} (same packages)` : `${need(r.pack.kind, `${at}: type`)}: ${what}`) + (say(r.pack.marks) ? `\nMarks: ${say(r.pack.marks)}` : ''),
        inside ? '' : r.count === null ? gap(`${at}: packages`) : count(r.count), inside ? '' : kg(r.gross, `${at}: gross weight`), inside ? '' : r.size || gap(`${at}: size`), ...(blank ? ['', ''] : []),
      ]
    })),
  })
  const extra = () => (say(c.remarks) ? [{ title: 'Remarks', text: c.remarks.split('\n').map(say).filter(Boolean) }] : [])
  const danger = list.some(l => l.item.danger)
  const make = (x: Partial<Doc>): Doc => ({ id, title: BOX_DOCS.find(d => d.id === id)!.name, notice: '', number: say(c.container) || say(c.booking), parties: [], facts: [], tables: [], sums: [], clauses: [], sign: [], ...x, missing })
  const shipper = () => ({ label: 'Shipper on the master bill (consolidator)', lines: partyLines(c.shipper, 'Consolidator', need) })
  const agent = () => ({ label: 'Consignee on the master bill (agent at destination)', lines: partyLines(c.agent, 'Agent at destination', need) })

  switch (id) {
    case 'receiving': return make({
      facts: [stuffing(), ['Goods in by', need(c.cutoff, 'last day to bring the goods in')], ...maybe('Booking no.', c.booking)], tables: [rows(true)], sums: contents(),
      clauses: [{ title: 'Please', text: ['Count and weigh the packages of each shipment when they arrive, and write down every difference or damage.', 'Do not load packages whose marks do not match this list. Ask first.', ...(danger ? ['Dangerous goods are marked in the load plan. Do not take them in without their declaration.'] : [])] }, ...extra()],
      sign: ['For the warehouse: name, date, signature'],
    })
    case 'plan': return make({
      facts: [...box(false), stuffing(), ...route()], tables: [{ ...shipments(false), title: 'Order of loading. The first goes in at the far end' }, rows(false)],
      sums: [...contents(), ['Dunnage and securing material', `${kg(s.dunnage, 'weight of dunnage and securing material')} kg`]],
      clauses: [{ title: 'Packing', text: ['Keep heavy goods low and spread the weight evenly along the container.', 'Keep food and textiles away from goods that smell or leak.', 'Close and seal the container after the last package, and write its seal number in this plan.', ...(danger ? ['Dangerous goods: load them near the doors where possible, keep goods apart that must not travel together, and sign the container packing certificate for sea transport.'] : [])] }, ...extra()],
      sign: ['Packed by: name, date, signature'],
    })
    case 'manifest': return make({
      notice: 'It names every customer in the container. Do not send it to a customer. This is not a customs declaration.', number: say(c.masterNo) ? `for: master bill ${say(c.masterNo)}` : say(c.container) || say(c.booking),
      facts: [...box(), ...maybe('Master bill no.', c.masterNo), ...route(), stuffing()], parties: [shipper(), agent()], tables: [shipments(true)], sums: contents(),
      clauses: [
        ...list.map((l, i) => {
          const d = l.deal, one = (label: string, p: Deal['buyer'], who: string) => `${label}: ${partyLines(p, `${l.ref}, ${who}`, need).join(', ')}`
          const origins = [...new Set(d.lines.map((x, j) => need(x.origin, `${l.ref}, item ${j + 1}: country of origin`)))].join(', ')
          return { title: `${i + 1}. ${l.ref}`, text: [one('Shipper', d.seller, 'seller'), one('Consignee', receiver(d), 'consignee'), ...(d.consigneeIsBuyer ? [] : [one('Buyer', d.buyer, 'buyer')]), `Country of origin: ${origins}. Country of import: ${need(d.importCountry, `${l.ref}: country of import`)}.`] }
        }),
        { title: 'For the filing', text: ['Use the data of each house bill, not one entry for the whole container.', 'Please confirm who files for the house bills, and by when.'] }, ...extra(),
      ],
    })
    case 'master': return make({
      title: 'Shipping instructions', number: 'for: master bill of lading', notice: 'This is not a transport document. The carrier issues it from these data.',
      parties: [shipper(), agent()], facts: [...box(), ...maybe('Carrier', c.carrier), ...route(), ['Freight', need(c.freight, 'who pays the freight')], ...maybe('Master bill no.', c.masterNo)],
      tables: [shipments(false)], sums: contents(),
      clauses: [{ title: 'Instructions', text: ['Consolidated cargo. House bills are issued under this bill: see the list of house shipments.', 'Please send a draft for approval before you issue the document.', ...(danger ? ['The container holds dangerous goods. Their declaration and the container packing certificate come separately.'] : [])] }, ...extra()],
      sign: [`${need(c.shipper.name, 'Consolidator: name')}, name, date and signature`],
    })
    default: return make({
      notice: 'Data for the declaration. It counts only when the shipper named on the carrier’s bill, or a person it has authorised, signs it.',
      parties: [shipper()], facts: [['Container', size], ['Container no.', need(c.container, 'container number')], ...maybe('Booking no.', c.booking), ['Method', c.method === 'scale' ? 'Method 1: the packed container was weighed' : 'Method 2: the weighed cargo, dunnage and the empty container were added up']],
      tables: c.method === 'scale' ? [] : [{ title: 'Weights added up', head: ['No.', 'What', 'Weight, kg'], right: [2], wide: 1, rows: [
        ...list.map((l, i) => [String(i + 1), `${l.ref}, with packaging and pallets`, kg(l.packed.gross, `${l.ref}: gross weight`)]),
        [String(list.length + 1), 'Dunnage and securing material', kg(s.dunnage, 'weight of dunnage and securing material')], [String(list.length + 2), 'Empty container, from its door', kg(s.tare, 'weight of the empty container')],
      ] }],
      sums: [['Verified gross mass', `${kg(s.vgm, c.method === 'scale' ? 'weight of the packed container' : 'all weights')} kg`]],
      clauses: [{ title: 'Before you sign', text: c.method === 'scale' ? ['Use the ticket of a calibrated scale and keep it.'] : ['Every weight must come from weighing, not from an estimate.', 'The authority of the country where the container is packed must approve this method. Some countries ask the packer to register first.'] }],
      sign: ['Authorised person: name, date, signature'],
    })
  }
}

// ── Checks ───────────────────────────────────────────────────────────────────

const RISKY = /\b(?:lithium|batter(?:y|ies)|power ?banks?|aerosols?|sprays?|paints?|lacquers?|varnish(?:es)?|perfumes?|nail polish|adhesives?|solvents?|alcohol|lighters?|fireworks|flammable|corrosive)\b/i
/** From this share of the volume on we warn. Our own choice: boxes never fill a container to the last corner. */
const FULL = 85

/** What does not fit together in the container. Empty fields are named by the documents. */
export function boxProblems(c: Container, b: Book): Problem[] {
  const out: Problem[] = [], list = loads(c, b), s = sums(c, list), kind = BOXES[c.size]
  const err = (text: string, docs = ALL) => out.push({ level: 'error', text, docs })
  const note = (text: string, docs = ALL) => out.push({ level: 'note', text, docs })
  for (const [k, what] of [['tare', 'Empty container'], ['maxGross', 'Highest gross weight'], ['dunnage', 'Dunnage'], ['weighed', 'Weight of the packed container']] as const) {
    if (k === 'weighed' && c.method !== 'scale') continue // not on the screen then, and in no document
    if (c[k].trim() && scaled(c[k], 3) === null) err(`${what}: “${c[k].trim()}” is not a number we can read. Use a point for decimals and no spaces or commas.`)
  }
  for (const [k, what] of [['shipDate', 'Departure'], ['cutoff', 'Last day to bring the goods in']] as const) if (c[k] && !real(c[k])) err(`${what}: “${c[k]}” is not a date.`)
  if (real(c.shipDate) && real(c.cutoff) && c.cutoff > c.shipDate) err('The last day to bring the goods in is after the departure.')
  const fits = containerFits(c.container), odd = 'The container number does not have the usual form: four letters, the last one U, J or Z, and seven digits.'
  if (fits === false) err('The last digit of the container number does not fit the others, so it is mistyped.')
  else if (fits === null && c.container.trim()) (kind ? err(odd) : note(`${odd} Compare it with the door.`)) // a swap body has another code
  if (list.length === 1) note('Only one shipment is here. If the rest of the container belongs to other companies, their forwarder packs it and makes these documents. Then you need only the documents of your shipment and the house bill.')

  for (const l of list) {
    const d = l.deal
    for (const p of problems(d)) if (p.level === 'error' && p.docs.includes('packing')) err(`${l.ref}: ${p.text}`)
    for (const n of unpacked(d)) err(`${l.ref}, item ${n}: no package holds it, so its weight and volume are not counted. Add its packing in the shipment.`)
    if (d.mode === 'air' || d.mode === 'courier') err(`${l.ref}: the shipment goes by air. Change its transport or take it out of the container.`)
    for (const [k, what, norm] of ALIKE) {
      const ours = norm(c[k]), its = norm(d[k])
      if (ours && its && ours !== its) err(`${l.ref}: its documents have the ${what} “${d[k].trim()}”, the container has “${c[k].trim()}”.`)
      else if (ours && !its) note(`${l.ref}: its documents do not show the ${what} yet.`)
    }
    for (const [k, what] of [['loading', 'loading'], ['discharge', 'discharge']] as const) if (plain(c[k]) && plain(d[k]) && plain(c[k]) !== plain(d[k])) note(`${l.ref}: its place of ${what} is “${d[k].trim()}”, the container’s is “${c[k].trim()}”. That is fine when the goods travel on by themselves.`)
    if (list.length > 1 && l.packed.rows.some((r, i) => !(r.pack.shared && i > 0) && !r.pack.marks.trim())) note(`${l.ref}: some packages have no marks. In a shared container marks show whose they are.`, ['receiving', 'plan'])
    if (d.payment === 'lc') note(`${l.ref} is paid by letter of credit. Ask the bank before shipment whether it accepts a house bill issued by a forwarder.`)
    if (d.pallets.trim() && scaled(d.pallets, 0) !== ZERO) note(`${l.ref}: the goods are on pallets, which take more room than the volume shown here.`, ['plan'])
    const words = [...new Set(d.lines.flatMap(x => RISKY.exec(x.name)?.[0].toLowerCase() ?? []))]
    if (words.length && !l.item.danger) note(`${l.ref}: “${words.join('”, “')}” may be dangerous goods. Ask the maker for the safety data sheet, and tick the shipment if they are.`)
    if (kind) for (const [i, r] of l.packed.rows.entries()) {
      const [x, y, z] = [r.pack.l, r.pack.w, r.pack.h].map(v => scaled(v, 1)).map(v => (v === null ? 0 : Number(v))).sort((p, q) => p - q), door = [...kind.door].sort((p, q) => p - q)
      if (!(r.pack.shared && i > 0) && x && (x > door[0] || y > door[1] || z > kind.length)) err(`${l.ref}, packing row ${i + 1}: a package of ${r.size} cm does not go through the door of this container, or is longer than it.`)
    }
  }
  const houses = new Map<string, string>()
  for (const l of list) {
    const h = bare(l.item.house)
    if (h && houses.has(h)) err(`${houses.get(h)} and ${l.ref} have the same house bill number.`)
    else if (h) houses.set(h, l.ref)
    if (h && h === bare(c.masterNo)) err(`${l.ref}: the house bill has the number of the master bill. They are two documents.`)
  }
  const marks = new Map<string, Load>(), said = new Set<string>()
  for (const l of list) for (const m of new Set(l.packed.rows.map(r => plain(r.pack.marks)).filter(Boolean))) {
    const other = marks.get(m), pair = `${other?.item.shipment} ${l.item.shipment}`
    if (!other) marks.set(m, l)
    else if (plain(receiver(other.deal).name) !== plain(receiver(l.deal).name) && !said.has(pair)) { said.add(pair); err(`${other.ref} and ${l.ref} go to different companies, but their packages have the same marks.`) }
  }
  const countries = [...new Set(list.map(l => say(l.deal.importCountry)).filter(Boolean).map(x => x.toLowerCase()))]
  if (countries.length > 1) note('The shipments go to different countries of import. Agree where the container is unpacked and how the rest travels on under customs control.')

  // Room and weight.
  if (kind && s.volume !== null) {
    const room = BigInt(kind.volume) * MM3, share = s.volume * BigInt(100) / room
    if (s.volume > room) err(`The packages take ${cubic(s.volume)} m³, and this container holds about ${cubic(room)} m³.`)
    else if (share >= BigInt(FULL)) note(`The packages take ${share}% of the container’s volume. Gaps between boxes may leave too little room: ask the warehouse.`, ['plan'])
  }
  const limit = scaled(c.maxGross, 3) ?? (kind && !c.maxGross.trim() ? BigInt(kind.maxGross) : null), tare = s.tare ?? (kind && !c.tare.trim() ? BigInt(kind.tare) : null)
  const heavy = s.gross !== null && tare !== null ? s.gross + tare + (s.dunnage ?? ZERO) : null, most = c.method === 'scale' && s.weighed !== null ? s.weighed : heavy
  const allowed = limit === null ? '' : `${c.maxGross.trim() ? 'Its highest gross weight is' : 'Containers of this kind usually allow'} ${kilos(limit)} kg.`
  if (limit !== null && most !== null && most > limit) err(`The packed container weighs ${kilos(most)} kg. ${allowed}`)
  // The scale gives the verified mass, but a light reading must not hide cargo that is too heavy by its own papers.
  else if (limit !== null && heavy !== null && heavy > limit) err(`The scale shows less, but the cargo, dunnage and empty container add up to ${kilos(heavy)} kg. ${allowed}`)
  if (c.method === 'scale' && s.weighed !== null && s.added !== null) {
    const gapKg = s.weighed > s.added ? s.weighed - s.added : s.added - s.weighed
    if (gapKg * BigInt(20) > s.weighed) note(`The scale shows ${kilos(s.weighed)} kg, the documents add up to ${kilos(s.added)} kg. Find out why before the documents go out.`)
  }

  const risky = list.filter(l => l.item.danger)
  if (risky.length) note(`Dangerous goods inside: ${risky.map(l => l.ref).join(', ')}. Tell the forwarder and the carrier before booking. For sea transport whoever packs the container signs a container packing certificate, and some goods must not share a container.`)
  return out
}

/** What a tick stands for: the document and the load behind it. A weighed container's VGM names no cargo weights, and
 *  still has to be checked again when the cargo changes. Ids are left out: a book that is joined to another gets new ones. */
const markOf = (doc: Doc, list: Load[]) => fingerprint([doc, list.map(l => [
  l.ref, l.item.danger, l.deal.pallets, l.deal.palletKg, l.deal.lines.map(x => [x.name, x.hs, x.origin]),
  l.deal.packs.map(p => [l.deal.lines.findIndex(x => x.id === p.line), p.shared, p.kind, p.count, p.each, p.net, p.gross, p.l, p.w, p.h, p.marks]),
])])
/** Like stateOf() for a shipment: final only when nothing is empty or contradictory and the draft is ticked.
 *  `mark` is what a tick on this draft stores. */
export function boxState(c: Container, b: Book, id: string, list = boxProblems(c, b)): State & { mark: string } {
  const doc = buildBox(c, b, id), mark = markOf(doc, loads(c, b)), errors = list.filter(p => p.level === 'error' && p.docs.includes(id)).map(p => p.text)
  const was = Object.hasOwn(c.agreed, id) ? c.agreed[id] : '', agreed = !was ? 'no' : was === mark ? 'yes' : 'changed'
  return { doc, mark, errors, agreed, theirs: false, final: agreed === 'yes' && !errors.length && !doc.missing.length }
}
/** Shipments that can still be put in: everything that is not in this container, with where it is now. */
export const others = (c: Container, b: Book) => b.shipments.filter(s => !c.items.some(i => i.shipment === s.id)).map(s => {
  const at = b.containers.find(x => x.items.some(i => i.shipment === s.id))
  return { id: s.id, name: shipmentName(s.deal) + (at ? ` (now in ${boxName(at)})` : '') }
})
