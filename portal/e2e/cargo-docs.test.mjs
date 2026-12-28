// The trade documents behind the Cargo Documents screen.
// Run: node --test e2e/cargo-docs.test.mjs   (the TypeScript modules are transpiled on the fly)
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const compile = f => ts.transpileModule(readFileSync(new URL(f, import.meta.url), 'utf8'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
const load = js => import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`)
const C = await load(compile('../src/lib/cargoDocs.ts'))
const PDF = await load(compile('../src/lib/cargoDocsPdf.ts').replace(/(['"])jspdf\1/, JSON.stringify(import.meta.resolve('jspdf'))))

/** A complete, consistent shipment. */
export function deal(over = {}) {
  const d = C.blankDeal()
  const a = { ...C.blankLine(), name: 'Steel water bottle, 500 ml', sku: 'WB-500', hs: '7323.93', origin: 'China', qty: '1200', price: '3.4555' }
  const b = { ...C.blankLine(), name: 'Bottle brush', hs: '960390', origin: 'China', qty: '1200', price: '0.25' }
  const pack = o => ({ ...C.blankPack(), ...o })
  return Object.assign(d, {
    seller: { ...C.blankParty(), name: 'Ningbo Example Co.', address: '1 Harbour Road\nNingbo', country: 'China' },
    buyer: { ...C.blankParty(), name: 'Example Trading GmbH', address: 'Hafenstr. 2\n20457 Hamburg', country: 'Germany', taxId: 'DE000000000' },
    contractNo: 'C-7', contractDate: '2026-11-02', poNo: 'PO-9', poDate: '2026-11-01', proformaNo: 'PF-3', proformaDate: '2026-11-03', proformaValid: '2026-12-03',
    invoiceNo: 'INV-12', invoiceDate: '2026-12-01', place: 'Ningbo', loading: 'Ningbo', discharge: 'Hamburg', shipDate: '2026-12-10', exportCountry: 'China', importCountry: 'Germany',
    bankName: 'Example Bank', bankAccount: 'XX00 0000', law: 'Germany', forum: 'the courts of Hamburg', cisg: 'applies', blKind: C.BL_KINDS[1][0], risks: 'Institute Cargo Clauses (A)', inspectScope: 'Quantity\nFinish', papers: [C.PRODUCT_PAPERS[0]],
    lines: [a, b],
    packs: [pack({ line: a.id, count: '50', each: '24', net: '6', gross: '7.25', l: '40', w: '30', h: '25.5' }), pack({ line: b.id, shared: true, each: '24', net: '0.5' })],
  }, over)
}
const all = C.DOCS.filter(e => e.gives !== 'none').map(e => e.id)
const text = doc => JSON.stringify(doc)
const errors = d => C.problems(d).filter(p => p.level === 'error').map(p => p.text)

test('numbers are exact, and a comma is never guessed', () => {
  assert.equal(C.scaled('1.25', 3), 1250n)
  for (const bad of ['1,250', '1.2345', '-1', '', '1e3', '1 000', '.5']) assert.equal(C.scaled(bad, 3), null, bad)
  const d = deal()
  assert.equal(C.lineTotal(d.lines[0], d), 414660n)            // 1200 x 3.4555 = 4146.60
  assert.equal(C.money(C.totals(d).total, d), '4,446.60')
  assert.equal(C.lineTotal({ ...d.lines[0], qty: '1', price: '0.005' }, d), 1n)   // half a cent rounds up
  assert.equal(C.lineTotal({ ...d.lines[0], qty: '3', price: '100.5' }, { ...d, currency: 'JPY' }), 302n)
  assert.equal(C.money(C.totals(deal({ discount: '46.60', freight: '100', insurance: '10.05' })).total, d), '4,510.05')
})

test('goods sharing a package count its weight and size once', () => {
  const p = C.packing(deal())
  assert.equal(p.packages, 50n)
  assert.equal(C.kilos(p.net), '325')
  assert.equal(C.kilos(p.gross), '362.5')
  assert.equal(C.cubic(p.volume), '1.530')
  assert.deepEqual(p.rows.map(r => r.range), ['1-50', '1-50'])
  assert.equal(C.kilos(C.packing(deal({ pallets: '2', palletKg: '20.5' })).gross), '403.5')
  assert.equal(C.packing(deal({ pallets: '2' })).gross, null, 'pallets without a weight must not read as a total')
})

test('a complete shipment has no errors and every document is complete', () => {
  assert.deepEqual(errors(deal()), [])
  for (const id of all) assert.deepEqual(C.build(deal(), id).missing, [], id)
})

test('every document tells the same story', () => {
  for (const id of all) {
    const doc = C.build(deal(), id), t = text(doc)
    assert.ok(t.includes('Steel water bottle, 500 ml'), id)
    if (doc.sums.some(s => s[0].startsWith('Gross weight'))) assert.ok(t.includes('362.5 kg'), id)
    if (doc.tables.some(x => x.head.some(h => h.startsWith('Amount')))) assert.ok(t.includes('4,446.60'), id)
  }
})

test('the packing list and the carrier never see a price', () => {
  for (const id of ['packing', 'bl', 'swb', 'awb', 'cmr', 'railnote', 'origin', 'inspection', 'papers']) {
    const t = text(C.build(deal({ currency: 'EUR' }), id))
    for (const secret of ['3.4555', '4,446.60', 'EUR', 'XX00']) assert.ok(!t.includes(secret), `${id} shows ${secret}`)
  }
})

test('papers that others issue are never named as if we issued them', () => {
  for (const e of C.DOCS.filter(x => x.gives === 'data')) {
    const doc = C.build(deal(), e.id)
    assert.match(doc.title, /^(Shipping instructions|Data for|Request for)/, e.id)
    assert.match(doc.notice, /not a|A request/, e.id)
  }
  for (const e of C.DOCS.filter(x => x.gives === 'none')) assert.equal(C.build(deal(), e.id), null)
})

test('an empty shipment names its gaps and shows them in the text', () => {
  const d = C.blankDeal()
  for (const id of all) {
    const doc = C.build(d, id)
    assert.ok(doc.missing.length > 0, id)
    const s = text({ ...doc, missing: [] })
    // "packing" gaps are about a missing row, so there is no place in the text to show them.
    for (const m of doc.missing.filter(x => !x.endsWith(': packing'))) assert.ok(s.includes(`[${m}]`), `${id}: ${m}`)
    assert.ok(!/undefined|null|NaN/.test(s), id)
  }
  const c = C.build(deal({ law: '', forum: '', cisg: '' }), 'contract')
  assert.deepEqual(c.missing, ['governing law', 'whether the CISG applies', 'court or arbitration'])
})

test('an item that is in no package is a gap in the packing list', () => {
  const d = deal()
  d.packs.pop()
  assert.deepEqual(C.build(d, 'packing').missing, ['item 2: packing'])
})

test('contradictions are found', () => {
  const has = (d, re) => assert.ok(errors(d).some(e => re.test(e)), `${re} not in ${errors(d)}`)
  const row = (k, v, i = 0) => { const d = deal(); d.packs[i] = { ...d.packs[i], [k]: v }; return d }
  has(row('each', '23'), /invoice has 1,200, the packing list has 1,150/)
  has(row('net', '7'), /net weight \(7\.5 kg\) is more than the gross weight/)
  has(row('shared', true), /no package above it/)
  has(deal({ term: 'FOB', mode: 'air' }), /only for sea/)
  has(deal({ discount: '5000' }), /discount is larger/)
  has(deal({ freight: '1,000' }), /not a number we can read/)
  has(deal({ pallets: '2' }), /empty pallet/)
  has(deal({ advancePct: '130' }), /at most 100/)
  has(deal({ invoiceDate: '2026-02-30' }), /not a date/)
  has(deal({ proformaValid: '2026-11-01' }), /expires before/)
  const hs = deal(); hs.lines[0].hs = '73239'; has(hs, /HS code has 6 digits/)
  for (const [code, ok] of [['090111', 1], ['0901.11-000', 1], ['090111000', 1], ['7323930000', 1], ['73239300001', 1], ['7323930000123', 1], ['7323930', 0], ['73239300001234', 0], ['0901110O0', 0]]) {
    hs.lines[0].hs = code
    assert.equal(C.problems(hs).some(p => p.text.includes('an HS code has')), !ok, code)
  }
  assert.deepEqual(errors(deal({ term: 'FOB' })), [])
})

test('eleven Incoterms 2020 rules, four of them for sea only', () => {
  assert.equal(Object.keys(C.TERMS).length, 11)
  assert.deepEqual(Object.keys(C.TERMS).filter(k => C.TERMS[k].seaOnly), ['FAS', 'FOB', 'CFR', 'CIF'])
  assert.deepEqual(Object.entries(C.TERMS).filter(([, v]) => v.insures).map(([k, v]) => k + v.insures), ['CIPA', 'CIFC'])
})

test('each rule says who unloads and where the risk passes', () => {
  const by = f => Object.keys(C.TERMS).filter(k => f(C.TERMS[k]))
  assert.deepEqual(by(t => t.unloads === 'seller'), ['DPU'])
  assert.deepEqual(by(t => t.imports === 'seller'), ['DDP'])
  assert.deepEqual(by(t => t.exports === 'buyer'), ['EXW'])
  assert.deepEqual(by(t => /on board the ship at the port of loading/.test(t.risk)), ['FOB', 'CFR', 'CIF'])
  assert.deepEqual(by(t => /first carrier/.test(t.risk)), ['CPT', 'CIP'])
  for (const t of Object.values(C.TERMS)) assert.ok(t.does && t.risk)
})

test('the delivery terms are written as rule, place, edition', () => {
  assert.equal(C.termText(deal({ term: 'CIF', place: ' Haifa port ' })), 'CIF Haifa port, Incoterms® 2020')
  assert.equal(C.termText(deal({ term: 'CIF', place: '' })), 'CIF [port of destination], Incoterms® 2020')
  assert.ok(text(C.build(deal({ term: 'CIF', place: 'Haifa port' }), 'contract')).includes('CIF Haifa port, Incoterms® 2020'))
  for (const place of ['CIF Haifa', 'Haifa, Incoterms 2020', 'fob Shanghai']) assert.ok(errors(deal({ term: 'CIF', place })).some(e => /place only/.test(e)), place)
  for (const place of ['Fobbing', 'Cifuentes']) assert.ok(!errors(deal({ place })).some(e => /place only/.test(e)), place)
})

test('sea rules do not suit containers or other transport', () => {
  assert.equal(C.unfit('FOB', deal({ mode: 'sea', container: '' })), '')
  assert.match(C.unfit('FOB', deal({ mode: 'sea', container: 'ABCU1234567' })), /containers/)
  assert.match(C.unfit('CIF', deal({ mode: 'road', container: '' })), /Only for sea/)
  assert.equal(C.unfit('FCA', deal({ mode: 'road', container: 'X' })), '')
})

test('the rule is checked against the route, the freight and the clearance', () => {
  const notes = v => C.problems(deal({ mode: 'sea', container: '', loading: 'Shanghai', discharge: 'Haifa port', freight: '', ...v })).filter(p => p.level === 'note').map(p => p.text).join('\n')
  assert.match(notes({ term: 'CIF', place: 'Shanghai' }), /is your place of loading/)
  assert.match(notes({ term: 'FOB', place: 'Haifa' }), /is your place of discharge/)
  assert.match(notes({ term: 'CIF', place: 'Hamburg' }), /place of discharge is “Haifa port”/)
  for (const v of [{ term: 'CIF', place: 'Haifa' }, { term: 'FOB', place: 'Port of Shanghai' }, { term: 'DAP', place: '5 Example St, Tel Aviv' }, { term: 'FCA', place: 'Suzhou' }]) assert.doesNotMatch(notes(v), /place of (loading|discharge)/, v.term)
  assert.match(notes({ term: 'CIF', place: 'Haifa', loading: '' }), /contract names it/)
  assert.match(notes({ term: 'FOB', place: 'Shanghai', freight: '100' }), /pay twice/)
  assert.doesNotMatch(notes({ term: 'FOB', place: 'Shanghai', freight: '0' }), /pay twice/)
  assert.doesNotMatch(notes({ term: 'CIF', place: 'Haifa', freight: '100' }), /pay twice/)
  assert.match(notes({ term: 'EXW', place: 'Suzhou' }), /clears the goods for export/)
  assert.ok(text(C.build(deal({ term: 'CIF', place: 'Haifa', loading: 'Shanghai' }), 'contract')).includes('The port of loading is Shanghai.'))
  assert.ok(!text(C.build(deal({ term: 'CIP', place: 'Haifa', loading: 'Shanghai' }), 'contract')).includes('The port of loading is'))
})

test('a final version needs a full, agreed, unchanged draft that is ours to issue', () => {
  const d = deal()
  assert.equal(C.stateOf(d, 'invoice').final, false)
  d.agreed = { invoice: C.fingerprint(C.build(d, 'invoice')) }
  assert.equal(C.stateOf(d, 'invoice').final, true)
  const later = { ...d, lines: d.lines.map((l, i) => (i ? l : { ...l, price: '3.46' })) }
  assert.equal(C.stateOf(later, 'invoice').agreed, 'changed')
  assert.equal(C.stateOf(later, 'invoice').final, false)
  const broken = { ...d, term: 'FOB', mode: 'air' }
  broken.agreed = { invoice: C.fingerprint(C.build(broken, 'invoice')) }
  assert.equal(C.stateOf(broken, 'invoice').final, false)
  const buyer = { ...d, role: 'buyer' }
  assert.equal(C.stateOf(buyer, 'invoice').theirs, true)
  assert.equal(C.stateOf(buyer, 'invoice').final, false, 'a buyer must not issue the seller\'s invoice')
})

test('the set holds one sea document, never both', () => {
  const set = blKind => C.DOCS.filter(e => C.wanted(e, deal({ blKind }))).map(e => e.id).filter(id => id === 'bl' || id === 'swb')
  assert.deepEqual(set(''), ['bl'])
  assert.deepEqual(set(C.BL_KINDS[2][0]), ['bl'])
  assert.deepEqual(set('Sea waybill'), ['swb'])
  assert.deepEqual(C.build(deal({ blKind: 'Sea waybill' }), 'bl').missing, ['type of bill of lading'])
})

test('the insured amount is the share of the price', () => {
  const doc = C.build(deal({ term: 'CIF', place: 'Hamburg', risks: '' }), 'cover')
  assert.ok(text(doc).includes('4,891.26 USD'))                  // 4446.60 x 110%
  assert.ok(text(doc).includes('Institute Cargo Clauses (C)'))
})

test('a draft from the carrier is compared field by field', () => {
  const got = received => Object.fromEntries(C.compare(deal({ container: 'ABCU 123456-7', received: { ...C.blankDeal().received, ...received } })).map(r => [r.label, r.result]))
  assert.deepEqual(got({}), {})
  assert.deepEqual(got({ packages: '50', gross: '362.500', container: 'ABCU1234567', consignee: 'EXAMPLE TRADING GMBH', hs: '960390; 7323.93' }),
    { Consignee: 'case', 'HS codes': 'same', Packages: 'same', 'Gross weight, kg': 'same', 'Container no.': 'same' })
  assert.deepEqual(got({ packages: '49', gross: '362,5', amount: '4446.6', currency: 'eur', invoiceNo: 'INV-21' }),
    { Packages: 'differs', 'Gross weight, kg': 'unread', 'Total amount': 'same', Currency: 'differs', 'Invoice no.': 'differs' })
})

test('a saved shipment opens unchanged, and anything else is refused', () => {
  const d = deal({ papers: [C.PRODUCT_PAPERS[1]] })
  d.agreed = { contract: C.fingerprint(C.build(d, 'contract')) }
  const back = C.readDeal(JSON.parse(JSON.stringify(d)))
  for (const id of all) assert.deepEqual(C.build(back, id), C.build(d, id), id)
  assert.equal(C.stateOf(back, 'contract').agreed, 'yes')
  for (const bad of [null, [], 'x', {}, { seller: {}, buyer: {}, lines: 1, packs: [] }]) assert.equal(C.readDeal(bad), null)
  const odd = C.readDeal({ ...d, term: 'constructor', mode: 'x', currency: '__proto__', lines: [null, 5], packs: [{ line: 'zz', count: {} }], agreed: { contract: 5 } })
  assert.equal(odd.term, 'FCA'); assert.equal(odd.currency, 'USD'); assert.equal(odd.lines.length, 2); assert.deepEqual(odd.agreed, {})
  for (const id of all) C.build(odd, id)
})

test('shipments are grouped by project, and nothing is lost when a project goes', () => {
  let b = C.addProject(C.blankBook(), '  Spring   2027 ')
  const [p] = b.projects, first = b.current
  assert.equal(p.name, 'Spring 2027')
  assert.ok(C.nameProblem(b, 'spring 2027'))
  assert.equal(C.nameProblem(b, 'SPRING 2027', p.id), '')
  assert.ok(C.nameProblem(b, '   '))
  assert.equal(C.addProject(b, 'spring 2027'), b)
  b = C.addShipment(b, p.id)
  const second = b.current
  assert.notEqual(second, first)
  b = C.editShipment(b, second, () => deal())
  assert.equal(C.shipmentName(C.shipmentOf(b).deal), 'INV-12, Example Trading GmbH')
  assert.equal(C.shipmentName(b.shipments[0].deal), 'Shipment without a number')
  b = C.moveShipment(b, first, p.id)
  assert.ok(b.shipments.every(s => s.project === p.id))
  b = C.removeProject(b, p.id)
  assert.deepEqual([b.projects.length, b.shipments.length, b.shipments.every(s => s.project === '')], [0, 2, true])
  b = C.removeShipment(b, second)
  assert.equal(b.current, first)
  b = C.removeShipment(b, first)
  assert.equal(b.shipments.length, 1)
  assert.equal(b.current, b.shipments[0].id)
  while (b.shipments.length < C.BOOK.shipments) b = C.addShipment(b)
  assert.equal(C.addShipment(b), b)
})

test('a project lists the documents its shipments need', () => {
  const d = deal(), docs = C.documentsOf(d)
  assert.deepEqual(docs.map(x => x.entry.id), C.DOCS.filter(e => e.gives !== 'none' && C.wanted(e, d)).map(e => e.id))
  assert.ok(docs.length > 5 && docs.every(x => !x.state.doc.missing.length))
})

test('saved projects open whole, are added to the screen, and anything else is refused', () => {
  let b = C.addProject(C.addProject(C.blankBook(), 'A'), 'B')
  const d = deal()
  d.agreed = { invoice: C.fingerprint(C.build(d, 'invoice')) }
  b = C.editShipment(C.addShipment(b, b.projects[1].id), '', x => x)
  b = C.editShipment(b, b.current, () => d)
  const back = C.readBook(JSON.parse(JSON.stringify(b)))
  assert.deepEqual(back.projects.map(p => p.name), ['A', 'B'])
  assert.equal(C.shipmentOf(back).project, back.projects[1].id)
  assert.equal(C.stateOf(C.shipmentOf(back).deal, 'invoice').agreed, 'yes')

  // Joining: an untouched form goes, equal names become one project, the user's own work stays.
  let mine = C.addProject(C.blankBook(), 'b')
  mine = C.editShipment(mine, mine.current, x => ({ ...x, invoiceNo: 'MINE' }))
  const both = C.joinBooks(mine, back)
  assert.deepEqual(both.projects.map(p => p.name), ['b', 'A'])
  assert.equal(both.shipments.length, 3)
  assert.equal(C.shipmentOf(both).project, mine.projects[0].id)
  assert.equal(C.joinBooks(C.blankBook(), back).shipments.length, 2)
  let full = mine
  while (full.shipments.length < C.BOOK.shipments) full = C.addShipment(full, full.projects[0].id)
  assert.equal(C.joinBooks(full, back), null)

  const saved = JSON.parse(JSON.stringify(b))
  for (const bad of [null, [], {}, d, { ...saved, shipments: [] }, { ...saved, projects: [{ id: 'x' }] }, { ...saved, shipments: [...saved.shipments, { deal: {} }] }]) assert.equal(C.readBook(bad), null)
  assert.equal(C.readBook({ ...saved, shipments: [{ id: 'x', project: 'gone', deal: d }] }).shipments[0].project, '')
})

test('long documents run over numbered pages with nothing cut', () => {
  const d = deal()
  const long = 'Vacuum insulated stainless steel bottle with bamboo lid, powder coated, for hot and cold drinks '.repeat(3).trim()
  d.lines = Array.from({ length: 60 }, (_, i) => ({ ...d.lines[0], id: `l${i}`, name: `${long} model ${i}`, qty: '24' }))
  d.packs = d.lines.map(l => ({ ...d.packs[0], line: l.id, count: '1', each: '24' }))
  assert.deepEqual(errors(d), [])
  const pdf = PDF.cargoPdf([{ doc: C.build(d, 'invoice'), draft: true }, { doc: C.build(d, 'contract'), draft: false }, { doc: C.build(d, 'packing'), draft: false }], '2026-12-26')
  assert.ok(pdf.getNumberOfPages() > 8)
  const raw = PDF.cargoPdf([{ doc: C.build(d, 'invoice'), draft: true }], '2026-12-26').output()
  assert.ok(raw.startsWith('%PDF'))
  if (process.env.CARGO_PDF) writeFileSync(process.env.CARGO_PDF, Buffer.from(pdf.output('arraybuffer')))
})

test('table columns always add up to the page, and numbers keep one line', () => {
  for (const id of all) for (const t of C.build(deal(), id).tables) {
    const w = PDF.columns(t, s => s.length * 1.6, 180)
    assert.ok(Math.abs(w.reduce((a, b) => a + b, 0) - 180) < 1e-6, id)
    assert.ok(w.every(x => x > 0), id)
  }
})

// ── Saving to the server (cargoSync.ts) ──────────────────────────────────────
const { CargoSync } = await load(compile('../src/lib/cargoSync.ts'))
const wait = ms => new Promise(r => setTimeout(r, ms))
/** Waits for something that must come, however busy the machine is. */
const until = async ok => { for (let i = 0; i < 200 && !ok(); i++) await wait(10) }
const refuse = (status, error) => Object.assign(new Error('refused'), { response: { status, data: { detail: { error } } } })

/** A server that keeps one book the way warden/m2m_store/cargo_documents.py does. */
function server(book = null) {
  const s = { owner: 'a', revision: book ? 1 : 0, book, loads: 0, saves: 0, fail: null }
  s.wire = {
    blank: C.blankBook, read: C.readBook, discard: () => { s.asked = (s.asked ?? 0) + 1; return s.discard ?? true },
    load: async () => { s.loads++; if (s.fail) throw s.fail; return { owner: s.owner, revision: s.revision, book: structuredClone(s.book) } },
    save: async body => {
      s.saves++
      if (s.fail) throw s.fail
      if (body.owner !== s.owner) throw refuse(409, 'other_account')
      if (body.revision !== s.revision) throw refuse(409, 'changed_elsewhere')
      s.book = structuredClone(body.book)
      s.revision++
      if (s.lose) { s.lose = false; throw new Error('the answer was lost') }
      return { revision: s.revision }
    },
  }
  return s
}
const opened = async (s, pause = 10, retry = 20) => { const c = new CargoSync(s.wire, pause, retry); await c.open(); return c }
const named = name => b => C.addProject(b, name)
const names = b => b.projects.map(p => p.name)

test('nothing is sent before a load has succeeded', async () => {
  const s = server(named('Kept')(C.blankBook()))
  s.fail = refuse(503)
  const c = await opened(s)
  assert.deepEqual(c.get(), { book: null, status: 'failed', dirty: false })
  c.edit(named('Lost'))
  await c.flush()
  s.fail = null
  assert.equal(s.saves, 0)
  await c.load()
  assert.deepEqual(names(c.get().book), ['Kept'])
  s.book = { projects: [], shipments: [{ deal: 'odd' }] }
  await c.load()
  assert.equal(c.get().status, 'unreadable')
  await c.flush()
  assert.equal(s.saves, 0)
  s.fail = refuse(403)
  await c.load()
  assert.equal(c.get().status, 'forbidden')
})

test('edits are saved together, and only opening a shipment is not an edit', async () => {
  const s = server(), c = await opened(s)
  c.edit(b => ({ ...b, current: 'x' }))
  await wait(30)
  assert.equal(s.saves, 0)
  c.edit(named('One')); c.edit(named('Two'))
  assert.equal(c.get().dirty, true)
  await until(() => c.get().status === 'saved')
  assert.deepEqual([s.saves, c.get().status, c.get().dirty], [1, 'saved', false])
  assert.deepEqual(names(s.book), ['One', 'Two'])
})

test('an edit made during a save is saved after it', async () => {
  const s = server(), c = await opened(s)
  c.edit(named('One'))
  const first = c.flush()
  c.edit(named('Two'))
  await first
  assert.equal(c.get().dirty, true)
  await until(() => c.get().status === 'saved' && s.saves === 2)
  assert.deepEqual([names(s.book), s.saves, c.get().status], [['One', 'Two'], 2, 'saved'])
})

test('a copy changed elsewhere is not overwritten and the edits stay on the screen', async () => {
  const s = server(), one = await opened(s), two = await opened(s)
  one.edit(named('First tab')); await one.flush()
  two.edit(named('Second tab')); await two.flush()
  assert.equal(two.get().status, 'conflict')
  two.edit(named('More')); await wait(40)
  assert.deepEqual([s.saves, names(s.book), names(two.get().book)], [2, ['First tab'], ['Second tab', 'More']])
  await two.load()
  assert.deepEqual([two.get().status, two.get().dirty, names(two.get().book)], ['saved', false, ['First tab']])
})

test('a lost answer is not mistaken for a colleague', async () => {
  const s = server(), c = await opened(s)
  s.lose = true
  c.edit(named('One')); await c.flush()
  assert.equal(c.get().status, 'offline')
  c.edit(named('Two'))
  await until(() => c.get().status === 'saved')
  assert.deepEqual([c.get().status, names(s.book)], ['saved', ['One', 'Two']])
})

test('an unreachable server is tried again; a refusal is not', async () => {
  const s = server(), c = await opened(s)
  s.fail = new Error('offline')
  c.edit(named('One')); await c.flush()
  assert.deepEqual([c.get().status, c.get().dirty], ['offline', true])
  s.fail = null
  await until(() => c.get().status === 'saved')
  assert.equal(c.get().status, 'saved')
  s.fail = refuse(413)
  c.edit(named('Two')); await c.flush()
  const saves = s.saves
  await wait(60)
  assert.deepEqual([c.get().status, s.saves], ['refused', saves])
})

test('signing out saves once more and leaves nothing for the next account', async () => {
  const s = server(), c = await opened(s, 10_000)
  c.edit(named('One'))
  assert.equal(await c.leave(), true)
  assert.deepEqual([names(s.book), c.get().book, c.get().dirty, s.asked], [['One'], null, false, undefined])
  // Another account signed in on another tab: the first one's book goes, and is not saved there.
  await c.open()
  c.edit(named('Two'))
  Object.assign(s, { owner: 'b', revision: 0, book: null })
  await c.flush()
  assert.deepEqual([names(c.get().book), s.book], [[], null])
})

test('signing out ends and drops the book even when the server never answers', async () => {
  const s = server(), c = new CargoSync({ ...s.wire, save: () => new Promise(() => {}) }, 10, 20, 30)
  await c.open()
  c.edit(named('One'))
  await c.leave()
  assert.deepEqual([c.get().book, c.get().dirty], [null, false])
  await c.open()
  assert.deepEqual([names(c.get().book), c.get().status], [[], 'saved'])
})

test('signing out never loses unsaved edits without asking', async () => {
  const conflict = async s => { s.revision++; s.book = named('Theirs')(C.blankBook()) }
  const down = async s => { s.fail = new Error('offline') }
  const refused = async s => { s.fail = refuse(413) }
  for (const [spoil, status] of [[conflict, 'conflict'], [down, 'offline'], [refused, 'refused']]) {
    const s = server(), c = await opened(s, 10_000, 10_000)
    c.edit(named('Mine'))
    await spoil(s)
    s.discard = false
    assert.equal(await c.leave(), false, status)
    assert.deepEqual([c.get().status, names(c.get().book), c.get().dirty, s.asked], [status, ['Mine'], true, 1])
    s.discard = true
    assert.equal(await c.leave(), true)
    assert.deepEqual([c.get().book, c.get().dirty, s.asked], [null, false, 2])
  }
})

test('several lost answers in a row are not a conflict', async () => {
  const s = server(), c = await opened(s, 10_000, 10_000)
  s.lose = true
  c.edit(named('One')); await c.flush()                       // stored, answer lost
  assert.deepEqual([s.revision, c.get().status], [1, 'offline'])
  s.fail = new Error('offline')
  c.edit(named('Two')); await c.flush()                       // refused or never arrived, answer lost too
  s.fail = null
  await c.flush(); await wait(30); await c.flush()
  assert.deepEqual([c.get().status, names(s.book), s.revision], ['saved', ['One', 'Two'], 2])
})

test('a removed packing row hands its package to the next row that shares it', () => {
  const d = deal(), [a, b] = d.packs, other = { ...C.blankPack('x'), count: '3' }
  const [head, ...rest] = C.dropPacks([a, b, { ...b, id: 'c' }, other], k => k.id === a.id)
  assert.deepEqual([head.id, head.shared, head.count, head.gross, head.l, head.each, head.net], [b.id, false, '50', '7.25', '40', '24', '0.5'])
  assert.deepEqual(rest, [{ ...b, id: 'c' }, other])
  const marks = (x, y) => C.dropPacks([{ ...a, marks: x }, { ...b, marks: y }], k => k.id === a.id)[0].marks
  assert.deepEqual([marks('PO-9 1/50', 'FRAGILE'), marks('PO-9', ''), marks('', 'FRAGILE'), marks('PO-9', ' PO-9 ')], ['PO-9 1/50; FRAGILE', 'PO-9', 'FRAGILE', 'PO-9'])
  // Too long for one field together: refused, never cut, and whatever is accepted opens again.
  assert.equal(C.dropPacks([{ ...a, marks: 'x'.repeat(1000) }, { ...b, marks: 'y'.repeat(1000) }], k => k.id === a.id), null)
  let packs = Array.from({ length: 15 }, (_, i) => ({ ...(i ? b : a), id: `r${i}`, marks: String.fromCharCode(97 + i).repeat(200) })), left = 0
  while (packs.length > 1) { const next = C.dropPacks(packs, k => k.id === packs[0].id); if (!next) { left = packs.length; break } packs = next }
  assert.ok(left > 1 && packs[0].marks.length <= C.LIMITS.text)
  const again = C.readBook(JSON.parse(JSON.stringify({ projects: [], shipments: [{ id: 's', project: '', deal: { ...d, packs } }], current: 's' })))
  assert.equal(again.shipments[0].deal.packs[0].marks, packs[0].marks)
  assert.deepEqual(C.dropPacks([other, a, b], k => k.id === 'none'), [other, a, b])
  assert.deepEqual(C.dropPacks([other, a, b], k => k.id === other.id), [a, b])
  assert.deepEqual(C.dropPacks([a, b, other], k => k.id === b.id), [a, other])
})

test('joined marks are saved and loaded again, up to the limit', async () => {
  const d = deal(), rows = Array.from({ length: 15 }, (_, i) => ({ ...d.packs[i ? 1 : 0], id: `r${i}`, marks: String.fromCharCode(97 + i).repeat(200) }))
  const book = C.blankBook(), id = book.shipments[0].id, s = server(book), c = await opened(s), packs = () => C.shipmentOf(c.get().book).deal.packs
  c.edit(b => C.editShipment(b, id, x => ({ ...x, ...d, packs: rows })))
  // Removes the first row as the screen does, until the next marks no longer fit.
  for (let next = C.dropPacks(packs(), k => k.id === packs()[0].id); next; next = C.dropPacks(packs(), k => k.id === packs()[0].id)) {
    c.edit(b => C.editShipment(b, id, x => ({ ...x, packs: next })))
    await c.flush()
    assert.equal(c.get().status, 'saved')
  }
  const kept = packs()
  assert.ok(kept.length > 1 && kept[0].marks.length > 1500 && kept[0].marks.length <= C.LIMITS.text)
  const again = await opened(s)
  assert.equal(again.get().status, 'saved')
  const say = list => list.map(({ id, line, ...rest }) => rest)   // rows get new ids when a book is read
  assert.deepEqual(say(C.shipmentOf(again.get().book).deal.packs), say(kept))
})

test('products from the store replace only rows nobody has typed in', () => {
  const add = d => C.addGoods(d, [{ ...C.blankLine(), name: 'New' }])
  const fresh = add(C.blankDeal())
  assert.deepEqual([fresh.lines.map(l => l.name), fresh.packs.length], [['New'], 1])
  for (const over of [{ sku: 'A' }, { hs: '960390' }, { origin: 'China' }, { unit: 'kg' }]) {
    const d = C.blankDeal(); d.lines[0] = { ...d.lines[0], ...over }
    const back = add(d)
    assert.deepEqual([back.lines.length, back.lines[0], back.packs.length], [2, d.lines[0], 2])
  }
  const packed = C.blankDeal(); packed.packs[0] = { ...packed.packs[0], gross: '5' }
  assert.deepEqual(add(packed).packs[0], packed.packs[0])
  const full = { ...C.blankDeal(), lines: Array.from({ length: C.LIMITS.lines }, () => ({ ...C.blankLine(), sku: 'A' })) }
  assert.equal(C.roomForGoods(full), 0)
  assert.equal(add(full).lines.length, C.LIMITS.lines)
})

test('an item that is in no package leaves no partial weight on the invoices', () => {
  const d = deal(); d.packs.pop()
  assert.deepEqual(C.build(d, 'invoice').missing, ['item 2: packing'])
  const weight = x => C.build(x, 'proforma').sums.filter(s => s[0] === 'Gross weight').length
  assert.deepEqual([weight(d), weight(deal())], [0, 1])
})

test('a file over a limit is refused with the limit named, never cut', () => {
  const book = over => { const b = C.blankBook(); b.shipments[0].deal = { ...b.shipments[0].deal, ...over }; return b }
  const rows = n => Array.from({ length: n }, () => C.blankLine())
  for (const [over, re] of [[{ lines: rows(201) }, /200 items/], [{ packs: rows(301) }, /300 packing rows/], [{ extra: 'x'.repeat(2001) }, /2000 characters/], [{ lines: [{ ...C.blankLine(), name: 'x'.repeat(2001) }] }, /2000 characters/]]) {
    assert.match(C.overLimit(book(over)), re)
    assert.equal(C.readBook(book(over)), null)
  }
  assert.match(C.overLimit({ ...book({}), projects: [{ id: 'p', name: 'x'.repeat(81) }] }), /project name/)
  const fits = book({ lines: rows(200), extra: 'x'.repeat(2000) })
  assert.equal(C.overLimit(fits), '')
  assert.equal(C.readBook(fits).shipments[0].deal.lines.length, 200)
})

test('long payment terms and long signature names are printed to the last line', () => {
  const words = n => Array.from({ length: n }, (_, i) => `line${i}z`)
  const d = deal({ payment: 'other', payText: words(150).join('\n') })
  const base = C.build(deal(), 'invoice')
  const shown = doc => {
    const seen = []
    const pdf = PDF.cargoPdf([{ doc, draft: false }], '2026-12-26')
    for (const page of pdf.internal.pages.slice(1)) for (const op of page) { const m = /\((.*)\) Tj/.exec(op); if (m) seen.push(m[1]) }
    // Every baseline is on the page: y in points from the bottom, above the edge.
    const ys = pdf.internal.pages.slice(1).flatMap(page => page.flatMap(op => [...String(op).matchAll(/([\d.-]+) ([\d.-]+) Td/g)].map(m => Number(m[2]))))
    assert.ok(ys.length && Math.min(...ys) > 0, 'text below the page edge')
    return seen.join('|')
  }
  const facts = shown(C.build(d, 'invoice'))
  for (const w of words(150)) assert.ok(facts.includes(w), w)
  for (const n of [4, 150]) {
    const signed = shown({ ...base, sign: [`${words(n).join('\n')}, name, date and signature`] })
    for (const w of [...words(n), 'signature']) assert.ok(signed.includes(w), `${n}: ${w}`)
  }
})

test('the assistant names one next step for a shipment, in the order to act on it', () => {
  assert.equal(C.adviceOf(C.blankDeal()).step, 'start')
  assert.equal(C.adviceOf({ ...C.blankDeal(), invoiceNo: 'INV-1' }).step === 'start', false)
  const bad = C.adviceOf(deal({ mode: 'air', term: 'FOB', bankName: '' }))   // a contradiction comes before a gap
  assert.equal(bad.step, 'correct')
  assert.deepEqual(bad.errors, errors(deal({ mode: 'air', term: 'FOB', bankName: '' })))
  const gap = C.adviceOf(deal({ bankName: '' }))
  assert.equal(gap.step, 'fill')
  assert.ok(gap.missing.length && gap.missing.every(([, n], i) => n > 0 && (!i || n <= gap.missing[i - 1][1])))
  const d = deal(), full = C.adviceOf(d)
  assert.equal(full.step, 'agree')
  assert.equal(full.documents, C.documentsOf(d).length)
  for (const { entry, state } of C.documentsOf(d)) d.agreed[entry.id] = C.fingerprint(state.doc)
  const done = C.adviceOf(d)
  assert.deepEqual([done.step, done.agree.length], ['done', 0])
  assert.equal(done.ready, C.documentsOf(d).filter(x => !x.state.theirs).length)
})

const W = await load(compile('../src/lib/tradeTerms.ts'))
const ALL = W.dictionary(C.TERMS, C.DOCS)
const first = q => W.look(ALL, q).found[0]?.name

test('the dictionary explains every rule and document once, and its links lead somewhere', () => {
  const names = ALL.map(x => x.name)
  assert.equal(new Set(names).size, names.length)
  for (const n of [...Object.keys(C.TERMS), ...C.DOCS.map(d => d.name)]) assert.ok(names.includes(n), n)
  for (const x of ALL) {
    assert.ok(W.TOPICS.includes(x.topic) && x.text.length > 30 && /[.]$/.test(x.text), x.name)
    for (const s of x.see) assert.ok(names.includes(s) && s !== x.name, `${x.name} -> ${s}`)
    assert.equal(first(x.name), x.name)                        // a related link shows its own term first
  }
  assert.ok(W.TOPICS.every(t => ALL.some(x => x.topic === t)))
})

test('the search takes short forms, plain words and a typo', () => {
  for (const [q, name] of [['b/l', 'Bill of lading (B/L)'], ['BL', 'Bill of lading (B/L)'], ['bill of lad', 'Bill of lading (B/L)'], ['d/p', 'Documentary collection'], ['lc', 'Letter of credit'],
    ['hs', 'HS code'], ['tariff code', 'HS code'], ['free on board', 'FOB'], ['iban', 'SWIFT code and IBAN'], ['  Force  MAJEURE ', 'Force majeure'], ['eur1', 'Preferential origin']]) assert.equal(first(q), name, q)
  assert.deepEqual(W.look(ALL, 'POD').found.slice(0, 2).map(x => x.name).sort(), ['Port of discharge', 'Proof of delivery'])
  assert.ok(W.look(ALL, 'perfume').found.some(x => x.name === 'Dangerous goods'))   // a word from the explanation
  for (const q of ['demurage', 'demurrgae', 'demurrages']) assert.deepEqual([first(q), W.look(ALL, q).typo], ['Demurrage', true], q)
  assert.equal(W.look(ALL, '').found.length, ALL.length)
  assert.deepEqual(W.look(ALL, 'qwertyuiop'), { found: [], typo: false })
  assert.equal(W.look(ALL, 'demurrage').typo, false)
  assert.deepEqual([first('claused bill'), first('clean B/L')], ['Claused bill of lading', 'Clean bill of lading'])
  assert.ok(W.look(ALL, 'freight prepaid').found.length)                           // the example in the search box
  assert.ok(!W.look(ALL, 'b/l').found.some(x => x.name === 'Dangerous goods'))
})

test('a shipment keeps its id when the book is loaded again, and an opened file gets new ones', () => {
  const b = C.addShipment(C.editShipment(C.blankBook(), '', x => x)), again = C.readBook(JSON.parse(JSON.stringify(b)))
  assert.deepEqual(again.shipments.map(s => s.id), b.shipments.map(s => s.id))
  assert.equal(again.current, b.current)
  const twice = C.readBook({ ...b, shipments: [b.shipments[0], b.shipments[0], { ...b.shipments[1], id: '../x' }] })
  assert.equal(new Set(twice.shipments.map(s => s.id)).size, 3)
  const full = { projects: [], containers: [], shipments: [{ id: 'aa', project: '', deal: deal() }], current: 'aa' }, both = C.joinBooks(full, full)
  assert.equal(new Set(both.shipments.map(s => s.id)).size, 2)
  assert.equal(both.current, both.shipments[1].id)
})

const cargoUrl = `data:text/javascript;base64,${Buffer.from(compile('../src/lib/cargoDocs.ts')).toString('base64')}`
const R = await load(compile('../src/lib/dealRisk.ts').replace(/(['"])\.\/cargoDocs\1/, JSON.stringify(cargoUrl)))
const ids = list => list.map(s => s.id)
const DE = 'DE89 3704 0044 0532 0130 00', GB = 'GB29 NWBK 6016 1331 9268 19'
const calm = over => deal({ payment: 'advance', advancePct: '30', balance: 'against copies of the shipping documents', bankAccount: DE, bankSwift: 'COBADEFFXXX',
  seller: { ...deal().seller, country: 'Germany', email: 'sales@acme-trading.de', taxId: '1' }, buyer: { ...deal().buyer, email: 'buy@example-shop.com' }, ...over })

test('account, container and country facts are checked by arithmetic', () => {
  assert.deepEqual(R.readIban(DE), { iban: 'DE89370400440532013000', country: 'DE', valid: true, rest: 1 })
  assert.equal(R.readIban(`${DE} BIC COBADEFF`).valid, true)          // what follows is not part of it
  assert.equal(R.readIban('DE88370400440532013000').valid, false)
  assert.equal(R.readIban('XX00 0000'), null)
  assert.equal(R.containerFits('CSQU3054383'), true)                  // the example of the standard
  assert.equal(R.containerFits('CSQU 305438-4'), false)
  assert.equal(R.containerFits('to follow'), null)
  assert.deepEqual(['Germany', 'usa', 'UK', 'Türkiye', 'cn', 'Atlantis', ''].map(R.countryCode), ['DE', 'US', 'GB', 'TR', 'CN', '', ''])
})

test('an ordinary deal is quiet, and each risky one names who can lose', () => {
  assert.deepEqual(R.dealSignals(C.blankDeal()), [])
  assert.deepEqual(R.dealSignals(calm()), [])
  const has = (over, id, hurts, level) => { const s = R.dealSignals(calm(over)).find(x => x.id === id); assert.ok(s, id); assert.deepEqual([s.hurts, s.level], [hurts, level], id) }
  has({ advancePct: '100', inspectScope: '' }, 'all-first', 'buyer', 'high')
  has({ balance: 'before shipment' }, 'all-first', 'buyer', 'check')
  has({ payment: 'collection', mode: 'air' }, 'collection-control', 'seller', 'high')
  has({ payment: 'open' }, 'open-account', 'seller', 'check')
  has({ bankAccount: GB, bankSwift: '' }, 'bank-abroad', 'buyer', 'high')
  has({ bankAccount: GB }, 'bank-mixed', 'buyer', 'high')
  has({ bankAccount: 'DE88370400440532013000' }, 'iban-wrong', 'buyer', 'high')
  has({ container: 'CSQU3054384' }, 'container-wrong', 'buyer', 'check')
  has({ received: { ...calm().received, consignee: 'Somebody Else Ltd' } }, 'draft-differs', 'both', 'high')
  has({ buyer: { ...calm().buyer, email: 'boss@gmail.com' } }, 'free-mail-buyer', 'seller', 'check')
  assert.ok(!ids(R.dealSignals(calm({ payment: 'collection' }))).includes('collection-control'))   // to order: the bank holds the goods
})

test('a pasted message is compared with the shipment', () => {
  const d = calm(), see = t => ids(R.textSignals(d, t))
  assert.deepEqual(see(''), [])
  assert.deepEqual(see(`From: sales@acme-trading.de\nPlease find invoice INV-12 attached. Total EUR 100. Our account is ${DE}, unchanged. We will never change our bank details by email.`), [])
  const bad = see(`From: Sales <sales@acrne-trading.de>\nDear friend, our bank account is under audit. Please pay today to ${GB}. This is urgent, do not call the office.`)
  for (const id of ['bank-change', 'silence', 'hurry', 'text-account-GB29NWBK60161331926819', 'mail-like-acrne-trading.de']) assert.ok(bad.includes(id), id)
  assert.ok(see('We have updated our banking details').includes('bank-change'))
  assert.ok(see('You overpaid, please refund the difference').includes('overpaid'))
  assert.ok(see('Pay in USDT to this wallet address').includes('unusual-payment'))
  assert.ok(see('Please pay the customs clearance fee first').includes('fee-first'))
  assert.ok(see('Kontonummer: DE88 3704 0044 0532 0130 00').some(x => x.startsWith('text-iban-wrong')))
  assert.ok(see('sales@\u0430cme-trading.de').some(x => x.startsWith('mail-')))                 // the first letter is Cyrillic
  assert.ok(see('Please remit USD 9.999,50').includes('more-than-total'))
  assert.ok(!see('Total USD 4,446.60 and 1.000 USD').includes('more-than-total'))
  for (const [a, b, same] of [['acme-trading.com', 'acme-trading.de', true], ['mail.acme.de', 'acme.de', false], ['gmail.com', 'gmall.com', false], ['other.de', 'acme-trading.de', false]]) assert.equal(R.looksLike(a, b), same, a)
})

test('a finding comes with its proof and its place in the text', () => {
  const d = calm(), text = `Our bank details\nhave changed. New account ${GB} (NatWest).`, list = R.textSignals(d, text)
  const other = list.find(s => s.id.startsWith('text-account'))
  assert.deepEqual([other.seen, other.against], [GB, ['The shipment says', DE]])
  const parts = R.marked(text, list)
  assert.equal(parts.map(x => x.text).join(''), text)                       // the document is shown whole
  assert.ok(parts.some(x => x.text === GB && list[x.signal] === other))
  assert.ok(parts.some(x => /bank details\nhave changed/.test(x.text)))     // found across a line break
  assert.equal(R.weight(list), 'strong')
  assert.equal(list[0], other)                                              // facts come before phrases
  assert.equal(R.weight(R.textSignals(d, 'Our bank details have changed')), 'some')   // a phrase alone proves nothing
  assert.equal(R.weight([]), 'none')
  for (const s of [...list, ...R.textSignals(d, 'sales@acrne-trading.de USD 99,000 CSQU3054384 DE88 3704 0044 0532 0130 00')]) if (s.fact) assert.ok(s.seen && s.against?.[1], s.id)
})

test('long hostile text is checked quickly', () => {
  const t0 = performance.now()
  for (const x of ['DE12 ', 'a@', 'pay ', '1,', 'account ', 'AB12CD', 'bank account ']) { const all = x.repeat(R.MAX_PASTE / x.length); R.marked(all, R.textSignals(calm(), all)) }
  assert.ok(performance.now() - t0 < 5000, `${performance.now() - t0} ms`)
})

const riskUrl = `data:text/javascript;base64,${Buffer.from(compile('../src/lib/dealRisk.ts').replace(/(['"])\.\/cargoDocs\1/, JSON.stringify(cargoUrl))).toString('base64')}`
const hsUrl = `data:text/javascript;base64,${Buffer.from(compile('../src/lib/hsCheck.ts').replace(/(['"])\.\/cargoDocs\1/, JSON.stringify(cargoUrl))).toString('base64')}`
const H = await import(hsUrl)
const N = await load(compile('../src/lib/docWarnings.ts').replace(/(['"])\.\/cargoDocs\1/, JSON.stringify(cargoUrl)).replace(/(['"])\.\/dealRisk\1/, JSON.stringify(riskUrl)).replace(/(['"])\.\/hsCheck\1/, JSON.stringify(hsUrl)))
const DAY = '2026-11-01'
const ready = over => {
  let d = deal({ buyer: { ...deal().buyer }, term: 'FCA', papers: [], blKind: C.BL_KINDS[3][0], shipDate: '2026-12-31', proformaValid: '2026-12-03', ...over })
  for (const s of N.checklist(d)) d = N.tick(d, s.id, true)
  return d
}
const warned = (d, today = DAY) => ids(N.warnings(d, today))

test('a well prepared shipment has no warnings, and an empty one neither', () => {
  assert.deepEqual(warned(C.blankDeal()), [])
  assert.deepEqual(warned(ready()), [])
})

test('the usual mistakes are named for the side that makes them', () => {
  const line = o => ({ lines: [{ ...deal().lines[0], ...o }], packs: [] })
  const has = (over, id, who, urgent, today) => { const w = N.warnings(ready(over), today ?? DAY).find(x => x.id === id); assert.ok(w, id); assert.deepEqual([w.who, w.urgent], [who, urgent], id) }
  for (const name of ['Spare parts', 'Clothing', 'equipment', 'Auto parts and accessories']) has(line({ name }), 'vague', 'seller', true)
  for (const name of ['Steel water bottle, 500 ml', 'Brake pads for cars, ceramic']) assert.ok(!warned(ready(line({ name }))).some(x => x === 'vague' || x === 'short'), name)
  has(line({ name: 'Bottles' }), 'short', 'seller', false)
  has(line({ hs: '' }), 'no-hs', 'seller', false)
  has(line({ price: '0.00' }), 'zero-price', 'seller', true)
  const buyer = o => ({ buyer: { ...deal().buyer, ...o } })
  has(buyer({ name: 'Mr. John Smith' }), 'person', 'both', true)
  has(buyer({ name: 'Blue Ocean' }), 'legal-name', 'both', false)
  has(buyer({ taxId: '' }), 'tax-id', 'buyer', false)
  for (const name of ['Demo S.r.l.', 'Demo Co., Ltd.', 'Demo Sp. z o.o.', 'Demo B.V.']) assert.ok(!warned(ready(buyer({ name }))).includes('legal-name'), name)
  has({ consigneeIsBuyer: false, consignee: { ...deal().buyer, name: 'Example Tradng GmbH' } }, 'two-spellings', 'both', true)
  has({ term: 'EXW' }, 'exw', 'buyer', true)
  has({ term: 'FOB', container: 'CSQU3054383' }, 'sea-container', 'buyer', true)
  has({}, 'proforma-old', 'buyer', true, '2026-12-10')
  has({ payment: 'lc', shipDate: '2026-11-11' }, 'lc-time', 'buyer', true)
  has({ papers: [C.PRODUCT_PAPERS[3]], shipDate: '2026-11-11' }, 'permits-time', 'both', true)
  has({ received: { ...deal().received, source: 'Draft B/L', gross: '1' } }, 'received', 'both', true)
})

test('open steps warn, a tick answers them, and a change withdraws the tick', () => {
  const d = ready({ role: 'buyer' }), clear = { ...d, steps: {} }
  for (const id of ['proforma', 'broker', 'permits-unknown', 'drafts']) assert.ok(warned(clear).includes(id), id)
  assert.deepEqual(warned(d), [])
  const moved = { ...d, bankAccount: 'other' }
  assert.equal(N.checklist(moved).find(s => s.id === 'proforma').state, 'changed')
  assert.ok(warned(moved).includes('proforma'))
  assert.equal(N.checklist(moved).find(s => s.id === 'broker').state, 'yes')   // the broker never looked at the account
  const state = (x, id) => N.checklist(x).find(s => s.id === id).state, line = o => ({ lines: [{ ...d.lines[0], ...o }, ...d.lines.slice(1)] })
  for (const [id, over] of [['drafts', { blKind: C.BL_KINDS[1][0] }], ['drafts', line({ origin: 'Vietnam' })], ['broker', line({ sku: 'NEW-1' })],
    ['proforma', { freight: '12.00' }], ['proforma', { insurance: '3.00' }], ['proforma', { discount: '1.00' }]]) {
    assert.equal(state(d, id), 'yes', id)
    assert.equal(state({ ...d, ...over }, id), 'changed', `${id}: ${Object.keys(over)}`)
  }
  const credit = ready({ payment: 'lc' })
  assert.deepEqual([state(credit, 'lc'), state({ ...credit, ...line({ price: '9.99' }) }, 'lc')], ['yes', 'changed'])
  assert.deepEqual(N.tick(d, 'proforma', false).steps.proforma, undefined)
  assert.deepEqual(C.readDeal(JSON.parse(JSON.stringify(d))).steps, d.steps)    // saved with the shipment
  const { steps, ...older } = d
  assert.deepEqual(C.readDeal(JSON.parse(JSON.stringify(older))).steps, {})     // a shipment saved before there were steps
  assert.deepEqual(C.readDeal({ ...d, steps: { drafts: 5, '__proto__x': 'a' } }).steps, {})
})

test('the seller is told about originals only when the papers need them, and by the day', () => {
  const toOrder = o => N.tick(ready({ blKind: C.BL_KINDS[1][0], shipDate: '2026-12-10', ...o }), 'originals', false)
  assert.ok(warned(toOrder()).includes('originals-plan'))
  const late = N.warnings(toOrder(), '2026-12-13').find(w => w.id === 'originals')
  assert.match(late.title, /3 days ago/)
  assert.deepEqual(N.mine([late], 'buyer'), [])
  assert.ok(!warned(N.tick(toOrder(), 'originals', true), '2026-12-13').includes('originals'))
  assert.ok(!warned(ready({ shipDate: '2026-12-10' }), '2026-12-13').some(x => x.startsWith('originals')))   // sea waybill
  assert.equal(N.todayHere(new Date(2026, 0, 5)), '2026-01-05')
})

const hs = (name, code, o = {}) => H.checkLine({ ...C.blankLine(), name, hs: code, ...o }, 1)

test('a national code of nine digits is read like the six that all countries share', () => {
  for (const code of ['090111', '090111000', '0901.11-000']) { const x = hs('Raw coffee beans', code); assert.deepEqual([x.verdict, x.chapter], [hs('Raw coffee beans', '0901.11').verdict, '09'], code); assert.notEqual(x.verdict, 'broken') }
  assert.equal(hs('Raw coffee beans', '0901110').verdict, 'broken')
})

test('a code is read as a heading that exists or does not', () => {
  for (const [code, is] of [['', 'none'], ['73.23', 'broken'], ['7323933', 'broken'], ['73a393', 'broken'], ['770110', 'broken'], ['739990', 'broken'], ['000000', 'broken'], ['980100', 'unknown'], ['7323.93', 'fits'], ['7323 93 00 00', 'fits']])
    assert.equal(hs('Steel water bottle, 500 ml', code).verdict, is, code)
  for (const [words, to] of H.GOODS) for (const h of to.split(' ')) assert.notEqual(hs('Gadget', `${h}00`).verdict, 'broken', `${words} ${h}`)
  for (let i = 1; i <= 97; i++) assert.equal(!!H.chapterName(String(i)), i !== 77, String(i))
  assert.equal(H.chapterName('73'), 'Goods of iron or steel'); assert.equal(H.chapterName('97'), 'Art and antiques'); assert.equal(H.chapterName('85'), 'Electrical and electronic goods')
})

test('a code that does not go with the words is doubted, and never the other way round', () => {
  for (const [name, code] of [['Steel water bottle, 500 ml', '610910'], ['Men’s T-shirt, knitted, 100% cotton', '732393'], ['Wireless headphones BT-20', '950300'], ['Shirt, woven cotton, for men', '610510'], ['Trousers for men, knitted', '620342'], ['Vase, glass', '691310'], ['Bracket made of aluminium', '732690']])
    assert.equal(hs(name, code).verdict, 'unlikely', name)
  for (const [name, code] of [['Men’s T-shirt, knitted, 100% cotton', '610910'], ['Wireless headphones BT-20', '851830'], ['Plastic toy car', '950300'], ['Brake pads for cars, ceramic', '870830'], ['Hot water bottle, rubber', '401490'], ['Office chairs', '940130'], ['Batteries, lithium', '850760'], ['Kitchen knives', '821192']])
    assert.equal(hs(name, code).verdict, 'fits', name)
  assert.equal(hs('Steel water bottle, 500 ml', '732690').verdict, 'near')
  // The last words name the goods, not the first: these are not a bottle, a T-shirt, a phone or a car.
  for (const [name, code] of [['Bottle opener', '820551'], ['T-shirt printing machine', '844339'], ['Mobile phone case', '392690'], ['Spare parts for washing machine', '845090'], ['Label for water bottle', '482110'], ['Pet shirt', '420100']])
    assert.equal(hs(name, code).verdict, 'unknown', name)
})

test('the description is asked for what customs needs, by kind of goods', () => {
  assert.deepEqual(hs('Men’s T-shirt, knitted, 100% cotton', '610910', { sku: 'T-102' }).ask, [])
  assert.deepEqual(hs('Steel water bottle, 500 ml', '732393', { sku: 'WB' }).ask, [])
  assert.match(hs('Jacket', '620140', { sku: 'J' }).ask.join(' '), /made of.*knitted or woven.*men, women/s)
  assert.deepEqual(hs('Steel water bottle, 500 ml', '610910', { sku: 'WB' }).ask, [])   // asked about the goods, not about the wrong code
  assert.match(hs('Coffee', '090121').ask.join(' '), /processed.*retail pack/s)
  assert.match(hs('Shoes', '640399').ask.join(' '), /upper and the outer sole/)
  assert.match(hs('Water pump', '841370', { sku: 'P1' }).ask.join(' '), /power, voltage/)
  assert.match(hs('Gadget', '').ask.join(' '), /made of.*used for.*article number/s)
})

test('the invoice is looked at too, and the request to the broker holds no money and no people', () => {
  const l = deal().lines[0]
  const d = deal({ bankAccount: '', lines: [l, { ...l, id: 'z', hs: '7615.10' }], importCountry: 'Germany' }), p = H.precheck(d)
  assert.equal(p.paper, 'Proforma invoice')
  assert.ok(p.wrong.some(x => /same description but different HS codes/.test(x)))
  assert.ok(p.empty.length)
  assert.equal(H.precheck(deal({ payment: 'open' })).paper, 'Commercial invoice')
  const text = H.brokerRequest(deal({ role: 'buyer' }))
  assert.match(text, /before we pay/); assert.match(text, /7323/)
  for (const secret of [deal().bankName, l.price, deal().buyer.name, deal().seller.name]) assert.ok(secret && !text.includes(secret), secret)
  assert.match(H.brokerRequest(C.blankDeal()), /no goods yet/)
  const w = N.warnings(ready({ lines: [{ ...l, hs: '610910' }], packs: [] }), DAY).find(x => x.id === 'hs-doubt')
  assert.deepEqual([w.urgent, w.go, w.stage], [true, 'code', 'pay'])
})

test('numbers are found in small letters and side by side, and only like is compared with like', () => {
  const own = 'DE89370400440532013000', see = (text, o = {}) => R.textSignals(deal({ bankAccount: own, ...o }), text)
  const pair = see(`${own} DE89370400440532013001`)
  assert.deepEqual(ids(pair).sort(), ['text-account-DE89370400440532013001', 'text-iban-wrong-DE89370400440532013001'])
  assert.equal(pair[0].seen, 'DE89370400440532013001')
  assert.equal(see('de89370400440532013001')[0].seen, 'de89370400440532013001')
  assert.ok(ids(see('de89 3704 0044 0532 0130 01')).includes('text-iban-wrong-DE89370400440532013001'))
  assert.deepEqual(see('de89-3704-0044-0532-0130-00'), [])
  assert.deepEqual(see('We ship no12 boxes of steel bottles, se10 pallets and at20 more units of these'), [])
  assert.ok(see('container csqu3054384').some(s => s.id.startsWith('text-container')))
  assert.ok(ids(see('please send eur 999999', { currency: 'EUR' })).includes('more-than-total'))
  // The national number inside the IBAN is the same account; another one proves nothing; two IBANs do.
  assert.deepEqual(see('Account: 532013000'), [])
  assert.deepEqual(see('Account no. 0532013000'), [])
  assert.deepEqual(ids(see('Account: 37040044')), ['text-account-form-37040044'])   // the bank code from the same IBAN
  assert.deepEqual(ids(see('Account: 2013000')), ['text-account-form-2013000'])     // only the end of the account number
  assert.deepEqual(see('Account: 370400440532013000'), [])                          // bank code and account, as Germany writes them
  assert.deepEqual(see('Account: 31926819', { bankAccount: 'GB29 NWBK 6016 1331 9268 19' }), [])
  assert.deepEqual(see('Account: 19-2000145399', { bankAccount: 'CZ65 0800 0000 1920 0014 5399' }), [])
  const french = see('Account: 0500013', { bankAccount: 'FR14 2004 1010 0505 0001 3M02 606' })   // check digits come last there
  assert.deepEqual([french.length, french[0].fact], [1, undefined])
  const other = see('Account: 987654321')
  assert.deepEqual([other[0].id, other[0].fact, R.weight(other)], ['text-account-form-987654321', undefined, 'some'])
  assert.equal(R.weight(see('GB29 NWBK 6016 1331 9268 19')), 'strong')
  assert.deepEqual(see('IBAN ' + own, { bankAccount: '0532013000' }).filter(s => s.fact), [])
  assert.equal(R.weight(see('Account: 987654321', { bankAccount: '532013000' })), 'strong')
})

// Shared containers.
const K = await load(compile('../src/lib/consolidation.ts').replace(/(['"])\.\/cargoDocs\1/, JSON.stringify(cargoUrl)).replace(/(['"])\.\/dealRisk\1/, JSON.stringify(riskUrl)))
const BOX_NO = 'MSCU1234566'
const person = name => ({ ...C.blankParty(), name, address: 'Kai 1\n20457 Hamburg', country: 'Germany' })
const boxDeal = (over = {}, marks = 'EX 1') => { const d = deal({ container: BOX_NO, seal: 'S-1', vessel: 'Example V.1', ...over }); d.packs[0].marks = marks; return d }
/** Two shipments in one complete container. */
function shared(over = {}, deals = [boxDeal(), boxDeal({ invoiceNo: 'INV-13', buyer: person('Second Buyer SA') }, 'SB 1')]) {
  let b = { projects: [], containers: [], shipments: deals.map((d, i) => ({ id: `s${i}`, project: '', deal: d })), current: 's0' }
  b = C.addContainer(b, { ...C.blankContainer(), id: 'c0', size: '20', container: BOX_NO, seal: 'S-1', vessel: 'Example V.1', booking: 'BK-1', masterNo: 'MB-1', loading: 'Ningbo', discharge: 'Hamburg', shipDate: '2026-12-10', cutoff: '2026-12-08',
    stuffing: 'CFS Example\nNingbo', tare: '2350', dunnage: '40', freight: 'Prepaid', shipper: person('Consol Ltd'), agent: person('Agent GmbH'), ...over })
  deals.forEach((_, i) => { b = C.putIn(b, 'c0', `s${i}`) })
  return C.editContainer(b, 'c0', c => ({ ...c, items: c.items.map((x, i) => ({ ...x, house: `HB-${i + 1}` })) }))
}
const boxErrors = b => K.boxProblems(b.containers[0], b).filter(p => p.level === 'error').map(p => p.text)
const boxNotes = b => K.boxProblems(b.containers[0], b).filter(p => p.level === 'note').map(p => p.text).join('\n')
const boxDoc = (b, id) => K.buildBox(b.containers[0], b, id)

test('a complete shared container has no contradictions, and its documents are complete and tell one story', () => {
  const b = shared()
  assert.deepEqual(boxErrors(b), [])
  const s = K.sums(b.containers[0], K.loads(b.containers[0], b))
  assert.deepEqual([s.packages, C.kilos(s.gross), C.cubic(s.volume), C.kilos(s.vgm)], [100n, '725', '3.060', '3,115'])   // 2 x 362.5 + 40 + 2350
  for (const e of K.BOX_DOCS) {
    const doc = boxDoc(b, e.id), t = text(doc)
    assert.deepEqual(doc.missing, [], e.id)
    assert.ok(t.includes('INV-12') && t.includes('INV-13'), e.id)
    if (e.id !== 'vgm') assert.ok(t.includes('725 kg'), e.id)
  }
  assert.ok(text(boxDoc(b, 'vgm')).includes('3,115 kg'))
  const list = text(boxDoc(b, 'manifest'))
  for (const x of ['HB-1', 'HB-2', 'Second Buyer SA', 'Example Trading GmbH', 'HS 7323.93', 'CFS Example, Ningbo', 'Consol Ltd']) assert.ok(list.includes(x), x)
})

test('the load plan does not wait for the seal, and equal invoice numbers are told apart', () => {
  const b = shared({ seal: '' }, [boxDeal({ seal: '' }), boxDeal({ seal: '', buyer: person('Second Buyer SA') }, 'SB 1')])
  assert.deepEqual([boxDoc(b, 'plan').missing, boxDoc(b, 'master').missing], [[], ['seal number']])
  assert.deepEqual(K.loads(b.containers[0], b).map(l => l.ref), ['INV-12', 'INV-12 (2)'])
})

test('no document of a container shows a price, a bank account or the seller’s own name for it', () => {
  const b = shared({ label: 'Cheap one' })
  for (const e of K.BOX_DOCS) for (const secret of ['3.4555', '4,446.60', 'USD', 'XX00', 'Cheap one']) assert.ok(!text(boxDoc(b, e.id)).includes(secret), `${e.id} shows ${secret}`)
  // Only the list for the forwarder names the customers.
  for (const e of K.BOX_DOCS) assert.equal(text(boxDoc(b, e.id)).includes('Second Buyer SA'), e.id === 'manifest', e.id)
})

test('what does not fit in a shared container is named', () => {
  const two = (o1, o2, m2 = 'SB 1') => [boxDeal(o1), boxDeal({ invoiceNo: 'INV-13', buyer: person('Second Buyer SA'), ...o2 }, m2)]
  const packs = v => { const d = boxDeal(); Object.assign(d.packs[0], v); return d }
  const cases = [
    [shared({ container: 'MSCU1234567' }, two({ container: '' }, { container: '' })), /last digit/],
    [shared({}, two({}, { container: 'TGHU0000000' })), /INV-13: its documents have the container number/],
    [shared({}, two({}, { seal: 'S-2' })), /seal number “S-2”/],
    [shared({}, two({}, { mode: 'air' })), /goes by air/],
    [shared({}, two({}, {}, 'EX 1')), /different companies.*same marks/],
    [shared({}, [packs({ count: '1200', each: '1', net: '1', gross: '2' })]), /packages take 36\.720 m³.*about 33\.200 m³/],
    [shared({}, [packs({ gross: '700' })]), /weighs 37,390 kg/],
    [shared({ maxGross: '3000' }), /highest gross weight is 3,000 kg/],
    [shared({}, [packs({ l: '235', w: '235', h: '300' })]), /through the door/],
    [shared({}, [packs({ l: '600', w: '30', h: '20' })]), /through the door|longer than it/],
    [shared({ tare: '2,350' }), /not a number we can read/],
    [shared({ cutoff: '2026-12-11' }), /after the departure/],
    [shared({ masterNo: 'HB-1' }), /number of the master bill/],
    [C.editContainer(shared(), 'c0', c => ({ ...c, items: c.items.map(i => ({ ...i, house: 'HB 1' })) })), /same house bill number/],
    [shared({}, two({}, { lines: boxDeal().lines.map(l => ({ ...l, qty: 'x' })) })), /INV-13: Item 1, quantity/],
  ]
  for (const [b, re] of cases) assert.match(boxErrors(b).join('\n'), re)
  // The same marks for one and the same receiver are fine, and so is another kind of container.
  assert.deepEqual(boxErrors(shared({}, [boxDeal(), boxDeal({ invoiceNo: 'INV-13' })])), [])
  assert.deepEqual(boxErrors(shared({ size: 'other' }, [packs({ l: '600' })])), [])
})

test('a shared container asks about dangerous goods, letters of credit, marks and countries', () => {
  const d = boxDeal({ payment: 'lc', importCountry: 'France' }, '')
  d.lines[0].name = 'Power bank with lithium battery'
  const b = shared({}, [boxDeal(), { ...d, invoiceNo: 'INV-13' }]), t = boxNotes(b)
  for (const re of [/may be dangerous goods/, /accepts a house bill/, /no marks/, /different countries/]) assert.match(t, re)
  const told = C.editContainer(b, 'c0', c => ({ ...c, items: c.items.map((i, n) => ({ ...i, danger: n === 1 })) }))
  assert.match(boxNotes(told), /packing certificate/)
  assert.doesNotMatch(boxNotes(told), /may be dangerous/)
  assert.ok(text(boxDoc(told, 'plan')).includes('DANGEROUS GOODS'))
  assert.match(boxNotes(shared({}, [boxDeal()])), /Only one shipment/)
  assert.match(boxNotes(shared({ method: 'scale', weighed: '4000' })), /scale shows 4,000 kg/)
  assert.doesNotMatch(boxNotes(shared({ method: 'scale', weighed: '3120' })), /scale shows/)
})

test('an empty container names its gaps and never fails', () => {
  const b = C.addContainer(C.blankBook()), c = b.containers[0]
  assert.deepEqual(K.boxProblems(c, b), [])
  for (const e of K.BOX_DOCS) { const s = K.boxState(c, b, e.id); assert.ok(s.doc.missing.includes('shipments in the container') && !s.final, e.id) }
  const blank = C.putIn(b, c.id, b.shipments[0].id)
  for (const e of K.BOX_DOCS) assert.ok(!K.boxState(blank.containers[0], blank, e.id).final)
})

test('a final container document needs a ticked draft, and a change in a shipment withdraws the tick', () => {
  let b = shared()
  assert.equal(K.boxState(b.containers[0], b, 'plan').final, false)
  b = C.editContainer(b, 'c0', c => ({ ...c, agreed: { plan: K.boxState(c, b, 'plan').mark } }))
  assert.equal(K.boxState(b.containers[0], b, 'plan').final, true)
  b = C.editShipment(b, 's1', d => ({ ...d, packs: d.packs.map((p, i) => (i ? p : { ...p, gross: '7.5' })) }))
  assert.deepEqual([K.boxState(b.containers[0], b, 'plan').agreed, K.boxState(b.containers[0], b, 'plan').final], ['changed', false])
})

test('a shipment is in one container at most, and nothing is lost when a container goes', () => {
  let b = C.addContainer(shared(), { ...C.blankContainer(), id: 'c1' })
  b = C.putIn(b, 'c1', 's1')
  assert.deepEqual(b.containers.map(c => c.items.map(i => i.shipment)), [['s0'], ['s1']])
  assert.equal(C.putIn(b, 'c1', 'gone'), b)
  assert.match(K.others(b.containers[0], b)[0].name, /now in/)
  assert.deepEqual(C.removeShipment(b, 's1').containers[1].items, [])
  assert.equal(C.removeContainer(b, 'c0').shipments.length, 2)
  assert.equal(C.takeOut(C.takeOut(b, 's1'), 's1').containers[1].items.length, 0)
  const c = shared().containers[0]
  assert.deepEqual(C.moveItem(c, 1, -1).items.map(i => i.shipment), ['s1', 's0'])
  assert.equal(C.moveItem(c, 0, -1), c)
  while (b.containers.length < C.BOOK.containers) b = C.addContainer(b)
  assert.equal(C.addContainer(b), b)
})

test('the container’s details reach its shipments, and a voyage already filled in stays', () => {
  const b = K.copyToShipments(shared({ carrier: 'Line' }, [boxDeal({ container: 'OLD', loading: 'Suzhou' }), boxDeal({ invoiceNo: 'INV-13', seal: '', shipDate: '' }, 'B')]), 'c0'), [x, y] = b.shipments.map(s => s.deal)
  assert.deepEqual([x.container, x.loading, x.carrier, y.seal, y.shipDate], [BOX_NO, 'Suzhou', 'Line', 'S-1', '2026-12-10'])
  assert.deepEqual(boxErrors(b), [])
})

test('containers are saved, loaded and joined with their shipments', async () => {
  const b = shared(), json = x => JSON.parse(JSON.stringify(x)), back = C.readBook(json(b))
  assert.deepEqual(back.containers, b.containers)
  assert.deepEqual(C.readBook({ ...json(b), containers: undefined }).containers, [])            // saved before containers
  for (const bad of [5, [null], [{}], [{ items: 5 }]]) assert.equal(C.readBook({ ...json(b), containers: bad }), null)
  const odd = C.readBook({ ...json(b), containers: [{ size: 'constructor', items: [{ shipment: 's0' }, { shipment: 's0' }, { shipment: 'gone' }, 7] }, { id: 'c0', items: [{ shipment: 's0' }] }] })
  assert.deepEqual([odd.containers[0].size, odd.containers.map(c => c.items.length)], ['other', [1, 0]])
  const many = { ...json(b), containers: Array.from({ length: 51 }, () => ({ items: [] })) }
  assert.match(C.overLimit(many), /50 containers/)
  assert.match(C.overLimit({ ...json(b), containers: [{ items: [{ house: 'x'.repeat(2001) }] }] }), /text longer/)
  assert.match(C.overLimit({ ...json(b), containers: [{ items: [], agent: { name: 'x'.repeat(2001) } }] }), /text longer/)
  const both = C.joinBooks(b, back)
  assert.equal(new Set(both.containers.map(c => c.id)).size, 2)
  assert.deepEqual(both.containers[1].items.map(i => i.shipment), both.shipments.slice(2).map(s => s.id))
  assert.deepEqual(K.boxProblems(both.containers[1], both).filter(p => p.level === 'error'), [])
  // An untouched form that already lies in a container is not thrown away.
  let mine = C.addContainer(C.blankBook()); mine = C.putIn(mine, mine.containers[0].id, mine.current)
  assert.equal(C.joinBooks(mine, back).shipments.length, 3)
})

test('an edit of a container alone is saved', async () => {
  const sent = [], first = shared()
  const s = new CargoSync({ load: async () => ({ owner: 'a', revision: 1, book: JSON.parse(JSON.stringify(first)) }), save: async body => { sent.push(body.book); return { revision: 2 } }, blank: C.blankBook, read: C.readBook, discard: () => true }, 1, 1, 50)
  await s.load()
  s.edit(b => C.editContainer(b, 'c0', c => ({ ...c, seal: 'S-9' })))
  assert.equal(s.get().dirty, true)
  await s.flush()
  assert.equal(sent[0].containers[0].seal, 'S-9')
  assert.deepEqual([s.get().dirty, s.get().status], [false, 'saved'])
})

test('the container documents are printed with nothing cut', () => {
  const b = shared(), pdf = PDF.cargoPdf(K.BOX_DOCS.map(e => ({ doc: boxDoc(b, e.id), draft: true })), '2026-12-27')
  assert.ok(pdf.getNumberOfPages() >= K.BOX_DOCS.length)
  if (process.env.CARGO_PDF) writeFileSync(process.env.CARGO_PDF, Buffer.from(pdf.output('arraybuffer')))
})

test('shared costs are split by volume or weight, and the parts add up to the last cent', () => {
  // INV-12: 1.53 m³ and 362.5 kg, so its volume counts. INV-13: 1.53 m³ and 3,060 kg, so its weight counts, twice as much.
  const heavy = boxDeal({ invoiceNo: 'INV-13' }); heavy.packs[0].gross = '61.2'
  const at = (over, deals = [boxDeal(), heavy]) => { const b = shared(over, deals); return K.splitCosts(b.containers[0], K.loads(b.containers[0], b)) }
  const rows = x => x.shares.map(s => [s.units, s.percent, s.amount])
  const wm = at({ cost: '1000', costOther: '0.01' })
  assert.deepEqual(rows(wm), [['1.530 m³', '33.33%', '333.34'], ['3.060 m³', '66.67%', '666.67']])
  assert.equal(wm.total, '1,000.01')
  assert.deepEqual(rows(at({ cost: '100', split: 'volume' })).map(r => r[2]), ['50.00', '50.00'])
  assert.deepEqual(rows(at({ cost: '100', split: 'weight' })), [['362.5 kg', '10.59%', '10.59'], ['3,060 kg', '89.41%', '89.41']])
  const three = at({ cost: '100', currency: 'JPY' }, ['A', 'B', 'C'].map(n => boxDeal({ invoiceNo: n })))
  assert.deepEqual(three.shares.map(s => s.amount), ['34', '33', '33'])            // equal parts: the first takes what is left
  assert.deepEqual(three.shares.map(s => s.percent), ['33.34%', '33.33%', '33.33%'])
  assert.deepEqual(rows(at({ cost: '7' }, [boxDeal()])).map(r => r[2]), ['7.00'])
})

test('the split says what it lacks, and never reaches a document', () => {
  const at = (over, deals) => { const b = shared(over, deals); return K.splitCosts(b.containers[0], K.loads(b.containers[0], b)) }
  const noSize = boxDeal({ invoiceNo: 'INV-13' }); noSize.packs[0].h = ''
  for (const [x, re] of [[at({}), /Type the costs/], [at({ cost: '1,000' }), /cannot read/], [at({ cost: '1.5', currency: 'JPY' }), /cannot read/], [at({ cost: '5' }, [boxDeal(), noSize]), /first: INV-13/], [at({ cost: '5' }, []), /Add a shipment/]]) { assert.match(x.problem, re); assert.deepEqual(x.shares, []) }
  assert.equal(at({ cost: '5', split: 'weight' }, [boxDeal(), noSize]).problem, '')  // sizes are not needed for this one
  const b = shared({ cost: '98765.43', costOther: '12.34', currency: 'CHF' }), plain = shared()
  for (const e of K.BOX_DOCS) assert.deepEqual(boxDoc(b, e.id), boxDoc(plain, e.id), e.id)
  const back = C.readBook(JSON.parse(JSON.stringify(b))).containers[0]
  assert.deepEqual([back.cost, back.costOther, back.currency, back.split], ['98765.43', '12.34', 'CHF', 'wm'])
  const odd = C.readBook({ ...JSON.parse(JSON.stringify(b)), containers: [{ items: [], currency: '__proto__', split: 'x' }] }).containers[0]
  assert.deepEqual([odd.currency, odd.split], ['USD', 'wm'])
})

test('a tick on the VGM of a weighed container goes when the load behind it changes, not when the page is reloaded', () => {
  let b = shared({ method: 'scale', weighed: '3115' })
  const vgm = x => K.boxState(x.containers[0], x, 'vgm'), before = vgm(b).doc
  b = C.editContainer(b, 'c0', c => ({ ...c, agreed: { vgm: vgm(b).mark } }))
  assert.equal(vgm(b).final, true)
  assert.equal(vgm(C.readBook(JSON.parse(JSON.stringify(b)))).final, true)
  const heavier = C.editShipment(b, 's1', d => ({ ...d, packs: d.packs.map((p, i) => (i ? p : { ...p, gross: '7.5' })) }))
  assert.deepEqual(vgm(heavier).doc, before)                                     // the document itself says the same
  assert.deepEqual([vgm(heavier).agreed, vgm(heavier).final], ['changed', false])
  assert.equal(vgm(C.editShipment(b, 's1', d => ({ ...d, discount: '1' }))).final, true)      // a price is not in the load
  assert.equal(vgm(C.editContainer(b, 'c0', c => ({ ...c, cost: '900' }))).final, true)
})

test('an item without packing stops the documents and the split of the freight', () => {
  let b = shared({ cost: '100' })
  b = C.editShipment(b, 's1', d => ({ ...d, lines: [...d.lines, { ...d.lines[0], id: 'extra', name: 'Steel hooks' }] }))
  const n = b.shipments[1].deal.lines.length
  assert.match(boxErrors(b).join(), new RegExp(`INV-13, item ${n}: no package holds it`))
  for (const e of K.BOX_DOCS) assert.ok(K.boxState(b.containers[0], b, e.id).errors.length, e.id)
  assert.match(K.splitCosts(b.containers[0], K.loads(b.containers[0], b)).problem, /first: INV-13/)
})

test('only the documents that show the ports ask for them', () => {
  const b = shared({ loading: '', discharge: '' }), asks = K.BOX_DOCS.filter(e => boxDoc(b, e.id).missing.includes('place of loading')).map(e => e.id)
  assert.deepEqual(asks, ['plan', 'manifest', 'master'])
  for (const id of ['receiving', 'vgm']) assert.deepEqual(boxDoc(b, id).missing, [], id)
})

test('a shipment moved to another container keeps its house bill and dangerous goods mark', () => {
  let b = C.addContainer(shared(), { ...C.blankContainer(), id: 'c1' })
  b = C.editContainer(b, 'c0', c => ({ ...c, items: c.items.map(i => ({ ...i, danger: i.shipment === 's1' })) }))
  b = C.putIn(b, 'c1', 's1')
  assert.deepEqual(b.containers.map(c => c.items), [[{ shipment: 's0', house: 'HB-1', danger: false }], [{ shipment: 's1', house: 'HB-2', danger: true }]])
})

test('a scale reading counts only when the container is weighed, and does not hide a cargo that is too heavy', () => {
  assert.match(boxErrors(shared({ method: 'scale', weighed: 'abc' })).join(), /Weight of the packed container/)
  assert.deepEqual(boxErrors(shared({ method: 'sum', weighed: 'abc' })), [])
  const light = shared({ method: 'scale', weighed: '2900', maxGross: '3000' })            // the papers add up to 3,115 kg
  assert.deepEqual(boxErrors(light), ['The scale shows less, but the cargo, dunnage and empty container add up to 3,115 kg. Its highest gross weight is 3,000 kg.'])
  assert.ok(text(boxDoc(light, 'vgm')).includes('2,900 kg'))                              // the scale still gives the verified mass
  assert.equal(boxErrors(shared({ method: 'scale', weighed: '3100', maxGross: '3000' })).length, 1)
})

test('a container number that is not complete stops the documents, an empty one is only missing', () => {
  const same = (n, over = {}) => shared({ container: n, ...over }, [boxDeal({ container: n }), boxDeal({ container: n, invoiceNo: 'INV-13' })])
  assert.match(boxErrors(same('MSCU123456')).join(), /usual form/)
  assert.deepEqual(boxErrors(same('')), [])
  const swap = same('EXAD 123456-1', { size: 'other' })                                   // a swap body: another code, so only a note
  assert.deepEqual(boxErrors(swap), []); assert.match(boxNotes(swap), /usual form/)
})
