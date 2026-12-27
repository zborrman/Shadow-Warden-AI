'use client'
// The one form every document is made from.
import { useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import {
  BALANCES, BL_KINDS, CISG, CURRENCIES, LIMITS, MODES, PAYMENTS, PRODUCT_PAPERS, TERMS, blankLine, blankPack, dropPacks, kilos, lineTotal, money, packing, scaled,
  type Deal, type Line, type Pack, type Party,
} from '@/lib/cargoDocs'
import { Area, Box, Field, Grid, Pick, Tick } from './fields'
import { Incoterms } from './incoterms'

type Change = (f: (d: Deal) => Deal) => void
type P = { deal: Deal; change: Change }
type TextKey = { [K in keyof Deal]: Deal[K] extends string ? K : never }[keyof Deal]

const unread = (v: string, places: number) => !!v.trim() && scaled(v, places) === null

function Who({ deal, change, side, title }: P & { side: 'seller' | 'buyer' | 'consignee'; title: string }) {
  const p = deal[side], put = (k: keyof Party) => (v: string) => change(d => ({ ...d, [side]: { ...d[side], [k]: v } }))
  return (
    <fieldset className="min-w-0 space-y-3">
      <legend className="text-sm font-medium text-slate-100">{title}</legend>
      <Field label="Full legal name" value={p.name} onChange={put('name')} />
      <Area label="Address" rows={2} value={p.address} onChange={put('address')} />
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Country" value={p.country} onChange={put('country')} />
        <Field label="Tax or registration no." value={p.taxId} onChange={put('taxId')} />
        <Field label="Contact person" value={p.contact} onChange={put('contact')} />
        <Field label="Phone" type="tel" value={p.phone} onChange={put('phone')} />
      </div>
      <Field label="Email" type="email" value={p.email} onChange={put('email')} />
    </fieldset>
  )
}

export function Details({ deal, change }: P) {
  const set = (k: TextKey) => (v: string) => change(d => ({ ...d, [k]: v }))
  const text = (k: TextKey, label: string, more: { type?: 'date'; help?: string; places?: number } = {}) => (
    <Field label={label} value={deal[k]} onChange={set(k)} type={more.type} numeric={more.places !== undefined}
           bad={more.places !== undefined && unread(deal[k], more.places)} help={more.help} />
  )
  const line = (id: string, v: Partial<Line>) => change(d => ({ ...d, lines: d.lines.map(l => (l.id === id ? { ...l, ...v } : l)) }))
  const pack = (id: string, v: Partial<Pack>) => change(d => ({ ...d, packs: d.packs.map(k => (k.id === id ? { ...k, ...v } : k)) }))
  const t = TERMS[deal.term], work = packing(deal)
  // The row that could not be removed, because its marks and those of the next one do not fit in one field.
  const [stuck, setStuck] = useState('')
  const remove = (id: string, gone: (k: Pack) => boolean, more?: (d: Deal) => Partial<Deal>) => {
    if (!dropPacks(deal.packs, gone)) { setStuck(id); return }
    setStuck('')
    change(d => { const packs = dropPacks(d.packs, gone); return packs ? { ...d, ...more?.(d), packs } : d })
  }
  const Stuck = ({ id }: { id: string }) => (stuck === id ? <p className="text-sm text-red-400" role="alert">Not removed: its marks go to the next row in the same packages, and together they are too long. Shorten the marks of one of the rows first.</p> : null)
  const Drop = ({ what, onClick }: { what: string; onClick: () => void }) => (
    <button type="button" className="btn-secondary" aria-label={`Remove ${what}`} onClick={onClick}><Trash2 className="h-4 w-4" aria-hidden /></button>
  )

  return (
    <div className="space-y-5">
      <Panel title="Seller and buyer">
        <Box>
          <Pick label="In this deal, my company is the" value={deal.role} onChange={v => change(d => ({ ...d, role: v === 'buyer' ? 'buyer' : 'seller' }))}
                options={[['seller', 'Seller (exporter)'], ['buyer', 'Buyer (importer)']]} help="You can issue the final version of your own documents only. For the other side you make drafts." />
          <div className="grid gap-6 md:grid-cols-2">
            <Who deal={deal} change={change} side="seller" title="Seller" />
            <Who deal={deal} change={change} side="buyer" title="Buyer" />
          </div>
          <Tick label="The goods go to the buyer’s address" checked={deal.consigneeIsBuyer} onChange={v => change(d => ({ ...d, consigneeIsBuyer: v }))} />
          {!deal.consigneeIsBuyer && <Who deal={deal} change={change} side="consignee" title="Consignee, who receives the goods" />}
          <Area label="Notify party on arrival (optional)" rows={2} value={deal.notify} onChange={set('notify')} />
        </Box>
      </Panel>

      <Panel title="Numbers and dates">
        <Box><Grid>
          {text('contractNo', 'Contract no.')}{text('contractDate', 'Contract date', { type: 'date' })}{text('contractPlace', 'Place of signing (optional)')}
          {text('poNo', 'Purchase order no.')}{text('poDate', 'Order date', { type: 'date' })}
          {text('proformaNo', 'Proforma no.')}{text('proformaDate', 'Proforma date', { type: 'date' })}{text('proformaValid', 'Proforma valid until', { type: 'date' })}
          {text('invoiceNo', 'Invoice no.')}{text('invoiceDate', 'Invoice date', { type: 'date' })}
        </Grid></Box>
      </Panel>

      <Panel title="Goods and price">
        <Box>
          <Pick label="Currency" value={deal.currency} onChange={set('currency')} options={Object.keys(CURRENCIES).map(c => [c, c] as const)} />
          {deal.lines.map((l, i) => {
            const sum = lineTotal(l, deal)
            return (
              <fieldset key={l.id} className="space-y-3 border-t border-white/[0.06] pt-3">
                <legend className="sr-only">Item {i + 1}</legend>
                <div className="flex items-end gap-2">
                  <div className="min-w-0 flex-1"><Field label={`Item ${i + 1}, description`} max={600} value={l.name} onChange={v => line(l.id, { name: v })} /></div>
                  {deal.lines.length > 1 && <Drop what={`item ${i + 1}`} onClick={() => remove(l.id, k => k.line === l.id, d => ({ lines: d.lines.filter(x => x.id !== l.id) }))} />}
                </div>
                <Stuck id={l.id} />
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
                  <Field label="Item no." value={l.sku} onChange={v => line(l.id, { sku: v })} />
                  <Field label="HS code" value={l.hs} max={20} onChange={v => line(l.id, { hs: v })} />
                  <Field label="Country of origin" value={l.origin} onChange={v => line(l.id, { origin: v })} />
                  <Field label="Quantity" numeric value={l.qty} bad={unread(l.qty, 3)} onChange={v => line(l.id, { qty: v })} />
                  <Field label="Unit" value={l.unit} max={20} onChange={v => line(l.id, { unit: v })} />
                  <Field label={`Price per unit, ${deal.currency}`} numeric value={l.price} bad={unread(l.price, 4)} onChange={v => line(l.id, { price: v })} />
                </div>
                {sum !== null && <p className="text-right text-sm tabular-nums text-slate-200">{money(sum, deal)} {deal.currency}</p>}
              </fieldset>
            )
          })}
          <button type="button" className="btn-secondary" disabled={deal.lines.length >= LIMITS.lines}
                  onClick={() => change(d => { const l = blankLine(); return { ...d, lines: [...d.lines, l], packs: d.packs.length < LIMITS.packs ? [...d.packs, blankPack(l.id)] : d.packs } })}>
            <Plus className="h-4 w-4" aria-hidden />Add an item
          </button>
          <Grid>{text('discount', 'Discount (optional)', { places: CURRENCIES[deal.currency] })}{text('freight', 'Freight on the invoice (optional)', { places: CURRENCIES[deal.currency] })}{text('insurance', 'Insurance on the invoice (optional)', { places: CURRENCIES[deal.currency] })}</Grid>
          <p className="text-xs text-slate-400">Use the same description everywhere, word for word. The HS code decides the duty: confirm it with your customs broker.</p>
        </Box>
      </Panel>

      <Panel title="Packing">
        <Box>
          <p className="text-sm text-slate-300">One row is a group of identical packages. Weights and sizes are for one package.</p>
          {work.rows.map(({ pack: k, range, gross, pieces }, i) => (
            <fieldset key={k.id} className="space-y-3 border-t border-white/[0.06] pt-3">
              <legend className="sr-only">Packing row {i + 1}</legend>
              <div className="flex items-end gap-2">
                <div className="min-w-0 flex-1">
                  <Pick label={`Row ${i + 1}, item`} value={k.line} onChange={v => pack(k.id, { line: v })}
                        options={[...(k.line ? [] : [['', 'Choose an item'] as const]), ...deal.lines.map((l, j) => [l.id, `${j + 1}. ${l.name.trim().slice(0, 80) || 'No description yet'}`] as const)]} />
                </div>
                <Drop what={`packing row ${i + 1}`} onClick={() => remove(k.id, x => x.id === k.id)} />
              </div>
              <Stuck id={k.id} />
              {i > 0 && <Tick label="Inside the same packages as the row above" checked={k.shared} onChange={v => pack(k.id, { shared: v })} />}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {!k.shared && <Field label="Type" value={k.kind} max={40} onChange={v => pack(k.id, { kind: v })} />}
                {!k.shared && <Field label="Packages" numeric value={k.count} bad={unread(k.count, 0)} onChange={v => pack(k.id, { count: v })} />}
                <Field label="Quantity in each" numeric value={k.each} bad={unread(k.each, 3)} onChange={v => pack(k.id, { each: v })} />
                <Field label="Net weight, kg" numeric value={k.net} bad={unread(k.net, 3)} onChange={v => pack(k.id, { net: v })} />
                {!k.shared && <>
                  <Field label="Gross weight, kg" numeric value={k.gross} bad={unread(k.gross, 3)} onChange={v => pack(k.id, { gross: v })} />
                  <Field label="Length, cm" numeric value={k.l} bad={unread(k.l, 1)} onChange={v => pack(k.id, { l: v })} />
                  <Field label="Width, cm" numeric value={k.w} bad={unread(k.w, 1)} onChange={v => pack(k.id, { w: v })} />
                  <Field label="Height, cm" numeric value={k.h} bad={unread(k.h, 1)} onChange={v => pack(k.id, { h: v })} />
                </>}
              </div>
              <Field label="Marks and numbers (optional)" value={k.marks} onChange={v => pack(k.id, { marks: v })} />
              {pieces !== null && gross !== null && <p className="text-right text-sm tabular-nums text-slate-200">No. {range}{!k.shared && `, ${kilos(gross)} kg gross`}</p>}
            </fieldset>
          ))}
          <button type="button" className="btn-secondary" disabled={deal.packs.length >= LIMITS.packs} onClick={() => change(d => ({ ...d, packs: [...d.packs, blankPack(d.lines[0]?.id)] }))}>
            <Plus className="h-4 w-4" aria-hidden />Add a packing row
          </button>
          <Grid>{text('pallets', 'Pallets (optional)', { places: 0 })}{text('palletKg', 'Weight of an empty pallet, kg', { places: 3 })}</Grid>
        </Box>
      </Panel>

      <Panel title="Delivery and transport">
        <Box>
          <Grid>
            <Pick label="Incoterms® 2020 rule" value={deal.term} onChange={set('term')} options={Object.entries(TERMS).map(([k, v]) => [k, `${k}, ${v.name}`] as const)} />
            {text('place', t.place, { help: 'As exact as you can: the port, or the full address.' })}
            <Pick label="Transport" value={deal.mode} onChange={v => change(d => ({ ...d, mode: MODES.find(m => m[0] === v)?.[0] ?? d.mode }))} options={MODES} />
            {text('exportCountry', 'Country of export')}{text('importCountry', 'Country of import')}{text('shipDate', 'Shipment date', { type: 'date' })}
            {text('loading', 'Place or port of loading')}{text('discharge', 'Place or port of discharge')}{text('carrier', 'Carrier or forwarder (optional)')}
            {text('vessel', 'Vessel, flight or vehicle (optional)')}{text('container', 'Container no. (optional)')}{text('seal', 'Seal no. (optional)')}
            {(deal.mode === 'sea' || deal.mode === 'multi') && <Pick label="Sea transport document" value={deal.blKind} onChange={set('blKind')} options={BL_KINDS} help="Check your payment terms: a letter of credit usually names it." />}
          </Grid>
          <Incoterms deal={deal} choose={set('term')} />
        </Box>
      </Panel>

      <Panel title="Payment">
        <Box>
          <Grid>
            <Pick label="Payment terms" value={deal.payment} onChange={v => change(d => ({ ...d, payment: PAYMENTS.find(x => x[0] === v)?.[0] ?? d.payment }))} options={PAYMENTS} />
            {deal.payment === 'advance' && text('advancePct', 'Advance, percent', { places: 2 })}
            {deal.payment === 'advance' && <Pick label="Balance" value={deal.balance} onChange={set('balance')} options={BALANCES.map(b => [b, b] as const)} />}
            {(deal.payment === 'advance' || deal.payment === 'open') && text('payDays', 'Days to pay', { places: 0 })}
          </Grid>
          {deal.payment === 'other' && <Area label="Payment terms in your words" value={deal.payText} onChange={set('payText')} />}
          <Grid>{text('bankName', 'Seller’s bank')}{text('bankAccount', 'Seller’s account or IBAN')}{text('bankSwift', 'SWIFT/BIC')}</Grid>
        </Box>
      </Panel>

      <Panel title="Contract terms">
        <Box>
          <Grid>
            {text('law', 'Governing law, for example a country')}{text('forum', 'Court or arbitration that decides disputes')}
            <Pick label="UN sales convention (CISG)" value={deal.cisg} onChange={set('cisg')} options={CISG} help="Ask your lawyer which one suits you." />
            {text('claimDays', 'Days to report visible defects', { places: 0 })}{text('penaltyPct', 'Late delivery, percent a week (optional)', { places: 2 })}{deal.penaltyPct.trim() && text('penaltyCap', 'Late delivery, highest percent', { places: 2 })}
          </Grid>
          <Area label="Other terms and remarks (optional)" value={deal.extra} onChange={set('extra')} help="Printed on the contract, the invoices and the requests, also on those that go to the carrier. Leave prices out." />
        </Box>
      </Panel>

      <Panel title="Insurance, inspection and certificates">
        <Box>
          <Grid>{text('insuredPct', 'Insured share of the price, percent', { places: 2 })}{text('risks', t.insures ? 'Risks to cover (optional)' : 'Risks to cover', { help: 'For example Institute Cargo Clauses (A).' })}{text('inspector', 'Inspection company (optional)')}</Grid>
          <Area label="What to inspect before shipment" value={deal.inspectScope} onChange={set('inspectScope')} />
          <fieldset>
            <legend className="text-xs text-slate-400">Product documents to ask for</legend>
            <div className="grid gap-x-4 sm:grid-cols-2">
              {PRODUCT_PAPERS.map(x => <Tick key={x} label={x} checked={deal.papers.includes(x)} onChange={on => change(d => ({ ...d, papers: PRODUCT_PAPERS.filter(y => (y === x ? on : d.papers.includes(y))) }))} />)}
            </div>
          </fieldset>
        </Box>
      </Panel>
    </div>
  )
}
