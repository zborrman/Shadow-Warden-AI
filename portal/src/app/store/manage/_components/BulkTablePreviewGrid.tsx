'use client'
// Help Assistant step 2a (PR-HA2a): paste a product or shipping-zone table, review every row, apply
// the ones you tick. English only, like the rest of the store editor.
//
// Nothing is saved until "Apply Selected Changes". A row the store's rules refuse cannot be ticked.
// An existing product's stock changes only when you tick "Update stock" on its row, and then by the
// difference from the stock the draft saw: a sale or a hold since then makes the apply stop (409).
// Removed shipping zones are their own rows, so you see every zone that would go. The draft in
// progress stays in this browser tab (sessionStorage), never on the server.
import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, Check, Loader2, Table2 } from 'lucide-react'
import { Button } from '@/components/ui'
import { fromMinor } from '@/lib/money'
import { readStored, removeStored, writeStored } from '@/lib/sessionDraft'
import { simulateZones, zonesAfter } from '@/lib/zoneSimulation'
import {
  errorMessage, storeApi, type HelpProductRow, type HelpTablePlan, type HelpTableRubric, type HelpZoneRow,
  type Store,
} from '@/lib/storeApi'

const BOX = 'rounded-xl border border-white/10 bg-dark-800 p-4'
const FIELD = 'w-full rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white placeholder:text-slate-500'
const PILL = 'inline-block rounded-md border px-1.5 py-0.5 text-[11px]'
const ERR = `${PILL} border-red-400/30 bg-red-400/10 text-red-300`
const WARN = `${PILL} border-amber-400/30 bg-amber-400/10 text-amber-300`

const LABEL: Record<HelpTableRubric, string> = {
  products_bulk_table: 'Products (up to 50 rows)', shipping_zones_table: 'Shipping zones',
}
const PLACEHOLDER: Record<HelpTableRubric, string> = {
  products_bulk_table: 'sku,title,price,stock,gtin\nPNT-01,Matte wall paint 750 ml,12.50,40,4006381333931',
  shipping_zones_table: 'name,countries,currency,rate,free over,duty,days\nDomestic,US,USD,5.00,75,0,2-4\nWorld,*,USD,19.00,,0,6-12',
}
const REVIEW: Record<string, string> = {
  refunded_check_stock: 'Refund, count stock', refunded_check_return: 'Refund, check return',
  partially_refunded_check_return: 'Partial refund', disputed_check_shipment: 'Disputed after shipping',
  disputed_on_hold: 'Disputed, held', stock_count_needed: 'Count stock',
}

interface TableDraft {
  rubric: HelpTableRubric
  /** The product a checklist item named: a one-row paste updates it even when it has no SKU. */
  target?: string
  /** Its name and value chips, kept with the draft so a reload still shows which product it is for. */
  targetLabel?: string
  chips?: string[]
  input: string
  replaceExisting: boolean
  plan: HelpTablePlan | null
  picked: number[]
  stockRows: number[]
  key: string
}
const EMPTY: TableDraft = { rubric: 'products_bulk_table', input: '', replaceExisting: false, plan: null, picked: [], stockRows: [], key: '' }

function newKey() {
  return `hat-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
}

const PRODUCT_KEYS = ['action', 'product_id', 'expected_revision', 'base_stock', 'title', 'sku', 'gtin', 'price',
  'currency', 'stock_qty', 'category_slug'] as const
const ZONE_KEYS = ['action', 'zone_id', 'name', 'countries', 'currency', 'rate', 'free_over', 'duty_pct', 'min_days',
  'max_days'] as const

function pick<T extends object>(row: T, keys: readonly string[]): Record<string, unknown> {
  const r = row as Record<string, unknown>
  return Object.fromEntries(keys.filter(k => r[k] !== undefined && r[k] !== null).map(k => [k, r[k]]))
}

/** A checklist item that opens this panel: which table, which product, and how to start the box. */
export interface TablePreset { rubric: HelpTableRubric; target: string; input: string; label: string; chips: string[]; nonce: number }

export function HelpTablesPanel({ store, storageKey, preset }: { store: Store; storageKey: string; preset?: TablePreset | null }) {
  const qc = useQueryClient()
  const key = storageKey ? `${storageKey}:table` : ''
  const [d, setD] = useState<TableDraft>(EMPTY)
  const [loaded, setLoaded] = useState(false)
  // Every change of what the draft is for bumps the generation; a read answers only the generation
  // that asked, so a late answer for product A never fills a draft opened for product B.
  const gen = useRef(0)
  const forItem = d.target ? (d.targetLabel || 'the product this item names') : ''
  const chips = d.target ? (d.chips ?? []) : []

  useEffect(() => {  // a "Fix with Assistant" click starts a fresh draft for that item
    if (!preset) return
    gen.current += 1
    setD({ ...EMPTY, rubric: preset.rubric, target: preset.target, targetLabel: preset.label, chips: preset.chips,
           input: preset.input })
    document.getElementById('help-tables')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }, [preset])

  useEffect(() => {
    if (!key || loaded) return
    try {
      const raw = readStored(key)
      if (raw) {
        const saved = { ...EMPTY, ...JSON.parse(raw) } as TableDraft
        // A target with no saved label is never kept hidden: the draft goes back to any product.
        setD(saved.target && !saved.targetLabel ? { ...saved, target: '', chips: [], plan: null } : saved)
      }
    } catch { removeStored(key) /* a broken entry starts a fresh draft */ }
    setLoaded(true)
  }, [key, loaded])
  useEffect(() => {
    if (key && loaded) writeStored(key, d)
  }, [key, loaded, d])

  // A read answers the (table, product, generation) it was asked for; one that arrives after the
  // seller switched table or product, or asked again, is dropped.
  const plan = useMutation({
    mutationFn: (v: { rubric: HelpTableRubric; target: string; gen: number }) => storeApi.helpTablePlan(store.id, {
      rubric: v.rubric, merchant_input: d.input,
      ...(v.rubric === 'products_bulk_table' && v.target ? { target_id: v.target } : {}),
      answers: v.rubric === 'shipping_zones_table' && d.replaceExisting ? { replace_existing: 'yes' } : {},
    }),
    onSuccess: (p, v) => setD(x => (v.gen !== gen.current || x.rubric !== v.rubric || (x.target ?? '') !== v.target) ? x : ({
      ...x, plan: p, key: newKey(),
      picked: p.rows.filter(r => r.selected_default && r.ok).map(r => r.row),
      stockRows: p.rubric === 'products_bulk_table'
        ? (p.rows as HelpProductRow[]).filter(r => r.apply_stock_qty).map(r => r.row) : [],
    })),
    onError: e => toast.error(errorMessage(e)),
  })
  const apply = useMutation({
    mutationFn: (_key: string) => {
      const p = d.plan!
      const chosen = p.rows.filter(r => d.picked.includes(r.row))
      if (p.rubric === 'products_bulk_table') {
        return storeApi.helpTableApply(store.id, {
          rubric: p.rubric, idempotency_key: d.key,
          product_rows: (chosen as HelpProductRow[]).map(r => ({
            ...pick(r, PRODUCT_KEYS), apply_stock_qty: d.stockRows.includes(r.row),
          })),
        })
      }
      return storeApi.helpTableApply(store.id, {
        rubric: p.rubric, idempotency_key: d.key, expected_revision: p.expected_revision,
        zone_rows: (chosen as HelpZoneRow[]).map(r => pick(r, ZONE_KEYS)),
      })
    },
    onSuccess: (r, applied) => {
      toast.success(r.replayed ? 'These rows were already applied.'
        : `Applied: ${[r.created ? `${r.created} created` : '', r.updated ? `${r.updated} updated` : '',
          r.retired ? `${r.retired} retired` : ''].filter(Boolean).join(', ') || 'no change'}.`)
      setD(x => (x.key === applied ? { ...x, plan: null, picked: [], stockRows: [], key: '' } : x))
      for (const k of ['help-audit', 'm2m-products', 'm2m-zones', 'm2m-catalog']) {
        qc.invalidateQueries({ queryKey: [k, store.id] })
      }
    },
    onError: e => toast.error(errorMessage(e)),
  })

  // Other rows or other stock ticks are another request: they get their own idempotency key.
  const toggle = (list: 'picked' | 'stockRows', row: number) =>
    setD(x => ({ ...x, key: newKey(), [list]: x[list].includes(row) ? x[list].filter(n => n !== row) : [...x[list], row] }))

  const read = () => { gen.current += 1; plan.mutate({ rubric: d.rubric, target: d.target ?? '', gen: gen.current }) }
  const p = d.plan
  // The zone dry run for the rows ticked now, not the ones the draft started with.
  const sim = useMemo(() => {
    if (!p?.simulation || p.rubric !== 'shipping_zones_table') return p?.simulation
    return simulateZones(p.simulation, zonesAfter(p.rows as HelpZoneRow[], d.picked))
  }, [p, d.picked])
  const errorFinding = sim?.findings.some(f => f.level === 'error') ?? false
  const canApply = !!p && d.picked.length > 0 && !apply.isPending && !errorFinding

  return (
    <section id="help-tables" aria-labelledby="tables" className={BOX}>
      <h3 id="tables" className="flex items-center gap-2 text-sm font-medium text-white">
        <Table2 className="h-4 w-4 text-brand-300" aria-hidden /> Paste a table
      </h3>
      <p className="mt-1 text-xs text-slate-400">
        Copy rows from a spreadsheet or a supplier list, or type one product&apos;s facts as lines such as
        “GTIN: 4006381333931”. A first line naming the columns is read without AI. Prices, codes and
        quantities must appear in what you paste.
      </p>
      {forItem && (
        <p className="mt-2 flex flex-wrap items-center gap-2 rounded-lg border border-white/10 bg-white/[0.04] px-3 py-2 text-xs text-slate-300">
          <span>For: <strong className="text-slate-100">{forItem}</strong></span>
          <button type="button" className="text-slate-400 underline underline-offset-2 hover:text-slate-200"
                  onClick={() => { gen.current += 1; setD(x => ({ ...x, target: '', targetLabel: '', chips: [], plan: null })) }}>
            Draft for any product instead
          </button>
        </p>
      )}
      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <label className="text-xs text-slate-400">What the table holds
          <select className={`${FIELD} mt-1`} value={d.rubric}
                  onChange={e => { gen.current += 1; setD({ ...EMPTY, rubric: e.target.value as HelpTableRubric }) }}>
            {(Object.keys(LABEL) as HelpTableRubric[]).map(r => <option key={r} value={r}>{LABEL[r]}</option>)}
          </select>
        </label>
        {d.rubric === 'shipping_zones_table' && (
          <label className="flex items-end gap-2 pb-2 text-xs text-slate-300">
            <input type="checkbox" checked={d.replaceExisting}
                   onChange={e => setD(x => ({ ...x, replaceExisting: e.target.checked, plan: null }))} />
            Replace zones not in this table (each removal is shown before you apply)
          </label>
        )}
      </div>
      <label className="mt-3 block text-xs text-slate-400">Table
        <textarea className={`${FIELD} mt-1 min-h-32 font-mono`} maxLength={20000} value={d.input}
                  placeholder={PLACEHOLDER[d.rubric]} onChange={e => setD(x => ({ ...x, input: e.target.value }))} />
      </label>
      {chips.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1.5" aria-label="Values from your store">
          {chips.map(c => (
            <button key={c} type="button" onClick={() => setD(x => ({ ...x, input: c, plan: null }))}
                    className="rounded-full border border-white/15 px-2.5 py-1 font-mono text-xs text-slate-300 hover:border-brand-400/50 hover:text-slate-100">
              {c}
            </button>
          ))}
        </div>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={read} disabled={plan.isPending || !d.input.trim()}>
          {plan.isPending ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" aria-hidden /> : null}
          {p ? 'Read again' : 'Read table'}
        </Button>
        {p && <span className="text-xs text-slate-500">
          {p.mode === 'LLM' ? 'Read with AI; every figure was checked against your text.' : 'Read from the header row (no AI).'}
        </span>}
      </div>
      {p && <BulkTablePreviewGrid plan={p} sim={sim} picked={d.picked} stockRows={d.stockRows}
                                  onToggle={row => toggle('picked', row)} onToggleStock={row => toggle('stockRows', row)} />}
      {p && (
        <Button className="mt-3" onClick={() => apply.mutate(d.key)} disabled={!canApply}>
          {apply.isPending ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" aria-hidden /> : <Check className="mr-1.5 h-4 w-4" aria-hidden />}
          Apply Selected Changes
        </Button>
      )}
    </section>
  )
}

function Notes({ row }: { row: HelpProductRow | HelpZoneRow }) {
  if (!row.errors.length && !row.warnings.length && !row.missing_facts.length) return null
  return (
    <div className="mt-1 flex flex-wrap gap-1">
      {row.errors.map(e => <span key={e} className={ERR}>{e}</span>)}
      {row.missing_facts.map(m => <span key={m} className={WARN}>{m}</span>)}
      {row.warnings.map(w => <span key={w} className={WARN}>{w}</span>)}
    </div>
  )
}

export function BulkTablePreviewGrid({ plan, sim, picked, stockRows, onToggle, onToggleStock }: {
  plan: HelpTablePlan; sim?: HelpTablePlan['simulation']; picked: number[]; stockRows: number[]
  onToggle: (row: number) => void; onToggleStock: (row: number) => void
}) {
  if (plan.rows.length === 0) return <p className="mt-3 text-sm text-slate-400">No rows were found in the table.</p>
  if (plan.rubric === 'products_bulk_table') {
    const rows = plan.rows as HelpProductRow[]
    return (
      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-400">
            <tr>
              <th className="py-1 pr-2"><span className="sr-only">Apply</span></th>
              <th className="pr-3">Row</th><th className="pr-3">SKU</th><th className="pr-3">Title</th>
              <th className="pr-3">Price</th><th className="pr-3">Stock</th><th className="pr-3">GTIN</th>
              <th className="pr-3">Category</th>
            </tr>
          </thead>
          <tbody className="align-top text-slate-300">
            {rows.map(r => {
              const cur = r.current
              const reviews = r.review_states ?? []
              return (
                <tr key={r.row} className="border-t border-white/5">
                  <td className="py-2 pr-2">
                    <input type="checkbox" aria-label={`Apply row ${r.row}`} disabled={!r.ok}
                           checked={r.ok && picked.includes(r.row)} onChange={() => onToggle(r.row)} />
                  </td>
                  <td className="py-2 pr-3">
                    <span className={`${PILL} ${r.action === 'CREATE' ? 'border-emerald-400/30 text-emerald-300' : 'border-sky-400/30 text-sky-300'}`}>
                      {r.action === 'CREATE' ? 'New' : 'Update'}
                    </span>
                  </td>
                  <td className="py-2 pr-3 font-mono">{r.sku || '—'}</td>
                  <td className="max-w-[16rem] py-2 pr-3">
                    {cur && r.title && cur.title !== r.title && <span className="block text-slate-500 line-through">{cur.title}</span>}
                    {r.title || cur?.title || '—'}
                    <Notes row={r} />
                  </td>
                  <td className="py-2 pr-3 whitespace-nowrap">
                    {cur && cur.price_minor !== null && r.price && <span className="block text-slate-500">{fromMinor(cur.price_minor, cur.currency)} {cur.currency}</span>}
                    {r.price ? `${r.price} ${r.currency || cur?.currency || 'USD'}` : '—'}
                  </td>
                  <td className="py-2 pr-3 whitespace-nowrap">
                    {r.action === 'UPDATE' && cur ? (
                      <>
                        <span className="block text-slate-500">now {cur.stock_qty}{r.reserved ? ` (${r.reserved} held)` : ''}</span>
                        {r.stock_qty !== null && (
                          <label className="mt-1 flex items-center gap-1">
                            <input type="checkbox" disabled={!r.ok} checked={stockRows.includes(r.row)}
                                   onChange={() => onToggleStock(r.row)} />
                            Update stock to {r.stock_qty}
                          </label>
                        )}
                        {(reviews.length > 0 || r.reserved > 0) && (
                          <span className={`${WARN} mt-1 inline-flex items-center gap-1`}>
                            <AlertTriangle className="h-3 w-3" aria-hidden />
                            {[...(r.reserved ? ['Open holds'] : []), ...reviews.map(s => REVIEW[s] ?? s)].join(' · ')}
                          </span>
                        )}
                      </>
                    ) : (r.stock_qty ?? '—')}
                  </td>
                  <td className="py-2 pr-3 font-mono">{r.gtin || cur?.gtin || '—'}</td>
                  <td className="py-2 pr-3 font-mono">
                    {cur && r.category_slug && (cur.category_slug ?? '') !== r.category_slug && (
                      <span className="block text-slate-500 line-through">{cur.category_slug || 'none'}</span>
                    )}
                    {r.category_slug || cur?.category_slug || '—'}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
        <p className="mt-1 text-xs text-slate-500">
          An update never changes stock unless you tick “Update stock”. Rows with an error cannot be applied.
        </p>
      </div>
    )
  }
  const rows = plan.rows as HelpZoneRow[]
  return (
    <div className="mt-4 space-y-3">
      {sim && (
        <div className="rounded-lg border border-white/10 bg-dark-900 p-3 text-xs" role="status">
          <p className="font-medium text-slate-200">How buyers would be quoted with the rows ticked now ({sim.default_currency} is the store currency)</p>
          <ul className="mt-1 grid gap-x-4 gap-y-0.5 text-slate-400 sm:grid-cols-2">
            {sim.quotes.filter(q => q.currency === sim.default_currency).map(q => (
              <li key={`${q.country}-${q.currency}`}>
                <span className="font-mono text-slate-300">{q.country === '*' ? 'Rest of world' : q.country}</span>{' → '}
                {q.zone ? `${q.zone}: ${fromMinor(q.shipping_minor ?? 0, q.currency)} ${q.currency}`
                  + (q.duty_bps ? `, duty estimate ${(q.duty_bps / 100).toString()}%` : '') : 'no quote'}
              </li>
            ))}
          </ul>
          {sim.findings.map(f => (
            <p key={f.message} className={`mt-1 flex gap-1 ${f.level === 'error' ? 'text-red-300' : 'text-amber-300'}`}>
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden />{f.message}
            </p>
          ))}
          <p className="mt-1 text-slate-500">{sim.note}</p>
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-400">
            <tr>
              <th className="py-1 pr-2"><span className="sr-only">Apply</span></th>
              <th className="pr-3">Change</th><th className="pr-3">Zone</th><th className="pr-3">Countries</th>
              <th className="pr-3">Rate</th><th className="pr-3">Free over</th><th className="pr-3">Duty</th><th>Days</th>
            </tr>
          </thead>
          <tbody className="align-top text-slate-300">
            {rows.map(r => (
              <tr key={r.row} className={`border-t border-white/5 ${r.action === 'REMOVE' ? 'text-slate-500' : ''}`}>
                <td className="py-2 pr-2">
                  <input type="checkbox" aria-label={`Apply row ${r.row}`} disabled={!r.ok}
                         checked={r.ok && picked.includes(r.row)} onChange={() => onToggle(r.row)} />
                </td>
                <td className="py-2 pr-3">
                  <span className={`${PILL} ${r.action === 'REMOVE' ? 'border-red-400/30 text-red-300'
                    : r.action === 'REPLACE' ? 'border-sky-400/30 text-sky-300' : 'border-emerald-400/30 text-emerald-300'}`}>
                    {r.action === 'REMOVE' ? 'Remove' : r.action === 'REPLACE' ? 'Replace' : 'New'}
                  </span>
                </td>
                <td className="max-w-[14rem] py-2 pr-3">{r.name || '—'}<Notes row={r} /></td>
                <td className="py-2 pr-3 font-mono">{r.countries.join(', ') || '—'}</td>
                <td className="py-2 pr-3 whitespace-nowrap">{r.action === 'REMOVE' ? '—' : `${r.rate || '—'} ${r.currency}`}</td>
                <td className="py-2 pr-3">{r.free_over || '—'}</td>
                <td className="py-2 pr-3">{r.duty_pct ? `${r.duty_pct}%` : '—'}</td>
                <td className="py-2">{r.action === 'REMOVE' ? '—' : `${r.min_days}–${r.max_days}`}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-1 text-xs text-slate-500">
          A zone is never edited in place: “Replace” retires the old zone and adds the new one in the same step.
        </p>
      </div>
    </div>
  )
}
