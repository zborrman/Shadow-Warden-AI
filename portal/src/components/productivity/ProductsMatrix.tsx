'use client'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  ACTIONS, ACTION_LABEL, PRODUCTIVITY_KEY, money, productivityApi,
  type Action, type CategoryNode, type ProductRow, type WindowDays,
} from '@/lib/productivityApi'
import { Economics } from './Economics'
import { Cover, Failed, Grade, Loading, Meter, NoSku, Ring, ScorePop, card, control, quiet } from './parts'

type SortKey = 'title' | 'abc_grade' | 'revenue_minor' | 'units_sold' | 'current_stock' | 'sell_through_pct'
  | 'days_of_inventory' | 'ai_score' | 'productivity_score'

const COLUMNS: { key?: SortKey; label: string }[] = [
  { key: 'title', label: 'Product' }, { key: 'abc_grade', label: 'ABC' }, { key: 'revenue_minor', label: 'Sales' },
  { key: 'units_sold', label: 'Units' }, { key: 'current_stock', label: 'Stock' }, { key: 'sell_through_pct', label: 'STR' },
  { key: 'days_of_inventory', label: 'DOI' }, { label: 'COGS / lead' }, { key: 'ai_score', label: 'AI score' },
  { key: 'productivity_score', label: 'Score' }, { label: 'Action' },
]

// The action column stays in view while the rest scrolls: opaque, with an edge so nothing shows through.
const STICKY = 'sticky right-0 z-10 border-l border-white/10 bg-dark-800 min-w-[9.5rem] whitespace-nowrap shadow-[-6px_0_8px_-6px_rgba(0,0,0,0.25)]'

const flatten = (nodes: CategoryNode[]): CategoryNode[] => nodes.flatMap(n => [n, ...flatten(n.children)])

export function ProductsMatrix({ storeId, initialCategory = '', days, action, onAction, search, onSearch, onFix, onCategory, onReorder }: {
  storeId: string; initialCategory?: string; days: WindowDays; action: Action | ''; onAction: (a: Action | '') => void
  search: string; onSearch: (q: string) => void; onFix: (productId?: string) => void; onCategory: () => void; onReorder: () => void
}) {
  const [abc, setAbc] = useState('')
  const [category, setCategory] = useState(initialCategory)
  const [sort, setSort] = useState<{ key: SortKey; down: boolean }>({ key: 'revenue_minor', down: true })
  // Category membership is the server's: it knows the Smart and Hybrid rules.
  const data = useQuery({
    queryKey: [PRODUCTIVITY_KEY, 'products', storeId, days, category],
    queryFn: () => productivityApi.products(storeId, days, category),
  })
  const tree = useQuery({ queryKey: [PRODUCTIVITY_KEY, 'categories', storeId, days], queryFn: () => productivityApi.categories(storeId, days) })

  if (data.isLoading) return <Loading />
  if (data.isError || !data.data) return <Failed error={data.error} />
  const currency = data.data.currency
  const needle = search.trim().toLowerCase()
  const rows = data.data.products
    .filter(r => (!abc || r.abc_grade === abc) && (!action || r.recommended_action === action)
      && (!needle || r.title.toLowerCase().includes(needle) || r.sku.toLowerCase().includes(needle)))
    .sort((a, b) => {
      const x = a[sort.key], y = b[sort.key]
      if (x === null || y === null) return x === y ? 0 : x === null ? 1 : -1  // unknown always last
      const cmp = typeof x === 'string' ? x.localeCompare(String(y)) : x - (y as number)
      return sort.down ? -cmp : cmp
    })

  const act = (r: ProductRow) => {
    if (r.recommended_action === 'FIX_AI_BLOCKER') return <button type="button" className={quiet} onClick={() => onFix(r.product_id)}>Fix Profile →</button>
    if (r.recommended_action === 'CLEAR_DEAD_STOCK') return <button type="button" className={quiet} onClick={onCategory}>Open Category →</button>
    if (r.recommended_action === 'REORDER_URGENT') return <button type="button" className={quiet} onClick={onReorder}>Plan reorder →</button>
    return <span className="text-xs text-slate-400">{ACTION_LABEL[r.recommended_action]}</span>
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <select aria-label="ABC class" className={control} value={abc} onChange={e => setAbc(e.target.value)}>
          <option value="">All ABC classes</option>{['A', 'B', 'C'].map(g => <option key={g} value={g}>Class {g}</option>)}
        </select>
        <select aria-label="Action" className={control} value={action} onChange={e => onAction(e.target.value as Action | '')}>
          <option value="">All actions</option>{ACTIONS.map(a => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
        </select>
        <select aria-label="Category" className={control} value={category} onChange={e => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {flatten(tree.data?.tree ?? []).map(c => <option key={c.id} value={c.id}>{'— '.repeat(c.depth - 1)}{c.name}</option>)}
        </select>
        <input aria-label="Search products" placeholder="Search title or SKU" className={control} value={search} onChange={e => onSearch(e.target.value)} />
      </div>

      <div className={`${card} overflow-x-auto`}>
        <table className="w-full min-w-[1120px] text-left text-sm text-slate-300">
          <thead className="border-b border-white/10 text-xs uppercase tracking-wide text-slate-400">
            <tr>
              {COLUMNS.map(c => (
                <th key={c.label} scope="col"
                    className={`px-3 py-2 font-medium ${c.label === 'Action' ? STICKY : ''}`}
                    aria-sort={c.key === sort.key ? (sort.down ? 'descending' : 'ascending') : undefined}>
                  {c.key
                    ? <button type="button" className="uppercase" onClick={() => setSort(s => ({ key: c.key!, down: s.key === c.key ? !s.down : true }))}>
                        {c.label}{c.key === sort.key ? (sort.down ? ' ↓' : ' ↑') : ''}
                      </button>
                    : c.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.06]">
            {rows.map(r => (
              <tr key={r.product_id}>
                <td className="min-w-[14rem] max-w-[18rem] px-3 py-2">
                  <span className="block truncate font-medium text-slate-100" title={r.title}>{r.title}</span>
                  {r.sku ? <span className="block font-mono text-xs text-slate-400">{r.sku}</span> : <NoSku onOpen={() => onFix(r.product_id)} />}
                </td>
                <td className="px-3 py-2"><Grade grade={r.abc_grade} /></td>
                <td className="px-3 py-2 tabular-nums">{money(r.revenue_minor, currency)}</td>
                <td className="px-3 py-2 tabular-nums">{r.units_sold}</td>
                <td className="px-3 py-2 tabular-nums">{r.current_stock}{r.stock_source === 'warehouse' && <span className="block text-xs text-slate-400">warehouse</span>}</td>
                <td className="px-3 py-2"><Meter pct={r.sell_through_pct} label="Sell-through" /></td>
                <td className="px-3 py-2"><Cover row={r} windowDays={days} /></td>
                <td className="min-w-[8rem] px-3 py-2"><Economics storeId={storeId} row={r} currency={currency} /></td>
                <td className="px-3 py-2"><Ring score={r.ai_score} /></td>
                <td className="px-3 py-2"><ScorePop score={r.productivity_score} parts={r.score_breakdown} /></td>
                <td className={`px-3 py-2 ${STICKY}`} title={r.action_reason}>{act(r)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <p className="px-4 py-6 text-sm text-slate-400">No products match.</p>}
      </div>
    </div>
  )
}
