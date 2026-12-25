'use client'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { PRODUCTIVITY_KEY, money, productivityApi, type CategoryNode, type WindowDays } from '@/lib/productivityApi'
import { Failed, Loading, Meter, card, quiet } from './parts'

const HEADS = ['Category', 'Sales', 'GMV share', 'SKUs', 'AI-ready', 'Avg STR', 'Stockouts', 'Dead stock (retail)', 'GMROI', 'Edit']

export function CategoriesTree({ storeId, days, onEdit, onAssign }: {
  storeId: string; days: WindowDays; onEdit: () => void; onAssign: () => void
}) {
  const [mode, setMode] = useState<'subtree' | 'direct'>('subtree')
  const [closed, setClosed] = useState<Set<string>>(new Set())
  const data = useQuery({ queryKey: [PRODUCTIVITY_KEY, 'categories', storeId, days], queryFn: () => productivityApi.categories(storeId, days) })

  if (data.isLoading) return <Loading />
  if (data.isError || !data.data) return <Failed error={data.error} />
  const { tree, currency, store_totals: totals } = data.data
  if (tree.length === 0) return <p className="text-sm text-slate-400">This store has no categories yet.</p>

  const visible = (nodes: CategoryNode[]): CategoryNode[] => nodes.flatMap(n => [n, ...(closed.has(n.id) ? [] : visible(n.children))])
  const toggle = (id: string) => setClosed(s => { const next = new Set(s); if (!next.delete(id)) next.add(id); return next })

  return (
    <div className="space-y-3">
      <div className="flex gap-2" role="group" aria-label="Which products a row counts">
        {(['subtree', 'direct'] as const).map(m => (
          <button key={m} type="button" aria-pressed={mode === m} onClick={() => setMode(m)}
                  className={mode === m ? `${quiet} border-brand-500/60 bg-brand-500/10` : quiet}>
            {m === 'subtree' ? 'Subtree' : 'Direct'}
          </button>
        ))}
      </div>
      <div className={`${card} overflow-x-auto`}>
        <table className="w-full min-w-[940px] text-left text-sm text-slate-300">
          <thead className="border-b border-white/10 text-xs uppercase tracking-wide text-slate-400">
            <tr>{HEADS.map(h => <th key={h} scope="col" className="px-3 py-2 font-medium">{h}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-white/[0.06]">
            {visible(tree).map(n => {
              const f = n[mode]
              return (
                <tr key={n.id}>
                  <td className="px-3 py-2">
                    <span className="flex items-center gap-1" style={{ paddingInlineStart: `${(n.depth - 1) * 1.25}rem` }}>
                      {n.children.length
                        ? <button type="button" onClick={() => toggle(n.id)} aria-expanded={!closed.has(n.id)} aria-label={`Show subcategories of ${n.name}`}>
                            <ChevronRight className={`h-4 w-4 transition-transform ${closed.has(n.id) ? '' : 'rotate-90'}`} aria-hidden />
                          </button>
                        : <span className="w-4" aria-hidden />}
                      <span className="font-medium text-slate-100">{n.name}</span>
                    </span>
                    {mode === 'subtree' && n.has_multi_category_overlap && <span className="block text-xs text-slate-400">A product in several subcategories is counted once</span>}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 tabular-nums">{money(f.revenue_minor, currency)}</td>
                  <td className="px-3 py-2"><Meter pct={f.gmv_share_pct} label="GMV share" /></td>
                  <td className="px-3 py-2 tabular-nums">{f.active_skus}</td>
                  <td className="px-3 py-2">{f.active_skus === 0 ? <span className="text-slate-400">—</span> : <Meter pct={f.ai_ready_pct} label="AI-ready" />}</td>
                  <td className="px-3 py-2 tabular-nums">{f.active_skus === 0 ? '—' : f.avg_sell_through_pct === null ? 'Unknown' : `${f.avg_sell_through_pct}%`}</td>
                  <td className="px-3 py-2 tabular-nums">{f.stockout_skus}</td>
                  <td className="whitespace-nowrap px-3 py-2 tabular-nums">{money(f.dead_stock_value_minor, currency)}</td>
                  <td className="px-3 py-2 tabular-nums">{f.category_gmroi ?? 'Unknown'}</td>
                  <td className="px-3 py-2">
                    {n.is_uncategorized
                      ? <button type="button" className={quiet} onClick={onAssign}>Assign Categories →</button>
                      : <button type="button" className={quiet} onClick={onEdit} aria-label={`Edit ${n.name} and its buying guide`}>Category &amp; Guide →</button>}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-slate-400">
        Store total: {totals.active_skus} active products, {money(totals.revenue_minor, currency)} in sales.
        A product that sits under several top-level categories is counted in each.
      </p>
    </div>
  )
}
