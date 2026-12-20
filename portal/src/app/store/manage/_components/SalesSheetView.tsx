'use client'
import { useMemo } from 'react'
import { useQueries, useQuery } from '@tanstack/react-query'
import { Package, Sparkles } from 'lucide-react'
import { Button } from '@/components/ui'
import { formatMoney, storeApi, type CardTemplate, type Store, type StoreProduct } from '@/lib/storeApi'
import { flatten, useCategories } from './CategoriesTab'

/** Share of the template's required facts the product holds with seller-confirmed or verified evidence. */
export function completeness(p: StoreProduct, tpl: CardTemplate | undefined): number | null {
  const req = (tpl?.fields ?? []).filter(f => f.required_for_ai_ready)
  if (req.length === 0) return null
  const ok = req.filter(f => {
    const v = p.structured_specs?.[f.key]
    const st = p.spec_evidence?.[f.key]?.evidence_status
    return v !== undefined && v !== '' && v !== null && (st === 'SOURCE_VERIFIED' || st === 'MERCHANT_CONFIRMED')
  }).length
  return Math.round((100 * ok) / req.length)
}

/** Products grouped by category, each with its card completeness, AI score and stock on hand. */
export function SalesSheetView({ store, products, onEdit, onStudio }: {
  store: Store; products: StoreProduct[]; onEdit: (p: StoreProduct) => void; onStudio: (p: StoreProduct) => void
}) {
  const cats = flatten(useCategories(store.id).data ?? [])
  const templates = useQuery({ queryKey: ['m2m-card-templates'], queryFn: storeApi.cardTemplates, staleTime: 3600_000 })
  const ids = useMemo(() => [...new Set(products.map(p => p.category_id).filter(Boolean))].slice(0, 40), [products])
  const resolved = useQueries({
    queries: ids.map(id => ({
      queryKey: ['m2m-card-template', store.id, id],
      queryFn: () => storeApi.categoryCardTemplate(store.id, id),
      staleTime: 300_000,
    })),
  })
  const archetypeOf = (categoryId: string) => {
    const i = ids.indexOf(categoryId)
    return (i >= 0 ? resolved[i]?.data?.archetype : undefined) ?? templates.data?.default
  }
  const tpl = (categoryId: string) => templates.data?.templates.find(t => t.archetype === archetypeOf(categoryId))

  const groups = useMemo(() => {
    const byCat = new Map<string, StoreProduct[]>()
    for (const p of products) byCat.set(p.category_id, [...(byCat.get(p.category_id) ?? []), p])
    const named = cats.filter(([c]) => byCat.has(c.id)).map(([c]) => ({ id: c.id, name: c.name, items: byCat.get(c.id)! }))
    const known = new Set(cats.map(([c]) => c.id))
    // Every product stays on the sheet: unplaced ones, and ones whose category is not loaded (yet).
    const none = products.filter(p => !p.category_id)
    const other = products.filter(p => p.category_id && !known.has(p.category_id))
    return [...named,
      ...(other.length ? [{ id: '__other__', name: 'Other categories', items: other }] : []),
      ...(none.length ? [{ id: '', name: 'No category', items: none }] : [])]
  }, [products, cats])

  return (
    <div className="space-y-5">
      {groups.map(g => {
        const t = tpl(g.id)
        return (
          <section key={g.id || 'none'} aria-label={g.name} className="space-y-2">
            <h3 className="flex flex-wrap items-baseline gap-2 text-sm font-bold text-slate-100">
              {g.name}
              <span className="text-xs font-normal text-slate-400">{g.items.length}{g.id === '__other__' ? '' : ` · ${t?.display_name ?? 'General merchandise'}`}</span>
            </h3>
            <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {g.items.map(p => {
                const pct = completeness(p, tpl(p.category_id))   // the product's own template, also in a fallback group
                return (
                  <li key={p.id} className="flex flex-col gap-2 rounded-xl border border-white/10 bg-dark-800 p-3">
                    <button type="button" onClick={() => onEdit(p)} className="flex min-w-0 items-start gap-3 text-start">
                      <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-dark-700 text-slate-500"><Package className="h-4 w-4" aria-hidden /></span>
                      <span className="min-w-0">
                        <span className="block break-words text-sm font-semibold text-slate-100">{p.name}</span>
                        <span className="block truncate text-xs text-slate-400">{p.prices.map(pr => formatMoney(pr.amount_minor, pr.currency)).join(' · ')}</span>
                      </span>
                    </button>
                    <dl className="grid grid-cols-3 gap-2 text-xs">
                      <div><dt className="text-slate-400">Card</dt><dd className="font-mono text-slate-100">{pct === null ? 'n/a' : `${pct}%`}</dd></div>
                      <div><dt className="text-slate-400">AI score</dt><dd className="font-mono text-slate-100">{p.agentic ? p.agentic.score : '\u2014'}</dd></div>
                      <div><dt className="text-slate-400">On hand</dt><dd className="font-mono text-slate-100">{p.available}</dd></div>
                    </dl>
                    <div className="flex items-center justify-between">
                      {!p.active && <span className="text-xs text-slate-400">Hidden</span>}
                      <Button variant="outline" className="ms-auto h-8 px-3 text-xs" onClick={() => onStudio(p)}><Sparkles /> Edit with AI</Button>
                    </div>
                  </li>
                )
              })}
            </ul>
          </section>
        )
      })}
    </div>
  )
}
