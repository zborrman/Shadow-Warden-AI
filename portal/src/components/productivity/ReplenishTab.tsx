'use client'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { errorMessage } from '@/lib/storeApi'
import { PRODUCTIVITY_KEY, money, productivityApi, type ProductRow, type WindowDays } from '@/lib/productivityApi'
import { Economics } from './Economics'
import { Failed, Grade, Loading, NoSku, card, notEnglish, quiet } from './parts'

// Capital at cost where the cost is known, at retail otherwise; the row says which.
const trapped = (r: ProductRow) => r.inventory_cost_value_minor ?? r.inventory_retail_value_minor

export function ReplenishTab({ storeId, days, onOpenProducts }: { storeId: string; days: WindowDays; onOpenProducts: (productId?: string) => void }) {
  const client = useQueryClient()
  const data = useQuery({ queryKey: [PRODUCTIVITY_KEY, 'products', storeId, days, ''], queryFn: () => productivityApi.products(storeId, days) })
  // Excluding twice is harmless on the server; the button just says it is done.
  const [excluded, setExcluded] = useState<Set<string>>(new Set())
  const exclude = useMutation({
    mutationFn: (productId: string) => productivityApi.excludeFromFeed(storeId, productId).then(() => productId),
    onSuccess: id => {
      setExcluded(s => new Set(s).add(id))
      toast.success('Left out of the AI feeds')
      client.invalidateQueries({ queryKey: [PRODUCTIVITY_KEY] })  // overview, products and this list refetch
    },
    onError: e => toast.error(errorMessage(e)),
  })
  if (data.isLoading) return <Loading />
  if (data.isError || !data.data) return <Failed error={data.error} />
  const { products, currency, dead_stock_rule: rule } = data.data
  const reorder = products.filter(r => r.recommended_action === 'REORDER_URGENT')
  // The same set the Overview tile counts.
  const dead = products.filter(r => r.is_dead_stock || r.recommended_action === 'CLEAR_DEAD_STOCK').sort((a, b) => (trapped(b) ?? -1) - (trapped(a) ?? -1))

  const list = (title: string, rows: ProductRow[], detail: (r: ProductRow) => string, caption: string, actions?: (r: ProductRow) => React.ReactNode) => (
    <section className={card} aria-label={title}>
      <h3 className="border-b border-white/10 px-4 py-3 text-sm font-semibold text-slate-100">
        {title} ({rows.length})
        {caption && <span className="mt-0.5 block text-xs font-normal text-slate-400">{caption}</span>}
      </h3>
      {rows.length === 0
        ? <p className="px-4 py-6 text-sm text-slate-400">Nothing here in this period.</p>
        : (
          <ul className="divide-y divide-white/[0.06]">
            {rows.map(r => (
              <li key={r.product_id} className="flex flex-wrap items-start gap-3 px-4 py-3">
                <Grade grade={r.abc_grade} />
                <span className="min-w-0 flex-1 basis-48">
                  <span className="block truncate text-sm font-medium text-slate-100">{r.title}</span>
                  <span className="block text-xs text-slate-400">{detail(r)}</span>
                  {(!r.sku || notEnglish(r.title)) && (
                    <span className="mt-1 flex flex-wrap items-center gap-2">
                      {!r.sku && <NoSku onOpen={() => onOpenProducts(r.product_id)} />}
                      {notEnglish(r.title) && <span className="text-[11px] text-amber-300">Title is not in English: the catalog is English-only</span>}
                    </span>
                  )}
                </span>
                <Economics storeId={storeId} row={r} currency={currency} />
                {actions?.(r)}
              </li>
            ))}
          </ul>
        )}
    </section>
  )

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {list('Reorder urgent', reorder, r => `Suggested reorder: ${r.reorder_qty_suggested} units · ${r.current_stock} on hand`, '')}
      {list('Clear dead stock', dead,
        r => `${r.current_stock} units · ${money(trapped(r), currency)} ${r.inventory_cost_value_minor === null ? 'at retail price' : 'at cost'}`,
        `Dead stock: 0 sales in the last ${rule.window_days}d, product at least ${rule.min_age_days}d old. Slow sellers (class C, under 20% sell-through) are listed too.`,
        r => (
          <span className="flex flex-wrap gap-1.5">
            {r.flag_ai_blocker && <button type="button" className={quiet} onClick={() => onOpenProducts(r.product_id)}>Fix Profile</button>}
            <button type="button" className={quiet} onClick={() => onOpenProducts(r.product_id)}>Open Product</button>
            <button type="button" className={quiet} disabled={exclude.isPending || excluded.has(r.product_id)} onClick={() => exclude.mutate(r.product_id)}
                    title="Takes the product out of the AI feeds. It stays in your catalog.">{excluded.has(r.product_id) ? 'Excluded from feeds' : 'Exclude from Feed'}</button>
          </span>
        ))}
    </div>
  )
}
