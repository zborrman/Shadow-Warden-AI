'use client'
import { useQuery } from '@tanstack/react-query'
import { PRODUCTIVITY_KEY, money, productivityApi, type ProductRow, type WindowDays } from '@/lib/productivityApi'
import { Economics } from './Economics'
import { Failed, Grade, Loading, card } from './parts'

// Capital at cost where the cost is known, at retail otherwise; the row says which.
const trapped = (r: ProductRow) => r.inventory_cost_value_minor ?? r.inventory_retail_value_minor

export function ReplenishTab({ storeId, days }: { storeId: string; days: WindowDays }) {
  const data = useQuery({ queryKey: [PRODUCTIVITY_KEY, 'products', storeId, days, ''], queryFn: () => productivityApi.products(storeId, days) })
  if (data.isLoading) return <Loading />
  if (data.isError || !data.data) return <Failed error={data.error} />
  const { products, currency } = data.data
  const reorder = products.filter(r => r.recommended_action === 'REORDER_URGENT')
  const dead = products.filter(r => r.is_dead_stock || r.recommended_action === 'CLEAR_DEAD_STOCK').sort((a, b) => (trapped(b) ?? -1) - (trapped(a) ?? -1))

  const list = (title: string, rows: ProductRow[], detail: (r: ProductRow) => string) => (
    <section className={card} aria-label={title}>
      <h3 className="border-b border-white/10 px-4 py-3 text-sm font-semibold text-slate-100">{title} ({rows.length})</h3>
      {rows.length === 0
        ? <p className="px-4 py-6 text-sm text-slate-400">Nothing here in this period.</p>
        : (
          <ul className="divide-y divide-white/[0.06]">
            {rows.map(r => (
              <li key={r.product_id} className="flex items-start gap-3 px-4 py-3">
                <Grade grade={r.abc_grade} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium text-slate-100">{r.title}</span>
                  <span className="block text-xs text-slate-400">{detail(r)}</span>
                </span>
                <Economics storeId={storeId} row={r} currency={currency} />
              </li>
            ))}
          </ul>
        )}
    </section>
  )

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {list('Reorder urgent', reorder, r => `Suggested reorder: ${r.reorder_qty_suggested} units · ${r.current_stock} on hand`)}
      {list('Clear dead stock', dead, r => `${r.current_stock} units · ${money(trapped(r), currency)} ${r.inventory_cost_value_minor === null ? 'at retail price' : 'at cost'}`)}
    </div>
  )
}
