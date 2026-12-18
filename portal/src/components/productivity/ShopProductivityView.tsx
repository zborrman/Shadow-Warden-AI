'use client'
// Shop Productivity (Task 21B): the whole workspace, used by /productivity/ and inside the store
// editor. English only. Every figure is an estimate from the seller's own data.
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { errorMessage, storeApi } from '@/lib/storeApi'
import { slackError } from '@/lib/slackApi'
import { PRODUCTIVITY_KEY, UNCATEGORIZED, WINDOWS, productivityApi, type Action, type WindowDays } from '@/lib/productivityApi'
import { CategoriesTree } from './CategoriesTree'
import { OverviewTab } from './OverviewTab'
import { ProductsMatrix } from './ProductsMatrix'
import { ReplenishTab } from './ReplenishTab'
import { Failed, Loading, control, quiet } from './parts'

const TABS = [['overview', 'Overview'], ['products', 'Products (SKU Matrix)'], ['categories', 'Categories'], ['replenish', 'Replenishment & Dead Stock']] as const
type Tab = (typeof TABS)[number][0]
export type StoreTarget = 'products' | 'categories'

/** `lockedStoreId` is set inside the store editor; `onOpenStore` leaves this view for a store screen. */
export function ShopProductivityView({ lockedStoreId, onOpenStore }: {
  lockedStoreId?: string; onOpenStore: (storeId: string, target: StoreTarget, productId?: string) => void
}) {
  const [picked, setPicked] = useState('')
  const [days, setDays] = useState<WindowDays>(30)
  const [tab, setTab] = useState<Tab>('overview')
  const [action, setAction] = useState<Action | ''>('')
  const [search, setSearch] = useState('')
  const [preset, setPreset] = useState('')  // a category the products table opens on
  const stores = useQuery({ queryKey: ['m2m-stores'], queryFn: storeApi.listStores, enabled: !lockedStoreId })
  // The overview may span every store; the other tabs and the exports need one.
  const chosen = lockedStoreId ?? picked
  // With several stores none is assumed: a count from all of them must not open one at random.
  const only = stores.data?.length === 1 ? stores.data[0].id : ''
  const storeId = chosen || (tab === 'overview' ? '' : only)
  const summary = useQuery({
    queryKey: [PRODUCTIVITY_KEY, 'summary', chosen, days], enabled: tab === 'overview',
    queryFn: () => productivityApi.summary(chosen, days),
  })

  const download = useMutation({
    mutationFn: async () => {
      const view = tab === 'categories' ? 'categories' : 'products'
      const url = URL.createObjectURL(await productivityApi.exportCsv(storeId, days, view))
      const a = document.createElement('a')
      a.href = url
      a.download = `productivity-${view}-${days}d.csv`
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    },
    onError: e => toast.error(errorMessage(e)),
  })
  const digest = useMutation({
    mutationFn: async () => { await productivityApi.slackDigest(storeId, days) },
    onSuccess: () => toast.success('Digest sent to Slack'),
    onError: e => toast.error(slackError(e)),
  })

  const show = (next: Tab, filter: Action | '' = '', category = '') => { setAction(filter); setSearch(''); setPreset(category); setTab(next) }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        {!lockedStoreId && (
          <select aria-label="Store" className={control} value={storeId} onChange={e => setPicked(e.target.value)}>
            {tab === 'overview' ? <option value="">All stores</option> : !storeId && <option value="">Choose a store</option>}
            {(stores.data ?? []).map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        )}
        <div className="flex gap-1" role="group" aria-label="Period">
          {WINDOWS.map(w => (
            <button key={w} type="button" aria-pressed={days === w} onClick={() => setDays(w)}
                    className={days === w ? `${quiet} border-brand-500/60 bg-brand-500/10` : quiet}>{w}d</button>
          ))}
        </div>
        <span className="flex-1" />
        <button type="button" className={quiet} disabled={!storeId || download.isPending} onClick={() => download.mutate()}>Export CSV</button>
        <button type="button" className={quiet} disabled={!storeId || digest.isPending} onClick={() => digest.mutate()}>Send Slack Digest</button>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-white/10" role="tablist" aria-label="Shop productivity">
        {TABS.map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => show(id)}
                  className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === id ? 'border-brand-500 text-slate-100' : 'border-transparent text-slate-400 hover:text-slate-200'}`}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        summary.isLoading ? <Loading />
          : summary.isError || !summary.data ? <Failed error={summary.error} />
            : <OverviewTab data={summary.data}
                onAction={a => show('products', a)}
                onClear={() => show('replenish')}
                onJump={(to, row) => {
                  if (to === 'profile') return onOpenStore(row.store_id, 'products', row.product_id)
                  if (to === 'category') return onOpenStore(row.store_id, 'categories')
                  setPicked(row.store_id)
                  show('products')
                  setSearch(row.title)
                }} />
      )}
      {tab !== 'overview' && !storeId && (
        stores.isError ? <Failed error={stores.error} />
          : stores.isLoading ? <Loading />
            : <p className="text-sm text-slate-400">{!stores.data?.length ? 'Create a store first.'
              : action ? 'That count covers all your stores. Choose a store to see its products.' : 'Choose a store.'}</p>
      )}
      {tab === 'products' && storeId && (
        <ProductsMatrix key={`${storeId}:${preset}`} storeId={storeId} initialCategory={preset} days={days} action={action} onAction={setAction}
          search={search} onSearch={setSearch}
          onFix={id => onOpenStore(storeId, 'products', id)} onCategory={() => onOpenStore(storeId, 'categories')}
          onReorder={() => show('replenish')} />
      )}
      {tab === 'categories' && storeId && (
        <CategoriesTree key={storeId} storeId={storeId} days={days} onEdit={() => onOpenStore(storeId, 'categories')}
          onAssign={() => show('products', '', UNCATEGORIZED)} />
      )}
      {tab === 'replenish' && storeId && (
        <ReplenishTab key={storeId} storeId={storeId} days={days} onOpenProducts={id => onOpenStore(storeId, 'products', id)} />
      )}

      <p className="text-xs text-slate-400">
        Estimates from your own store data. Refunds made in your payment provider are not seen. Returns and per-product agent conversion are not recorded.
      </p>
    </div>
  )
}
