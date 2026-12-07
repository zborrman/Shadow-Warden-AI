'use client'
// Trademark & IP, as its own menu entry under US Patents (moved out of the store editor,
// 2026-12-06). The data is still per store, so this page picks a store first and then shows
// the same tab. English only, by the owner's decision (2026-12-05).
import { useState } from 'react'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { TopBar } from '@/components/layout/TopBar'
import { errorMessage, storeApi } from '@/lib/storeApi'
import { EmptyState, SelectInput } from '../store/manage/_components/fields'
import { TrademarkTab } from '../store/manage/_components/TrademarkTab'

export default function TrademarkPage() {
  const [picked, setPicked] = useState<string>('')
  const stores = useQuery({ queryKey: ['m2m-stores'], queryFn: storeApi.listStores })
  const list = stores.data ?? []
  const store = list.find(s => s.id === picked) ?? list[0]

  return (
    <>
      <TopBar title="Trademark & IP" />
      <div className="mx-auto w-full max-w-4xl p-4 sm:p-6 space-y-6">
        {stores.isLoading && <p className="text-sm text-slate-500">Loading stores…</p>}
        {stores.isError && <p className="text-sm text-red-400" role="alert">{errorMessage(stores.error)}</p>}
        {stores.data && list.length === 0 && (
          <EmptyState
            title="Create a store first"
            body="Trademark checks, watched marks and Brand Registry cases are kept per store."
            action={<Link href="/store/manage/" className="text-sm font-semibold text-indigo-300 underline">Open the Store Builder</Link>}
          />
        )}
        {store && (
          <>
            {list.length > 1 && (
              <SelectInput label="Store" value={store.id} onChange={e => setPicked(e.target.value)}>
                {list.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
              </SelectInput>
            )}
            <TrademarkTab key={store.id} store={store} />
          </>
        )}
      </div>
    </>
  )
}
