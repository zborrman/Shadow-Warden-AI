'use client'
// Copies the seller's own company and products into the shipment. This is the only file of the
// screen that talks to the gateway, and it only reads: the shipment itself is never sent.
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Panel } from '@/components/ui/settings'
import { storeApi, type StoreProduct } from '@/lib/storeApi'
import { fromMinor } from '@/lib/money'
import { LIMITS, blankLine, blankPack, type Deal } from '@/lib/cargoDocs'
import { Box, Pick, Tick } from './fields'

/** The store's price in the currency of the deal, or '' when it has none. Nothing is converted. */
function priceIn(p: StoreProduct, currency: string): string {
  if (p.currency === currency) return fromMinor(p.price_minor, currency)
  const own = p.prices.find(x => x.currency === currency)
  return own ? fromMinor(own.amount_minor, currency) : ''
}

export function FromStore({ deal, change }: { deal: Deal; change: (f: (d: Deal) => Deal) => void }) {
  const [chosen, setChosen] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  const [find, setFind] = useState('')
  const [said, setSaid] = useState('')
  const [busy, setBusy] = useState(false)
  const stores = useQuery({ queryKey: ['cargo-stores'], queryFn: storeApi.listStores, staleTime: 60_000 })
  const storeId = chosen || stores.data?.[0]?.id || ''
  const goods = useQuery({ queryKey: ['cargo-products', storeId], queryFn: () => storeApi.products(storeId), enabled: !!storeId, staleTime: 60_000 })
  const words = find.trim().toLowerCase()
  const shown = (goods.data ?? []).filter(p => !words || `${p.name} ${p.sku ?? ''}`.toLowerCase().includes(words))
  const mine = deal.role

  async function company() {
    setBusy(true); setSaid('')
    try {
      const s = await storeApi.storeSettings(storeId)
      const name = s.legal_business_name || s.store_name, email = s.support_email || ''
      change(d => ({ ...d, [mine]: { ...d[mine], name, email: email || d[mine].email } }))
      setSaid(s.legal_business_name ? 'Your company name was copied. Add the address and country.' : 'Your store has no legal name in its settings, so its public name was copied. Check it.')
    } catch { setSaid('Your store settings did not load. Try again, or type the details below.') }
    setBusy(false)
  }

  function add() {
    const list = (goods.data ?? []).filter(p => picked.includes(p.id))
    const free = LIMITS.lines - deal.lines.filter(l => l.name.trim() || l.qty.trim() || l.price.trim()).length
    const lines = list.slice(0, Math.max(0, free)).map(p => ({ ...blankLine(), name: p.name.trim(), sku: p.sku ?? '', unit: p.unit || 'pcs', price: priceIn(p, deal.currency) }))
    change(d => {
      // Untouched rows make room for the copied ones.
      const keep = d.lines.filter(l => l.name.trim() || l.qty.trim() || l.price.trim()), ids = new Set(keep.map(l => l.id))
      return { ...d, lines: [...keep, ...lines], packs: [...d.packs.filter(k => ids.has(k.line)), ...lines.map(l => blankPack(l.id))].slice(0, LIMITS.packs) }
    })
    const none = lines.filter(l => !l.price).length
    setSaid(`Added ${lines.length}. ${none ? `${none} without a price in ${deal.currency}. ` : ''}These are store prices: change them to the prices of this deal, and add quantity, HS code and origin.`)
    setPicked([])
  }

  return (
    <Panel title="Copy from your store">
      <Box>
        {stores.isLoading && <p className="text-sm text-slate-300">Loading your stores…</p>}
        {stores.isError && <p className="text-sm text-slate-300">Your stores did not load. You can fill in everything by hand.</p>}
        {stores.data?.length === 0 && <p className="text-sm text-slate-300">You have no store yet. Fill in the shipment by hand.</p>}
        {!!storeId && (
          <>
            <div className="flex flex-wrap items-end gap-3">
              {(stores.data?.length ?? 0) > 1 && (
                <div className="min-w-[14rem]"><Pick label="Store" value={storeId} onChange={v => { setChosen(v); setPicked([]) }} options={stores.data!.map(s => [s.id, s.name] as const)} /></div>
              )}
              <button type="button" className="btn-secondary" disabled={busy} onClick={company}>Copy my company name</button>
            </div>
            {goods.isError && <p className="text-sm text-slate-300">Your products did not load. Add the goods by hand.</p>}
            {!!goods.data?.length && (
              <details>
                <summary className="cursor-pointer text-sm font-medium text-slate-100">Add products from the store ({goods.data.length})</summary>
                <div className="mt-3 space-y-3">
                  <label className="block text-xs text-slate-400">Find a product
                    <input className="input mt-1 w-full" value={find} maxLength={80} onChange={e => setFind(e.target.value)} />
                  </label>
                  <div className="max-h-64 overflow-y-auto">
                    {shown.slice(0, 200).map(p => (
                      <Tick key={p.id} label={p.sku ? `${p.name} (${p.sku})` : p.name} checked={picked.includes(p.id)}
                            onChange={on => setPicked(v => (on ? [...v, p.id] : v.filter(x => x !== p.id)))} />
                    ))}
                    {!shown.length && <p className="text-sm text-slate-300">Nothing found.</p>}
                    {shown.length > 200 && <p className="text-xs text-slate-400">Showing the first 200. Search to see others.</p>}
                  </div>
                  <button type="button" className="btn-primary" disabled={!picked.length} onClick={add}>Add {picked.length || ''} to the goods</button>
                </div>
              </details>
            )}
          </>
        )}
        <p className="text-sm text-slate-200" role="status">{said}</p>
      </Box>
    </Panel>
  )
}
