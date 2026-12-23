'use client'
// Warehouses & 3PL (Task 20): connect the seller's own ShipBob, Quiqup or warehouse endpoint, sync
// catalog and stock, and see the shipments. Credentials are write-only; a saved warehouse shows a hint.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui'
import { errorMessage, type Store } from '@/lib/storeApi'
import {
  PROVIDERS, PROVIDER_LABEL, REGIONS, REGION_LABEL, fulfillmentApi,
  type CreatedWarehouse, type Provider, type Region, type Shipment, type Warehouse,
} from '@/lib/fulfillmentApi'
import { EmptyState, SelectInput, TextInput } from './fields'

const card = 'rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6'
const KEY = (id: string) => ['m2m-3pl', id]

function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-center gap-2 text-sm text-slate-300">
      <input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} /> {label}
    </label>
  )
}

function AddWarehouse({ store, onCreated }: { store: Store; onCreated: (w: CreatedWarehouse) => void }) {
  const [provider, setProvider] = useState<Provider>('shipbob')
  const [region, setRegion] = useState<Region>('US')
  const [name, setName] = useState('')
  const [token, setToken] = useState('')
  const [channel, setChannel] = useState('')
  const [secret, setSecret] = useState('')
  const [endpoint, setEndpoint] = useState('')
  const [location, setLocation] = useState('')
  const [origin, setOrigin] = useState({ name: '', address1: '', city: '', country_code: '', phone: '' })
  const [sandbox, setSandbox] = useState(true)
  const [hazmat, setHazmat] = useState(false)
  const [fefo, setFefo] = useState(false)
  const [fallback, setFallback] = useState(false)
  const [buffer, setBuffer] = useState('2')
  const [priority, setPriority] = useState('10')
  const [service, setService] = useState('')
  const [sla, setSla] = useState('')

  const originOk = Object.values(origin).every(v => v.trim()) && /^[A-Z]{2}$/.test(origin.country_code) && /^\+[0-9]{6,15}$/.test(origin.phone)
  const credsOk = provider === 'shipbob' ? Boolean(token && /^[0-9]+$/.test(channel) && secret && /^[0-9]+$/.test(location))
    : provider === 'quiqup' ? Boolean(token && secret && originOk)
      : /^https:\/\//.test(endpoint)
  const valid = name.trim() && credsOk && Number(buffer) >= 0 && Number(priority) >= 1

  const create = useMutation({
    mutationFn: () => fulfillmentApi.createWarehouse(store.id, {
      name: name.trim(), region, provider, sandbox_mode: sandbox, supports_dg_hazmat: hazmat, supports_lot_fefo: fefo,
      safety_stock_buffer: Number(buffer), priority: Number(priority), allows_cross_border_fallback: fallback,
      default_service_level: service.trim(), sla_summary: sla.trim(),
      credentials: provider === 'shipbob' ? { access_token: token, channel_id: channel, webhook_secret: secret }
        : provider === 'quiqup' ? { access_token: token, webhook_secret: secret } : { endpoint: endpoint.trim() },
      provider_location_id: provider === 'shipbob' ? Number(location) : null,
      origin: provider === 'quiqup' ? { ...origin, name: origin.name.trim() } : null,
    }),
    onSuccess: w => { setToken(''); setSecret(''); onCreated(w) },
    onError: e => toast.error(errorMessage(e)),
  })

  return (
    <form onSubmit={e => { e.preventDefault(); if (valid) create.mutate() }} className={`${card} space-y-4`}>
      <h3 className="text-sm font-semibold text-slate-100">Connect a warehouse</h3>
      <div className="grid gap-4 sm:grid-cols-3">
        <SelectInput label="Provider" value={provider} onChange={e => setProvider(e.target.value as Provider)}>
          {PROVIDERS.map(p => <option key={p} value={p}>{PROVIDER_LABEL[p]}</option>)}
        </SelectInput>
        <SelectInput label="Region" value={region} onChange={e => setRegion(e.target.value as Region)}>
          {REGIONS.map(r => <option key={r} value={r}>{REGION_LABEL[r]}</option>)}
        </SelectInput>
        <TextInput label="Name" value={name} maxLength={80} onChange={e => setName(e.target.value)} />
      </div>

      {provider === 'shipbob' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <TextInput label="Access token" type="password" autoComplete="off" value={token} onChange={e => setToken(e.target.value)} hint="Stored encrypted. It is never shown again." />
          <TextInput label="Channel ID" inputMode="numeric" value={channel} onChange={e => setChannel(e.target.value)} />
          <TextInput label="Fulfillment center ID" inputMode="numeric" value={location} onChange={e => setLocation(e.target.value)} />
          <TextInput label="Webhook secret" type="password" autoComplete="off" value={secret} onChange={e => setSecret(e.target.value)} hint="You set the same secret in ShipBob for the webhook below." />
        </div>
      )}
      {provider === 'quiqup' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <TextInput label="Access token" type="password" autoComplete="off" value={token} onChange={e => setToken(e.target.value)} hint="Stored encrypted. It is never shown again." />
          <TextInput label="Webhook secret" type="password" autoComplete="off" value={secret} onChange={e => setSecret(e.target.value)} />
          <TextInput label="Warehouse name (shown to the courier)" value={origin.name} maxLength={50} onChange={e => setOrigin({ ...origin, name: e.target.value })} />
          <TextInput label="Address" value={origin.address1} maxLength={255} onChange={e => setOrigin({ ...origin, address1: e.target.value })} />
          <TextInput label="City" value={origin.city} maxLength={50} onChange={e => setOrigin({ ...origin, city: e.target.value })} />
          <TextInput label="Country code" value={origin.country_code} maxLength={2} placeholder="AE" onChange={e => setOrigin({ ...origin, country_code: e.target.value.toUpperCase() })} />
          <TextInput label="Phone" value={origin.phone} placeholder="+971501234567" onChange={e => setOrigin({ ...origin, phone: e.target.value })} />
        </div>
      )}
      {provider === 'custom_3pl' && (
        <TextInput label="HTTPS endpoint" value={endpoint} placeholder="https://wms.example.com/api" onChange={e => setEndpoint(e.target.value)}
                   hint="A public https address. We create the webhook secret and show it once." />
      )}

      <div className="grid gap-4 sm:grid-cols-4">
        <TextInput label="Safety stock buffer" inputMode="numeric" value={buffer} onChange={e => setBuffer(e.target.value)} hint="Units held back from sale." />
        <TextInput label="Priority (1 = first)" inputMode="numeric" value={priority} onChange={e => setPriority(e.target.value)} />
        <TextInput label="Default service level" value={service} maxLength={40} onChange={e => setService(e.target.value)} />
        <TextInput label="Delivery wording" value={sla} maxLength={120} onChange={e => setSla(e.target.value)} hint="Your own words; shown as you write them." />
      </div>
      <div className="flex flex-wrap gap-x-6 gap-y-2">
        <Toggle label="Sandbox mode" checked={sandbox} onChange={setSandbox} />
        <Toggle label="Handles dangerous goods" checked={hazmat} onChange={setHazmat} />
        <Toggle label="Lot / FEFO tracking (the warehouse's)" checked={fefo} onChange={setFefo} />
        <Toggle label="May ship across regions as a fallback" checked={fallback} onChange={setFallback} />
      </div>
      <Button type="submit" disabled={!valid || create.isPending}>{create.isPending && <Loader2 className="h-4 w-4 animate-spin" />} Connect</Button>
    </form>
  )
}

function WarehouseCard({ store, w, onChanged }: { store: Store; w: Warehouse; onChanged: () => void }) {
  const run = <T,>(fn: () => Promise<T>, done: (r: T) => string, failed?: (r: T) => boolean) => useMutation({
    mutationFn: fn,
    onSuccess: r => { (failed?.(r) ? toast.error : toast.success)(done(r)); onChanged() },
    onError: e => toast.error(errorMessage(e)),
  })
  const catalog = run(() => fulfillmentApi.syncCatalog(store.id, w.id), r => r.error ? `Catalog sync stopped after ${r.pushed} pushed, ${r.skipped} skipped: ${r.error}` : `Catalog sent: ${r.pushed} pushed, ${r.skipped} skipped`, r => Boolean(r.error))
  const stock = run(() => fulfillmentApi.syncInventory(store.id, w.id), r => `Stock updated for ${r.updated} products (${r.unknown_skus} unknown SKUs)`)
  const active = run(() => fulfillmentApi.setActive(store.id, w.id, !w.is_active), () => (w.is_active ? 'Paused' : 'Activated'))
  const remove = run(() => fulfillmentApi.deleteWarehouse(store.id, w.id), () => 'Warehouse removed')
  const busy = catalog.isPending || stock.isPending || active.isPending || remove.isPending
  return (
    <li className={`${card} space-y-3`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-slate-100">{w.name}</span>
        <span className="rounded-md border border-white/10 px-2 py-0.5 text-xs text-slate-300">{PROVIDER_LABEL[w.provider]}</span>
        <span className="rounded-md border border-white/10 px-2 py-0.5 text-xs text-slate-300">{REGION_LABEL[w.region]}</span>
        {w.sandbox_mode && <span className="rounded-md border border-amber-400/30 bg-amber-400/10 px-2 py-0.5 text-xs text-amber-300">Sandbox</span>}
        <span className={`rounded-md border px-2 py-0.5 text-xs ${w.is_active ? 'border-emerald-400/30 text-emerald-300' : 'border-white/10 text-slate-400'}`}>{w.is_active ? 'Active' : 'Paused'}</span>
      </div>
      <dl className="grid gap-x-6 gap-y-1 text-xs text-slate-400 sm:grid-cols-2">
        <div>Credentials: <span className="font-mono text-slate-300">{w.credentials_hint}</span></div>
        <div>Priority {w.priority} · buffer {w.safety_stock_buffer} units</div>
        <div className="sm:col-span-2 break-all">Webhook URL: <span className="font-mono text-slate-300">{w.webhook_url}</span></div>
        {w.sla_summary && <div className="sm:col-span-2">Delivery wording: {w.sla_summary}</div>}
      </dl>
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" disabled={busy} onClick={() => catalog.mutate()}>Sync catalog</Button>
        <Button variant="outline" disabled={busy} onClick={() => stock.mutate()}>Sync stock</Button>
        <Button variant="outline" disabled={busy} onClick={() => active.mutate()}>{w.is_active ? 'Pause' : 'Activate'}</Button>
        <Button variant="destructive" disabled={busy} onClick={() => { if (window.confirm(`Remove ${w.name}? Its stock levels are deleted here; the warehouse itself is not touched.`)) remove.mutate() }}>Remove</Button>
      </div>
    </li>
  )
}

function Shipments({ store, warehouses }: { store: Store; warehouses: Warehouse[] }) {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: [...KEY(store.id), 'shipments'], queryFn: () => fulfillmentApi.shipments(store.id) })
  const [target, setTarget] = useState('')
  const done = () => qc.invalidateQueries({ queryKey: KEY(store.id) })
  const retry = useMutation({ mutationFn: (s: Shipment) => fulfillmentApi.retry(store.id, s.id, effective), onSuccess: () => { toast.success('Sent again'); done() }, onError: e => toast.error(errorMessage(e)) })
  const [restock, setRestock] = useState(false)
  const cancel = useMutation({ mutationFn: (s: Shipment) => fulfillmentApi.cancel(store.id, s.id, restock), onSuccess: r => { toast.success(r.check_stock ? 'Shipment stopped · count this order\'s units: it was paid before stock was recorded' : r.restocked ? 'Shipment stopped · units back on sale' : 'Shipment stopped · units kept off sale'); done() }, onError: e => toast.error(errorMessage(e)) })
  const active = warehouses.filter(w => w.is_active)
  const effective = active.some(w => w.id === target) ? target : ''
  const name = (id: string) => warehouses.find(w => w.id === id)?.name ?? 'Unknown warehouse'
  return (
    <section className={`${card} space-y-3`} aria-label="Shipments">
      <h3 className="text-sm font-semibold text-slate-100">Shipments</h3>
      {list.isLoading && <p role="status" className="text-sm text-slate-400">Loading…</p>}
      {list.isError && <p role="alert" className="text-sm text-red-300">{errorMessage(list.error)}</p>}
      {list.data && list.data.length === 0 && <p className="text-sm text-slate-400">No shipments yet. Paid orders from a store with an active warehouse appear here.</p>}
      {warehouses.length > 1 && (
        <SelectInput label="Send again to" value={effective} onChange={e => setTarget(e.target.value)}>
          <option value="">The same warehouse</option>
          {active.map(w => <option key={w.id} value={w.id}>{w.name}</option>)}
        </SelectInput>
      )}
      {(list.data ?? []).length > 0 && (
        <div className="space-y-1">
          <Toggle label="When I cancel a shipment, put its units back on sale" checked={restock} onChange={setRestock} />
          <p className="text-xs text-slate-400">Leave this off if you will send the order another way. An order already refunded when you cancel is put back on sale either way, once. If the refund comes after a cancel with this off, nothing is put back and the order is flagged to check for a return. Orders paid before stock was tracked per order are not put back: count their units instead.</p>
        </div>
      )}
      <ul className="divide-y divide-white/[0.06]">
        {(list.data ?? []).map(s => (
          <li key={s.id} className="flex flex-wrap items-start gap-3 py-3 text-sm">
            <span className="min-w-0 flex-1 basis-56">
              <span className="block text-slate-100">{s.state} · {name(s.warehouse_id)} · to {s.destination_country}</span>
              <span className="block text-xs text-slate-400">
                {s.items.map(i => `${i.qty ?? ''}× ${i.sku ?? ''}`).join(', ') || 'No lines'}
                {s.tracking_number && <> · {s.carrier ?? 'Carrier'} {s.tracking_url ? <a className="underline" href={s.tracking_url} target="_blank" rel="noreferrer noopener">{s.tracking_number}</a> : s.tracking_number}</>}
              </span>
              {s.hold_or_exception_reason && <span className="block text-xs text-amber-300">{s.hold_or_exception_reason}</span>}
              {s.payment_state === 'REFUNDED' && (
                <span className="block text-xs text-red-300">Payment refunded · not sent again · check for a return</span>
              )}
            </span>
            <Button variant="outline" disabled={retry.isPending || s.payment_state === 'REFUNDED'}
                    onClick={() => retry.mutate(s)}>{effective ? 'Reroute' : 'Send again'}</Button>
            <Button variant="outline" disabled={cancel.isPending}
                    onClick={() => { if (window.confirm(`Stop this shipment at the warehouse? The buyer is not refunded by this. ${restock || s.payment_state === 'REFUNDED' ? 'Its recorded units go back on sale. If the order was paid before stock was tracked per order, nothing is put back and you will be asked to count its units.' : 'Its units stay off sale.'}`)) cancel.mutate(s) }}>Cancel</Button>
          </li>
        ))}
      </ul>
    </section>
  )
}

export function WarehousesPanel({ store }: { store: Store }) {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: KEY(store.id), queryFn: () => fulfillmentApi.warehouses(store.id) })
  const [secret, setSecret] = useState('')
  const changed = () => qc.invalidateQueries({ queryKey: KEY(store.id) })
  return (
    <section className="space-y-4" aria-label="Warehouses and 3PL">
      <div>
        <h3 className="text-base font-semibold text-slate-100">Warehouses &amp; 3PL</h3>
        <p className="mt-1 text-xs text-slate-400">
          Connect your own ShipBob or Quiqup account, or your own warehouse endpoint. With an active warehouse, the buyer&apos;s
          shipping address is read from the signed Stripe payment event, kept sealed, and deleted 14 days after delivery.
          These connections have not been run against live accounts yet: start in sandbox mode and check a test order first.
        </p>
      </div>
      {secret && (
        <p role="status" className="rounded-lg border border-emerald-400/30 bg-emerald-400/10 p-3 text-sm text-emerald-200">
          Webhook secret for your endpoint (shown once, copy it now): <span className="font-mono break-all">{secret}</span>
          <button type="button" className="ml-3 underline" onClick={() => setSecret('')}>Hide</button>
        </p>
      )}
      {list.isLoading && <p role="status" className="text-sm text-slate-400">Loading…</p>}
      {list.isError && <p role="alert" className="text-sm text-red-300">{errorMessage(list.error)}</p>}
      {list.data && list.data.length === 0 && <EmptyState title="No warehouse connected" body="Without one, orders stay with you to ship; no buyer address is kept." />}
      <ul className="space-y-3">{(list.data ?? []).map(w => <WarehouseCard key={w.id} store={store} w={w} onChanged={changed} />)}</ul>
      <AddWarehouse store={store} onCreated={w => { toast.success('Warehouse connected'); if (w.webhook_secret_once) setSecret(w.webhook_secret_once); changed() }} />
      {list.data && list.data.length > 0 && <Shipments store={store} warehouses={list.data} />}
    </section>
  )
}
