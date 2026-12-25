'use client'
// Payments & Checkout (Task 18). English only.
//
// The seller connects their own Stripe or PayPlus account; the money goes to them and they are the
// merchant of record. Keys are sent once over the portal session and never come back.
import { useEffect, useState } from 'react'
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, Copy, Info } from 'lucide-react'
import { Button } from '@/components/ui'
import { api } from '@/lib/api'
import { fromMinor } from '@/lib/money'
import { errorMessage, type Store } from '@/lib/storeApi'

type Mode = 'QUOTE_ONLY' | 'NATIVE_CHECKOUT' | 'HYBRID'
type Provider = 'stripe' | 'payplus'

interface PaymentConfig {
  checkout_mode: Mode
  provider: Provider | null
  sandbox_mode: boolean
  payplus_auto_invoice: boolean
  has_credentials: boolean
  credentials_hint: string
  webhook_urls: Record<Provider, string>
  /** Read-only notes on this setup, from the store's own rows (native_checkout.diagnostics). */
  diagnostics?: { code: string; level: 'info' | 'warning'; message: string }[]
  /** What counts as an unread payment event (sw_native_checkout_orders{status="unread"}). */
  unread_explained?: string[]
}

// What a refund or a dispute did to the order (native_checkout._apply_reversal).
const AFTERCARE: Record<string, string> = {
  refunded_restocked: 'refunded, shipment stopped, stock returned',
  refunded_check_return: 'refunded, check how it was fulfilled and whether a return is needed',
  refunded_check_stock: 'refunded, shipment stopped, stock not returned (paid before stock tracking), check the count',
  disputed_on_hold: 'disputed, shipment on hold',
  disputed_check_shipment: 'disputed, check the shipment',
  partially_refunded_check_return: 'partly refunded, check for a return',
}

interface PaidOrder {
  checkout_session_id: string
  state: string
  provider: Provider
  currency: string
  total_minor: number
  items: { title: string; qty: number }[]
  oversold: boolean
  aftercare?: string
  created_at: string
  paid_at: string | null
  refunded_minor?: number
}

const MODES: { id: Mode; label: string; note: string }[] = [
  { id: 'QUOTE_ONLY', label: 'Quote Request Only (B2B / RFQ)', note: 'Buyers send a request; you arrange payment.' },
  { id: 'NATIVE_CHECKOUT', label: 'Instant Native Checkout', note: 'Buyers pay on your provider’s payment page.' },
  { id: 'HYBRID', label: 'Hybrid (Instant Checkout + Wholesale Quote)', note: 'Both buttons on the cart.' },
]

const KEYS = { api_key: '', secret_key: '', webhook_secret: '', payment_page_uid: '' }
const STRIPE_FIELDS = [
  ['api_key', 'Restricted API key', 'Needs write access to Checkout Sessions. Full secret keys are not accepted.'],
  ['webhook_secret', 'Webhook signing secret', 'Shown by Stripe after you add the endpoint below.'],
] as const
const PAYPLUS_FIELDS = [
  ['api_key', 'API key', ''], ['secret_key', 'Secret key', ''], ['payment_page_uid', 'Payment page UID', ''],
] as const

const box = 'rounded-xl border border-white/10 bg-dark-800 p-4'

export function PaymentsTab({ store }: { store: Store }) {
  const qc = useQueryClient()
  const base = `/stores/${store.id}`  // `api` already sits under /portal
  const key = ['m2m-payment-config', store.id]
  const config = useQuery({
    queryKey: key,
    queryFn: () => api.get<PaymentConfig>(`${base}/payment-config`).then(r => r.data),
  })
  const orders = useQuery({
    queryKey: ['m2m-paid-orders', store.id],
    queryFn: () => api.get<{ orders: PaidOrder[] }>(`${base}/paid-orders`).then(r => r.data.orders),
  })
  // Wholly refunded orders, with or without a shipment: which ones to check for a return.
  const refundedPages = useInfiniteQuery({
    queryKey: ['m2m-refunded-orders', store.id],
    initialPageParam: 0,
    queryFn: ({ pageParam }) => api.get<{ orders: PaidOrder[]; next_offset: number | null }>(
      `${base}/refunded-orders`, { params: { offset: pageParam } }).then(r => r.data),
    getNextPageParam: last => last.next_offset ?? undefined,
  })
  const refunded = { ...refundedPages, data: refundedPages.data?.pages.flatMap(p => p.orders) }

  const [mode, setMode] = useState<Mode>('QUOTE_ONLY')
  const [provider, setProvider] = useState<Provider>('stripe')
  const [sandbox, setSandbox] = useState(true)
  const [invoice, setInvoice] = useState(false)
  const [keys, setKeys] = useState(KEYS)

  const saved = config.data
  useEffect(() => {
    if (!saved) return
    setMode(saved.checkout_mode)
    if (saved.provider) {
      setProvider(saved.provider)
      setSandbox(saved.sandbox_mode)
      setInvoice(saved.payplus_auto_invoice)
    }
  }, [saved])

  const done = (data: PaymentConfig | undefined, message: string) => {
    setKeys(KEYS)
    if (data) qc.setQueryData(key, data)
    else qc.invalidateQueries({ queryKey: key })
    toast.success(message)
  }
  const save = useMutation({
    mutationFn: () => api.put<PaymentConfig>(`${base}/payment-config`, {
      checkout_mode: mode, provider, sandbox_mode: sandbox,
      payplus_auto_invoice: provider === 'payplus' && invoice, ...keys,
    }).then(r => r.data),
    onSuccess: d => done(d, 'Payment settings saved.'),
    onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({
    mutationFn: () => api.delete(`${base}/payment-config`),
    onSuccess: () => done(undefined, 'Keys removed. No new payments; pages already open can still be confirmed for 3 days.'),
    onError: e => toast.error(errorMessage(e)),
  })

  if (config.isLoading) return <p className="text-sm text-slate-400" role="status">Loading…</p>
  if (!saved) return <p className="text-sm text-red-300" role="alert">{errorMessage(config.error)}</p>

  const stored = saved.has_credentials && saved.provider === provider
  const url = saved.webhook_urls[provider]
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url)
      toast.success('Copied.')
    } catch {
      toast.error('Could not copy. Select the address and copy it by hand.')
    }
  }

  return (
    <div className="space-y-4">
      <p className="max-w-2xl text-sm text-slate-400">
        Connect your own payment account. Buyers pay you directly and you are the merchant of record: refunds,
        disputes and taxes are handled in your provider account. We never see card numbers.
      </p>

      {!!saved.diagnostics?.length && (
        <section aria-label="Checks on your payment setup" className={`${box} space-y-1.5`}>
          <p className="text-sm font-medium text-white">Checks on your payment setup</p>
          <ul className="space-y-1.5">
            {saved.diagnostics.map(d => (
              <li key={d.code} className={`flex gap-2 text-xs ${d.level === 'warning' ? 'text-amber-300' : 'text-slate-300'}`}>
                {d.level === 'warning'
                  ? <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
                  : <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden />}
                <span>{d.message}</span>
              </li>
            ))}
          </ul>
          <p className="text-[11px] text-slate-500">Notes only: nothing here changes your settings or your orders.</p>
        </section>
      )}

      <form className="space-y-4" onSubmit={e => { e.preventDefault(); save.mutate() }}>
        <fieldset className={`${box} space-y-2`}>
          <legend className="sr-only">Checkout mode</legend>
          <p className="text-sm font-medium text-white" aria-hidden>Checkout mode</p>
          {MODES.map(m => (
            <label key={m.id} className="flex items-start gap-2 text-sm text-slate-200">
              <input type="radio" name="mode" className="mt-1" checked={mode === m.id} onChange={() => setMode(m.id)} />
              <span>{m.label}<span className="block text-xs text-slate-400">{m.note}</span></span>
            </label>
          ))}
        </fieldset>

        <div className={`${box} space-y-3`}>
          <p className="text-sm font-medium text-white">Merchant of Record</p>
          <label className="block text-xs font-semibold text-slate-400">
            Payment provider
            <select value={provider} onChange={e => { setProvider(e.target.value as Provider); setKeys(KEYS) }}
                    className="mt-1 block h-10 w-full max-w-sm rounded-lg border border-white/10 bg-dark-900 px-3 text-sm text-slate-100">
              <option value="stripe">Stripe Checkout (Global)</option>
              <option value="payplus">PayPlus Payment Pages (Israel &amp; Global)</option>
            </select>
          </label>
          <p className="text-xs text-slate-400">
            {provider === 'stripe'
              ? 'Supports Cards, Apple Pay, Google Pay, Link, Klarna, and PayPal (EU/UK) via your Stripe Dashboard settings'
              : 'Supports Cards, Bit, Apple Pay, Google Pay, and PayPal via your PayPlus terminal settings'}
          </p>
          <label className="flex items-center gap-2 text-sm text-slate-200">
            <input type="checkbox" checked={sandbox} onChange={e => setSandbox(e.target.checked)} />
            Sandbox / Test mode
          </label>
          {stored && (
            <p className="text-xs text-slate-400">
              Keys saved (ending {saved.credentials_hint}). Leave the fields empty to keep them.
            </p>
          )}
          {(provider === 'stripe' ? STRIPE_FIELDS : PAYPLUS_FIELDS).map(([name, label, hint]) => (
            <label key={name} className="block text-xs font-semibold text-slate-400">
              {label}
              <input type="password" autoComplete="off" spellCheck={false} maxLength={name === 'payment_page_uid' ? 80 : 255}
                     value={keys[name]} onChange={e => setKeys(k => ({ ...k, [name]: e.target.value }))}
                     placeholder={stored ? 'Saved' : 'Paste from your provider dashboard'}
                     className="mt-1 block h-10 w-full max-w-md rounded-lg border border-white/10 bg-dark-900 px-3 font-mono text-sm text-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-400" />
              {hint && <span className="mt-1 block font-normal text-slate-400">{hint}</span>}
            </label>
          ))}
          {provider === 'payplus' && (
            <label className="flex items-center gap-2 text-sm text-slate-200">
              <input type="checkbox" checked={invoice} onChange={e => setInvoice(e.target.checked)} />
              Auto-issue tax invoice (Invoice+)
            </label>
          )}
          <div>
            <p className="text-xs font-semibold text-slate-400">Webhook Endpoint URL</p>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <code className="break-all font-mono text-xs text-slate-300">{url}</code>
              <Button type="button" size="sm" variant="outline" onClick={copy}><Copy /> Copy</Button>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              {provider === 'stripe'
                ? 'Add it in Stripe with the events checkout.session.completed, checkout.session.expired, checkout.session.async_payment_succeeded, checkout.session.async_payment_failed, charge.refunded and charge.dispute.created. An order is marked paid only when this endpoint is called; a refund or a dispute is shown on the order.'
                : 'Sent to PayPlus with each payment page. An order is marked paid only when PayPlus calls it.'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending || remove.isPending}>Save payment settings</Button>
          {saved.has_credentials && (
            <Button type="button" variant="outline" disabled={save.isPending || remove.isPending} onClick={() => remove.mutate()}>
              Remove keys
            </Button>
          )}
        </div>
      </form>

      <section className={box} aria-labelledby="paid-orders">
        <h2 id="paid-orders" className="text-sm font-medium text-white">Paid Orders</h2>
        {!orders.data?.length ? (
          <p className="mt-2 text-xs text-slate-400" role={orders.isPending ? 'status' : undefined}>
            {orders.isError ? errorMessage(orders.error) : orders.isPending ? 'Loading…' : 'No online payments yet.'}
          </p>
        ) : (
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400">
                <tr><th className="py-1 pr-3">Date</th><th className="pr-3">Items</th><th className="pr-3">Total</th>
                  <th className="pr-3">Provider</th><th>Status</th></tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-slate-200">
                {orders.data.map(o => (
                  <tr key={o.checkout_session_id}>
                    <td className="py-1 pr-3">{new Date(o.paid_at ?? o.created_at).toLocaleString()}</td>
                    <td className="pr-3">{o.items.map(i => `${i.qty} × ${i.title}`).join(', ')}</td>
                    <td className="pr-3 font-mono">{fromMinor(o.total_minor, o.currency)} {o.currency}</td>
                    <td className="pr-3">{o.provider === 'stripe' ? 'Stripe' : 'PayPlus'}</td>
                    <td>{o.state}{o.oversold ? ' · stock was short' : ''}{o.aftercare ? ` · ${AFTERCARE[o.aftercare] ?? o.aftercare}` : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-2 text-xs text-slate-400">The buyer’s name and address are in your provider dashboard.</p>
          </div>
        )}
      </section>

      <section className={box} aria-labelledby="refunded-orders">
        <h2 id="refunded-orders" className="text-sm font-medium text-white">Refunded Orders</h2>
        {!refunded.data?.length ? (
          <p className="mt-2 text-xs text-slate-400">
            {refunded.isError ? errorMessage(refunded.error)
              : refunded.isPending ? 'Loading…' : 'No refunded orders.'}
          </p>
        ) : (
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400">
                <tr><th className="py-1 pr-3">Paid</th><th className="pr-3">Items</th><th className="pr-3">Refunded</th>
                  <th className="pr-3">Provider</th><th>What to do</th></tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-slate-200">
                {refunded.data.map(o => (
                  <tr key={o.checkout_session_id}>
                    <td className="py-1 pr-3">{new Date(o.paid_at ?? o.created_at).toLocaleString()}</td>
                    <td className="pr-3">{o.items.map(i => `${i.qty} × ${i.title}`).join(', ')}</td>
                    <td className="pr-3 font-mono">{fromMinor(o.refunded_minor || o.total_minor, o.currency)} {o.currency}</td>
                    <td className="pr-3">{o.provider === 'stripe' ? 'Stripe' : 'PayPlus'}</td>
                    <td>{o.aftercare ? (AFTERCARE[o.aftercare] ?? o.aftercare) : 'refunded, check the order'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {refundedPages.hasNextPage && (
              <Button type="button" variant="outline" className="mt-2" disabled={refundedPages.isFetchingNextPage}
                      onClick={() => refundedPages.fetchNextPage()}>
                {refundedPages.isFetchNextPageError ? 'Try loading more refunded orders again' : 'Show more refunded orders'}
              </Button>
            )}
            {refundedPages.isFetchNextPageError && (
              <p role="alert" className="mt-1 text-xs text-red-300">
                More refunded orders could not be loaded: {errorMessage(refundedPages.error)}
              </p>
            )}
          </div>
        )}
      </section>

      <details className={`${box} text-xs text-slate-300`}>
        <summary className="cursor-pointer text-sm font-medium text-white">What the order notes mean</summary>
        <dl className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-[max-content_1fr]">
          {Object.entries(AFTERCARE).map(([note, text]) => (
            <div key={note} className="contents">
              <dt className="font-mono text-slate-400">{note}</dt><dd>{text}</dd>
            </div>
          ))}
        </dl>
        {!!saved.unread_explained?.length && (
          <>
            <p className="mt-3 text-slate-300">
              A payment event is counted as unread when it is one of these. Only a refund with no
              readable amount still changes the order; the others change nothing:
            </p>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-slate-400">
              {saved.unread_explained.map(u => <li key={u}>{u}</li>)}
            </ul>
          </>
        )}
      </details>
    </div>
  )
}
