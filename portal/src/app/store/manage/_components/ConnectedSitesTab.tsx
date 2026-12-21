'use client'
// Connected client sites (Task 10). English only (owner, 2026-12-05).
//
// A seller connects a client's own web shop: prove the domain, read its public product feed,
// see each product's readiness score. Read-only: nothing is written to the shop, no money moves,
// and the score is the seller's own checklist, not a promise that any agent will find or buy.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import clsx from 'clsx'
import {
  AlertTriangle, Check, CheckCircle2, Copy, ExternalLink, Globe, Link2, Loader2, PauseCircle, PlayCircle,
  Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2, X } from 'lucide-react'
import { Button } from '@/components/ui'
import {
  errorMessage, storeApi,
  type ConnectedSite, type ConnectedSiteInput, type Handoff, type SiteStatus, type Store,
} from '@/lib/storeApi'
import { EmptyState, SelectInput, TextInput } from './fields'

const STATUS: Record<SiteStatus, { label: string; tone: string; icon: React.ElementType }> = {
  ACTIVE: { label: 'Active', tone: 'border-emerald-500/40 text-emerald-300', icon: CheckCircle2 },
  PENDING_VERIFICATION: { label: 'Verification needed', tone: 'border-amber-400/40 text-amber-300', icon: AlertTriangle },
  QUARANTINED: { label: 'Quarantined', tone: 'border-red-500/40 text-red-300', icon: ShieldAlert },
  PAUSED: { label: 'Paused', tone: 'border-white/15 text-slate-400', icon: PauseCircle },
}
const QUARANTINE_TEXT: Record<string, string> = {
  off_domain_link: 'a product link pointed to another domain',
  prompt_injection: 'a product text looked like instructions to an AI',
}
const EMPTY: ConnectedSiteInput = {
  domain: '', connector_type: 'MERCHANT_XML', feed_url: '', verification_method: 'WELL_KNOWN_FILE',
  handoff_mode: 'PRODUCT_LINK', sync_interval_minutes: 60,  // stored by the server, not used: there is no scheduler
}

export function ConnectedSitesTab({ store }: { store: Store }) {
  const qc = useQueryClient()
  const key = ['m2m-sites', store.id]
  const sites = useQuery({ queryKey: key, queryFn: () => storeApi.connectedSites(store.id) })
  const [form, setForm] = useState<ConnectedSiteInput | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [copied, setCopied] = useState('')

  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const fail = (e: unknown) => toast.error(errorMessage(e))

  const create = useMutation({
    mutationFn: (b: ConnectedSiteInput) => storeApi.createConnectedSite(store.id, b),
    onSuccess: s => { setForm(null); refresh(); toast.success(`Registered ${s.domain}. Verify ownership to continue.`) },
    onError: fail,
  })
  const verify = useMutation({
    mutationFn: (id: string) => storeApi.verifyConnectedSite(store.id, id),
    onSuccess: s => { refresh(); toast.success(`${s.domain} is verified.`) },
    onError: fail,
  })
  const sync = useMutation({
    mutationFn: (id: string) => storeApi.syncConnectedSite(store.id, id),
    onSuccess: s => {
      refresh()
      qc.invalidateQueries({ queryKey: ['m2m-site-items', s.id] })
      if (s.status === 'QUARANTINED') toast.error(`${s.domain} was quarantined: ${QUARANTINE_TEXT[s.quarantine_reason ?? ''] ?? 'the feed failed a safety check'}.`)
      else toast.success(`Read ${s.imported_sku_count} products, ${s.ai_ready_sku_count} with a complete profile.`)
    },
    onError: fail,
  })
  const toggle = useMutation({
    mutationFn: (s: ConnectedSite) => storeApi.setConnectedSiteStatus(store.id, s.id, s.status === 'PAUSED' ? 'ACTIVE' : 'PAUSED'),
    onSuccess: (_d, site) => {
      refresh(); qc.invalidateQueries({ queryKey: ['m2m-site-items', site.id] })
      if (site.status === 'PAUSED') toast.success('Source resumed. Read the feed again before creating signed links.')
    },
    onError: fail,
  })
  const remove = useMutation({
    mutationFn: (id: string) => storeApi.deleteConnectedSite(store.id, id),
    onSuccess: refresh, onError: fail,
  })
  const busyId = [verify, sync, toggle, remove].find(m => m.isPending)?.variables as string | ConnectedSite | undefined
  const isBusy = (id: string) => (typeof busyId === 'string' ? busyId : busyId?.id) === id

  const copy = (id: string, token: string) => {
    navigator.clipboard.writeText(token)
    setCopied(id)
    setTimeout(() => setCopied(''), 2000)
  }
  const set = <K extends keyof ConnectedSiteInput>(k: K, v: ConnectedSiteInput[K]) =>
    setForm(f => (f ? { ...f, [k]: v } : f))

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-2xl text-sm text-slate-400">
          Connect a client&apos;s own web shop. After you prove you control the domain, its public product feed is read
          (read-only, HTTPS only, that domain only) and each product gets a readiness score. Nothing is written to the shop,
          and purchases always happen on the client&apos;s own site.
        </p>
        <Button onClick={() => setForm(f => (f ? null : EMPTY))} aria-expanded={form !== null}>
          {form ? <X aria-hidden /> : <Plus />} {form ? 'Close' : 'Connect a site'}
        </Button>
      </div>

      {form && (
        <form className="space-y-4 rounded-xl border border-white/10 bg-dark-800 p-4"
              onSubmit={e => { e.preventDefault(); create.mutate(form) }}>
          <div className="grid gap-3 sm:grid-cols-3">
            <TextInput label="Client domain" value={form.domain} required spellCheck={false} placeholder="shop.client-brand.com"
                       hint="Hostname only: no https://, port or path." onChange={e => set('domain', e.target.value)} />
            <SelectInput label="Feed format" value={form.connector_type}
                         onChange={e => set('connector_type', e.target.value as ConnectedSiteInput['connector_type'])}>
              <option value="MERCHANT_XML">Google Merchant XML / RSS</option>
              <option value="SHOPIFY_JSON">Shopify public JSON (/products.json)</option>
              <option value="SCHEMA_JSONLD">Schema.org Product JSON-LD page</option>
            </SelectInput>
            <SelectInput label="Ownership proof" value={form.verification_method}
                         onChange={e => set('verification_method', e.target.value as ConnectedSiteInput['verification_method'])}>
              <option value="WELL_KNOWN_FILE">File at /.well-known/</option>
              <option value="DNS_TXT">DNS TXT record</option>
            </SelectInput>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <TextInput label="Feed address (https, same domain)" type="url" value={form.feed_url} required spellCheck={false}
                         placeholder="https://shop.client-brand.com/feeds/products.xml" onChange={e => set('feed_url', e.target.value)} />
            </div>
            <SelectInput label="Link a product opens" value={form.handoff_mode}
                         onChange={e => set('handoff_mode', e.target.value as ConnectedSiteInput['handoff_mode'])}>
              <option value="PRODUCT_LINK">The product page</option>
              <option value="SHOPIFY_CART_PERMALINK">Shopify cart link</option>
              <option value="WOOCOMMERCE_QUERY">WooCommerce add-to-cart link</option>
            </SelectInput>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 pt-3">
            <p className="text-xs text-slate-500">Feeds are read only when you press &quot;Read the feed now&quot;. There is no automatic refresh.</p>
            <Button type="submit" disabled={create.isPending}>
              {create.isPending ? <Loader2 className="animate-spin" /> : <ShieldCheck />} Register and get the token
            </Button>
          </div>
        </form>
      )}

      {sites.isLoading && <p className="text-sm text-slate-500">Loading sites…</p>}
      {sites.isError && <p className="text-sm text-red-400" role="alert">{errorMessage(sites.error)}</p>}
      {sites.data?.length === 0 && !form && (
        <EmptyState title="No client sites connected"
                    body="Connect a verified Shopify, WooCommerce or Google Merchant shop to score its products for AI search."
                    action={<Button onClick={() => setForm(EMPTY)}><Plus /> Connect a site</Button>} />
      )}

      <ul className="space-y-3">
        {sites.data?.map(s => {
          const st = STATUS[s.status]
          const busy = isBusy(s.id)
          return (
            <li key={s.id} className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Globe className="h-4 w-4 text-slate-500" aria-hidden />
                    <span className="font-mono text-sm font-semibold text-slate-100">{s.domain}</span>
                    <span className={clsx('inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs', st.tone)}>
                      <st.icon className="h-3.5 w-3.5" aria-hidden /> {st.label}
                    </span>
                    <span className="rounded border border-white/10 px-2 py-0.5 font-mono text-[11px] text-slate-400">{s.connector_type}</span>
                  </div>
                  <a href={s.feed_url} target="_blank" rel="noopener noreferrer"
                     className="mt-1 inline-flex max-w-full items-center gap-1 truncate font-mono text-xs text-slate-500 hover:text-slate-300">
                    <span className="truncate">{s.feed_url}</span> <ExternalLink className="h-3 w-3 shrink-0" aria-label="Opens in a new tab" />
                  </a>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-lg border border-white/10 px-3 py-1.5 font-mono text-xs text-slate-300">
                    Products: <strong>{s.imported_sku_count}</strong> · Complete: <strong className="text-emerald-300">{s.ai_ready_sku_count}</strong>
                  </span>
                  {s.status === 'PENDING_VERIFICATION' ? (
                    <Button size="sm" disabled={busy} onClick={() => verify.mutate(s.id)}>
                      {busy ? <Loader2 className="animate-spin" /> : <ShieldCheck />} Verify ownership
                    </Button>
                  ) : (
                    <Button size="sm" disabled={busy || s.status === 'PAUSED'} onClick={() => sync.mutate(s.id)}>
                      <RefreshCw className={busy ? 'animate-spin' : ''} /> Read the feed now
                    </Button>
                  )}
                  {s.status !== 'PENDING_VERIFICATION' && s.status !== 'QUARANTINED' && (
                    <Button size="sm" variant="outline" disabled={busy} onClick={() => toggle.mutate(s)}>
                      {s.status === 'PAUSED' ? <PlayCircle /> : <PauseCircle />} {s.status === 'PAUSED' ? 'Resume' : 'Pause'}
                    </Button>
                  )}
                  <button type="button" disabled={busy} aria-label={`Remove ${s.domain}`}
                          onClick={() => { if (window.confirm(`Remove ${s.domain} and its imported products from this store?`)) remove.mutate(s.id) }}
                          className="rounded-lg border border-white/10 p-2 text-slate-400 hover:border-red-400/50 hover:text-red-300">
                    <Trash2 className="h-4 w-4" aria-hidden />
                  </button>
                </div>
              </div>

              {s.status === 'PENDING_VERIFICATION' && (
                <div className="rounded-lg border border-amber-400/30 p-3 text-xs text-slate-300">
                  <p className="font-semibold text-amber-300">Prove you control this domain</p>
                  {s.verification_method === 'WELL_KNOWN_FILE' ? (
                    <p className="mt-1">Publish a plain-text file at <span className="font-mono">https://{s.domain}/.well-known/shadow-warden-verify.txt</span> containing only this token:</p>
                  ) : (
                    <p className="mt-1">Add a DNS TXT record on <span className="font-mono">_shadow-warden-verify.{s.domain}</span> with this value:</p>
                  )}
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <code className="break-all rounded border border-white/10 px-2 py-1 font-mono text-slate-100">{s.verification_token}</code>
                    <Button size="sm" variant="outline" onClick={() => copy(s.id, s.verification_token)}>
                      {copied === s.id ? <Check /> : <Copy />} {copied === s.id ? 'Copied' : 'Copy token'}
                    </Button>
                  </div>
                </div>
              )}

              {s.connector_type === 'SHOPIFY_JSON' && s.status !== 'PENDING_VERIFICATION' && (
                <CurrencyConfirm store={store} site={s} />
              )}

              {s.status === 'QUARANTINED' && (
                <p className="rounded-lg border border-red-500/30 p-3 text-xs text-red-300" role="alert">
                  <strong>Quarantined:</strong> {QUARANTINE_TEXT[s.quarantine_reason ?? ''] ?? 'the feed failed a safety check'}.
                  Nothing from that read was kept. Fix the feed, then read it again.
                </p>
              )}

              {s.imported_sku_count > 0 && (
                <Button size="sm" variant="outline" onClick={() => setOpen(open === s.id ? null : s.id)} aria-expanded={open === s.id}>
                  <Link2 /> {open === s.id ? 'Hide products' : 'Show products'}
                </Button>
              )}
              {open === s.id && <Items store={store} site={s} />}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

const PAGE = 50
// Every currency the gateway accepts for a connected site (models.EXTERNAL_MINOR_DIGITS).
const CONFIRM_CURRENCIES = ['USD', 'EUR', 'GBP', 'ILS', 'CHF', 'CAD', 'AUD', 'JPY'] as const

/** Shopify's public products.json has no currency. Prices are read only after the seller names one. */
function CurrencyConfirm({ store, site }: { store: Store; site: ConnectedSite }) {
  const qc = useQueryClient()
  const [cur, setCur] = useState<string>(
    (CONFIRM_CURRENCIES as readonly string[]).includes(site.default_currency) ? site.default_currency : 'USD')
  const confirm = useMutation({
    mutationFn: () => storeApi.confirmConnectedSiteCurrency(store.id, site.id, cur),
    onSuccess: () => {
      toast.success(`Currency set to ${cur}. Read the feed again to load prices.`)
      qc.invalidateQueries({ queryKey: ['m2m-sites', store.id] })
      qc.invalidateQueries({ queryKey: ['m2m-site-items', site.id] })
    },
    onError: e => toast.error(errorMessage(e)),
  })
  const id = `cur-${site.id}`
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-white/10 p-3 text-xs text-slate-300">
      <label htmlFor={id} className="font-medium text-slate-200">Price currency</label>
      <select id={id} value={cur} onChange={e => setCur(e.target.value)}
              className="rounded-lg border border-white/15 bg-dark-900 px-2 py-1 text-sm text-white">
        {CONFIRM_CURRENCIES.map(c => <option key={c} value={c}>{c}</option>)}
      </select>
      <Button size="sm" variant="outline" disabled={confirm.isPending} onClick={() => confirm.mutate()}>
        {confirm.isPending ? <Loader2 className="animate-spin" /> : <Check />} Confirm Currency
      </Button>
      <span className="text-slate-400">
        {site.currency_confirmed
          ? `Prices are read as ${site.default_currency}. Changing it clears them until the next read.`
          : 'Shopify feeds carry no currency, so no price is shown until you confirm one.'}
      </span>
    </div>
  )
}

function Items({ store, site }: { store: Store; site: ConnectedSite }) {
  const [page, setPage] = useState(0)
  const items = useQuery({
    queryKey: ['m2m-site-items', site.id, page],
    queryFn: () => storeApi.connectedItems(store.id, site.id, PAGE, page * PAGE),
    placeholderData: prev => prev,
  })
  const [link, setLink] = useState<{ id: string; h: Handoff } | null>(null)
  const make = useMutation({
    mutationFn: (extId: string) => storeApi.connectedHandoff(store.id, site.id, extId, 1).then(h => ({ id: extId, h })),
    onSuccess: setLink,
    onError: e => toast.error(errorMessage(e)),
  })
  if (items.isLoading) return <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
  if (items.isError) return <p className="text-sm text-red-400" role="alert">{errorMessage(items.error)}</p>
  return (
    <div className="space-y-2">
      <ul className="divide-y divide-white/[0.06] rounded-lg border border-white/10 text-sm">
        {items.data?.items.map(i => (
          <li key={i.ext_id} className="flex flex-wrap items-center gap-3 px-3 py-2">
            <span className="min-w-0 flex-1 truncate text-slate-200">{i.title}</span>
            <span className="font-mono text-xs text-slate-400">{i.score}/100</span>
            <span className={clsx('rounded border px-1.5 py-0.5 text-[11px]',
              i.tier === 'READY' ? 'border-emerald-500/40 text-emerald-300'
                : i.tier === 'REVIEW_CLAIMS' ? 'border-red-500/40 text-red-300' : 'border-amber-400/40 text-amber-300')}>
              {i.tier === 'READY' ? 'Complete' : i.tier === 'REVIEW_CLAIMS' ? 'Review wording' : 'Needs facts'}
            </span>
            {i.publish_eligible && (
              <Button size="sm" variant="outline" disabled={make.isPending} onClick={() => make.mutate(i.ext_id)}>Signed link</Button>
            )}
          </li>
        ))}
      </ul>
      {((items.data?.total ?? 0) > PAGE || page > 0) && (
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span>{(items.data?.total ?? 0) === 0 ? '0' : page * PAGE >= (items.data?.total ?? 0) ? 'No products on this page' : `${page * PAGE + 1} to ${Math.min((page + 1) * PAGE, items.data?.total ?? 0)}`} of {items.data?.total ?? 0}</span>
          <span className="flex gap-2">
            <Button size="sm" variant="outline" disabled={page === 0} onClick={() => setPage(p => p - 1)}>Previous</Button>
            <Button size="sm" variant="outline" disabled={(page + 1) * PAGE >= (items.data?.total ?? 0)} onClick={() => setPage(p => p + 1)}>Next</Button>
          </span>
        </div>
      )}
      {link && (
        <div className="rounded-lg border border-white/10 p-3 text-xs text-slate-300">
          <p className="break-all font-mono text-slate-100">{link.h.url}</p>
          <p className="mt-1 text-slate-500">Signature valid until {new Date(link.h.expires_at).toLocaleTimeString()}. {link.h.note}</p>
        </div>
      )}
      <p className="text-xs text-slate-500">
        Scores are your own checklist, an estimate from the shop&apos;s public text. They do not mean any shopping agent will find or buy a product.
      </p>
    </div>
  )
}
