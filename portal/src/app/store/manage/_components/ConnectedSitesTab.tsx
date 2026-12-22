'use client'
// Connected client sites (Task 10; Catalog Pro PR-D adds presets, schedules and diagnostics).
// English only (owner, 2026-12-05).
//
// A seller connects a client's own web shop: prove the domain, read its public product feed,
// see each product's readiness score. Read-only: nothing is written to the shop, no money moves,
// and the score is the seller's own checklist, not a promise that any agent will find or buy.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import clsx from 'clsx'
import {
  AlertTriangle, Check, CheckCircle2, Clock, Copy, ExternalLink, Globe, Link2, ListChecks, Loader2, PauseCircle,
  PlayCircle, Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2, X } from 'lucide-react'
import { Button } from '@/components/ui'
import {
  errorMessage, storeApi,
  type ConnectedSite, type ConnectedSiteInput, type Handoff, type SiteConnector, type SiteFreshness, type SiteStatus,
  type Store, type SyncInterval,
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
  handoff_mode: 'PRODUCT_LINK', sync_interval_minutes: null,   // manual until the owner picks a schedule
}

/** Platform presets: the format the gateway parses and where that platform usually serves its feed. */
const PRESETS: { id: SiteConnector; label: string; path: string; hint: string }[] = [
  { id: 'MERCHANT_XML', label: 'Google Merchant XML / RSS', path: '/feeds/google-merchant.xml',
    hint: 'An RSS 2.0 or Atom feed with g:id, title, link, g:price ("19.99 USD") and g:image_link.' },
  { id: 'SHOPIFY_JSON', label: 'Shopify JSON (/products.json)', path: '/products.json',
    hint: "Shopify's public products.json. It carries no currency: you confirm one after the first read." },
  { id: 'CSV_FEED', label: 'CSV product feed', path: '/feeds/products.csv',
    hint: 'Comma-separated, header row first. Needs id and title columns; price as "19.99 USD" or with a currency column.' },
  { id: 'TSV_FEED', label: 'TSV product feed', path: '/feeds/products.tsv',
    hint: 'Tab-separated, header row first, with the same column names as the CSV feed.' },
  { id: 'JSON_FEED', label: 'Custom JSON feed', path: '/feeds/products.json',
    hint: 'A list of products, or {"items": [...]}, with Merchant-style names: id, title, link, price, image_link.' },
  { id: 'SCHEMA_JSONLD', label: 'Schema.org Product JSON-LD page', path: '/collections/all',
    hint: 'A page whose <script type="application/ld+json"> blocks describe Product items.' },
]
const PRESET_LABEL = Object.fromEntries(PRESETS.map(p => [p.id, p.label])) as Record<SiteConnector, string>

const SCHEDULES: { value: SyncInterval; label: string }[] = [
  { value: null, label: 'Manual' }, { value: 60, label: 'Hourly' },
  { value: 360, label: 'Every 6h' }, { value: 1440, label: 'Daily' },
]

const FRESHNESS: Record<SiteFreshness, { label: string; tone: string } | null> = {
  FRESH: { label: 'Fresh', tone: 'border-emerald-500/40 text-emerald-300' },
  STALE: { label: 'Stale > 24h', tone: 'border-amber-400/40 text-amber-300' },
  NEVER_READ: { label: 'Not read yet', tone: 'border-white/15 text-slate-400' },
  QUARANTINED: { label: 'Quarantined', tone: 'border-red-500/40 text-red-300' },
  ACTIVE: null, PAUSED: null, PENDING_VERIFICATION: null,
}

const VERIFY_TEXT: Record<string, string> = {
  FILE_UNREACHABLE: 'The verification file could not be read. Check that it is published over https with no redirect to another domain.',
  FILE_EMPTY: 'The verification file is empty. Paste the token into it exactly as shown.',
  NO_TXT_RECORD: 'No TXT record was found yet. DNS changes can take a while to appear.',
  TOKEN_MISMATCH: 'Something was found, but it is not this token. Replace it with the token shown.',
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
      else toast.success(`Read ${count(s.imported_sku_count)} products, ${count(s.ai_ready_sku_count)} with a complete profile.`)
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
  const schedule = useMutation({
    mutationFn: ({ id, minutes }: { id: string; minutes: SyncInterval }) => storeApi.setConnectedSiteSchedule(store.id, id, minutes),
    onSuccess: s => {
      refresh()
      toast.success(s.sync_interval_minutes === null ? `${s.domain} is read only when you ask.`
        : `${s.domain} will be read ${SCHEDULES.find(x => x.value === s.sync_interval_minutes)?.label.toLowerCase()}.`)
    },
    onError: fail,
  })
  const [diagOpen, setDiagOpen] = useState<string | null>(null)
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
            <SelectInput label="Platform preset" value={form.connector_type}
                         hint={PRESETS.find(p => p.id === form.connector_type)?.hint}
                         onChange={e => set('connector_type', e.target.value as ConnectedSiteInput['connector_type'])}>
              {PRESETS.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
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
                         placeholder={`https://${form.domain.trim() || 'shop.client-brand.com'}${PRESETS.find(p => p.id === form.connector_type)?.path ?? ''}`}
                         onChange={e => set('feed_url', e.target.value)} />
            </div>
            <SelectInput label="Link a product opens" value={form.handoff_mode}
                         onChange={e => set('handoff_mode', e.target.value as ConnectedSiteInput['handoff_mode'])}>
              <option value="PRODUCT_LINK">The product page</option>
              <option value="SHOPIFY_CART_PERMALINK">Shopify cart link</option>
              <option value="WOOCOMMERCE_QUERY">WooCommerce add-to-cart link</option>
            </SelectInput>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <SelectInput label="Sync schedule" value={String(form.sync_interval_minutes ?? '')}
                         hint="Manual reads only when you press Read feed now."
                         onChange={e => set('sync_interval_minutes', (e.target.value ? Number(e.target.value) : null) as SyncInterval)}>
              {SCHEDULES.map(o => <option key={o.label} value={o.value ?? ''}>{o.label}</option>)}
            </SelectInput>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 pt-3">
            <p className="max-w-xl text-xs text-slate-500">
              A schedule reads the feed at most once per interval, only after the domain is verified, and never while the
              source is paused or quarantined. An unchanged feed is confirmed with a conditional request; it is read in full
              at least once a day. A schedule says when we read, not that the client&apos;s shop is up to date.
            </p>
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
                    <span className="rounded border border-white/10 px-2 py-0.5 text-[11px] text-slate-400">{PRESET_LABEL[s.connector_type] ?? s.connector_type}</span>
                    {FRESHNESS[s.freshness] && s.status !== 'QUARANTINED' && (
                      <span className={clsx('inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs', FRESHNESS[s.freshness]!.tone)}>
                        <Clock className="h-3.5 w-3.5" aria-hidden /> {FRESHNESS[s.freshness]!.label}
                      </span>
                    )}
                  </div>
                  <a href={s.feed_url} target="_blank" rel="noopener noreferrer"
                     className="mt-1 inline-flex max-w-full items-center gap-1 truncate font-mono text-xs text-slate-500 hover:text-slate-300">
                    <span className="truncate">{s.feed_url}</span> <ExternalLink className="h-3 w-3 shrink-0" aria-label="Opens in a new tab" />
                  </a>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-lg border border-white/10 px-3 py-1.5 font-mono text-xs text-slate-300"
                        title="From the last full read: products accepted, rows rejected, and products with a complete profile">
                    Accepted: <strong>{s.last_sync_status === 'OK' || s.last_sync_status === 'NOT_MODIFIED' ? count(s.last_parsed_count ?? s.imported_sku_count) : '—'}</strong> · Rejected: <strong className={s.last_rejected_count ? 'text-amber-300' : ''}>{count(s.last_rejected_count)}</strong> · Complete: <strong className="text-emerald-300">{count(s.ai_ready_sku_count)}</strong>
                  </span>
                  {s.status !== 'PENDING_VERIFICATION' && (
                    <label className="inline-flex items-center gap-1.5 text-xs text-slate-400">
                      <span className="sr-only sm:not-sr-only">Schedule</span>
                      <select value={String(s.sync_interval_minutes ?? '')} aria-label={`Sync schedule for ${s.domain}`}
                              disabled={schedule.isPending && schedule.variables?.id === s.id}
                              onChange={e => schedule.mutate({ id: s.id, minutes: (e.target.value ? Number(e.target.value) : null) as SyncInterval })}
                              className="rounded-lg border border-white/15 bg-dark-900 px-2 py-1.5 text-xs text-slate-100">
                        {SCHEDULES.map(o => <option key={o.label} value={o.value ?? ''}>{o.label}</option>)}
                      </select>
                    </label>
                  )}
                  {s.status === 'PENDING_VERIFICATION' ? (
                    <Button size="sm" disabled={busy} onClick={() => verify.mutate(s.id)}>
                      {busy ? <Loader2 className="animate-spin" /> : <ShieldCheck />} Verify ownership
                    </Button>
                  ) : (
                    <Button size="sm" disabled={busy || s.status === 'PAUSED'} onClick={() => sync.mutate(s.id)}>
                      <RefreshCw className={busy ? 'animate-spin' : ''} /> Read feed now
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
                  {s.last_verify_result && VERIFY_TEXT[s.last_verify_result] && (
                    <p className="mt-2 text-amber-200" role="status">Last check: {VERIFY_TEXT[s.last_verify_result]}</p>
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

              <div className="flex flex-wrap gap-2">
                {s.imported_sku_count > 0 && (
                  <Button size="sm" variant="outline" onClick={() => setOpen(open === s.id ? null : s.id)} aria-expanded={open === s.id}>
                    <Link2 /> {open === s.id ? 'Hide products' : 'Show products'}
                  </Button>
                )}
                {s.status !== 'PENDING_VERIFICATION' && (
                  <Button size="sm" variant="outline" onClick={() => setDiagOpen(diagOpen === s.id ? null : s.id)}
                          aria-expanded={diagOpen === s.id} aria-controls={`diag-${s.id}`}>
                    <ListChecks /> {diagOpen === s.id ? 'Hide feed diagnostics' : 'Feed diagnostics'}
                  </Button>
                )}
              </div>
              {diagOpen === s.id && <Diagnostics store={store} site={s} />}
              {open === s.id && <Items store={store} site={s} />}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

const SYNC_TEXT: Record<string, string> = {
  NEVER: 'Not read yet', OK: 'Read in full', NOT_MODIFIED: 'Unchanged since the last read (HTTP 304)',
  PARSE_ERROR: 'The feed could not be parsed', FETCH_ERROR: 'The feed could not be fetched', QUARANTINED: 'Quarantined by the safety screen',
}
const REASON_TEXT: Record<string, string> = {
  missing: 'missing', invalid: 'not a valid value (dropped)', not_public_https: 'not a public https address (dropped)',
  invalid_amount: 'not a readable amount (no price shown)', unknown_currency: 'no supported currency (no price shown)',
  not_an_object: 'not a product object', row_limit_reached: 'past the 2,000-product limit',
  off_domain_link: 'a product link pointed to another domain', prompt_injection: 'a product text looked like instructions to an AI',
}
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : 'never')
/** Counts in the reader's locale (1,284 / 1.284); a missing count shows a dash. */
const count = (n: number | null | undefined) => (n == null ? '—' : new Intl.NumberFormat().format(n))

function Diagnostics({ store, site }: { store: Store; site: ConnectedSite }) {
  const d = useQuery({
    queryKey: ['m2m-site-diag', site.id, site.last_checked_at, site.status, site.sync_interval_minutes],
    queryFn: () => storeApi.connectedSiteDiagnostics(store.id, site.id),
  })
  if (d.isLoading) return <p id={`diag-${site.id}`} className="text-sm text-slate-400" role="status">Loading diagnostics…</p>
  if (d.isError || !d.data) {
    return (
      <p id={`diag-${site.id}`} className="text-sm text-red-300" role="alert">
        {errorMessage(d.error)} <button type="button" className="underline" onClick={() => d.refetch()}>Retry</button>
      </p>
    )
  }
  const x = d.data
  return (
    <section id={`diag-${site.id}`} aria-label={`Feed diagnostics for ${site.domain}`}
             className="space-y-3 rounded-lg border border-white/10 p-3 text-xs text-slate-300">
      <dl className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2 lg:grid-cols-3">
        <div><dt className="text-slate-500">Last result</dt><dd className="text-slate-100">{SYNC_TEXT[x.last_sync_status] ?? x.last_sync_status}</dd></div>
        <div><dt className="text-slate-500">Last checked</dt><dd>{when(x.last_checked_at)}</dd></div>
        <div><dt className="text-slate-500">Last full read</dt><dd>{when(x.last_full_read_at)}</dd></div>
        <div><dt className="text-slate-500">Schedule</dt><dd>{SCHEDULES.find(o => o.value === x.sync_interval_minutes)?.label ?? 'Manual'}{x.next_sync_at ? ` · next ${when(x.next_sync_at)}` : ''}</dd></div>
        <div><dt className="text-slate-500">Accepted / rejected</dt><dd className="font-mono">{count(x.accepted)} / {count(x.rejected)}</dd></div>
        <div><dt className="text-slate-500">Conditional request</dt><dd>{x.conditional.etag || x.conditional.last_modified ? `Yes (${[x.conditional.etag && 'ETag', x.conditional.last_modified && 'Last-Modified'].filter(Boolean).join(', ')})` : 'No validator yet'}</dd></div>
      </dl>
      {x.quarantine_reason && (
        <p className="text-red-300" role="alert">Quarantine trigger: {REASON_TEXT[x.quarantine_reason] ?? x.quarantine_reason}. Nothing from that read was kept.</p>
      )}
      {x.errors.length === 0 ? (
        <p className="text-slate-400">No field problems in the last read.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <caption className="sr-only">Field problems in the last read</caption>
            <thead className="text-slate-500"><tr><th scope="col" className="py-1 pe-3 font-medium">Field</th><th scope="col" className="py-1 pe-3 font-medium">Problem</th><th scope="col" className="py-1 pe-3 text-end font-medium">Rows</th><th scope="col" className="py-1 text-end font-medium">First row</th></tr></thead>
            <tbody className="divide-y divide-white/[0.06]">
              {x.errors.map(e => (
                <tr key={`${e.field}-${e.reason}`}>
                  <td className="py-1 pe-3 font-mono text-slate-200">{e.field}</td>
                  <td className="py-1 pe-3">{REASON_TEXT[e.reason] ?? e.reason}</td>
                  <td className="py-1 pe-3 text-end font-mono">{e.count}</td>
                  <td className="py-1 text-end font-mono">{e.first_row || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="text-slate-500">{x.note} A feed counts as stale when it has not been read or confirmed for {x.stale_after_hours} hours.</p>
    </section>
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
      // The currency change dropped the stored validators: an open diagnostics panel reads again now.
      qc.invalidateQueries({ queryKey: ['m2m-site-diag', site.id] })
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
