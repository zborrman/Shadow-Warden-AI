'use client'
// Store documents (Task 14). Public policies are hosted text the seller writes and publishes.
// The evidence vault keeps a SHA-256 and a few labels; the file is hashed in this browser and never sent.
import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import clsx from 'clsx'
import { FileCheck2, Loader2, Save, Sparkles, Trash2 } from 'lucide-react'
import { useUi } from '@/lib/ui-i18n'
import { Button } from '@/components/ui'
import { CopyField, Panel, PanelActions, Row, Switch } from '@/components/ui/settings'
import {
  errorMessage, storeApi, type DocCategory, type Freshness, type PolicyDoc, type PolicyType, type PrivateDoc, type Store,
} from '@/lib/storeApi'

const POLICIES: { type: PolicyType; title: string }[] = [
  { type: 'RETURN_POLICY', title: 'Return & Refund' },
  { type: 'SHIPPING_POLICY', title: 'Shipping & Delivery' },
  { type: 'TERMS_OF_SERVICE', title: 'Terms of Service' },
  { type: 'PRIVACY_POLICY', title: 'Privacy Policy' },
  { type: 'GPSR_SAFETY_STATEMENT', title: 'EU GPSR Safety' },
]

const CATEGORIES: { value: DocCategory; label: string }[] = [
  { value: 'SUPPLIER_INVOICE', label: 'Supplier Invoice' },
  { value: 'TRADEMARK_CERTIFICATE', label: 'Trademark Certificate' },
  { value: 'PATENT_FILING', label: 'Patent Filing' },
  { value: 'BUSINESS_REGISTRATION', label: 'Business Registration' },
  { value: 'GPSR_COMPLIANCE_DOC', label: 'GPSR Compliance' },
]

const PILL: Record<Freshness, { text: string; cls: string }> = {
  VALID: { text: 'VALID', cls: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300' },
  STALE_180D: { text: 'STALE (>180d)', cls: 'border-amber-400/30 bg-amber-400/10 text-amber-300' },
  EXPIRING_SOON: { text: 'EXPIRING SOON', cls: 'border-amber-400/30 bg-amber-400/10 text-amber-300' },
  EXPIRED: { text: 'EXPIRED', cls: 'border-red-400/30 bg-red-400/10 text-red-300' },
}

const MAX_HASH_BYTES = 200 * 1024 * 1024

/** SHA-256 of a file, computed here. The bytes are read into memory and never leave the page. */
async function sha256Hex(file: File): Promise<string> {
  if (!globalThis.crypto?.subtle) throw new Error('This browser cannot hash files here (it needs a secure https page).')
  if (file.size > MAX_HASH_BYTES) throw new Error('That file is over 200 MB, the most this page can fingerprint. Choose a smaller file.')
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer())
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
}

export function DocumentsTab({ store }: { store: Store }) {
  const { t } = useUi()
  const [sub, setSub] = useState<'policies' | 'vault'>('policies')
  const tabs = [['policies', 'Public Storefront Policies'], ['vault', 'Compliance & Evidence Vault (SHA-256)']] as const
  const move = (e: React.KeyboardEvent, i: number) => {
    const next = e.key === 'ArrowRight' ? (i + 1) % tabs.length : e.key === 'ArrowLeft' ? (i + tabs.length - 1) % tabs.length
      : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : -1
    if (next < 0) return
    e.preventDefault()
    setSub(tabs[next][0])
    document.getElementById(`doc-tab-${tabs[next][0]}`)?.focus()
  }
  return (
    <div className="space-y-4">
      <div role="tablist" aria-label={t('Document sections')} className="flex flex-wrap gap-2">
        {tabs.map(([id, label], i) => (
          <button key={id} id={`doc-tab-${id}`} role="tab" type="button" aria-selected={sub === id}
                  aria-controls={`doc-panel-${id}`} tabIndex={sub === id ? 0 : -1}
                  onClick={() => setSub(id)} onKeyDown={e => move(e, i)}
                  className={clsx('rounded-lg border px-3 py-1.5 text-sm transition-colors',
                    sub === id ? 'border-brand-500 bg-brand-500/10 text-slate-100' : 'border-white/10 text-slate-400 hover:text-slate-200')}>
            {t(label)}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`doc-panel-${sub}`} aria-labelledby={`doc-tab-${sub}`}>
        {sub === 'policies' ? <Policies store={store} /> : <Vault store={store} />}
      </div>
    </div>
  )
}

// ── Public policies ───────────────────────────────────────────────────────────

function Policies({ store }: { store: Store }) {
  const { t } = useUi()
  const q = useQuery({ queryKey: ['m2m-policies', store.id], queryFn: () => storeApi.policies(store.id) })
  if (q.isLoading) return <p className="text-sm text-slate-400" role="status">{t('Loading…')}</p>
  if (!q.data) return <p className="text-sm text-red-300" role="alert">{errorMessage(q.error)}</p>
  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-400">
        {t('Each policy you publish gets its own public page. Drafts are starting points, not legal advice: check every line against how you really work.')}
        {!store.active && <span className="text-amber-300"> {t('The store is hidden from buyers, so no policy page is public right now.')}</span>}
      </p>
      {POLICIES.map(p => <PolicyCard key={p.type}
                                     store={store} title={p.title} doc={q.data.find(d => d.policy_type === p.type)!} />)}
    </div>
  )
}

function PolicyCard({ store, title, doc }: { store: Store; title: string; doc: PolicyDoc }) {
  const qc = useQueryClient()
  const { t } = useUi()
  const [body, setBody] = useState(doc.body_markdown)
  const [published, setPublished] = useState(doc.published)
  // Stable card: a save moves this baseline to what was sent, so text typed meanwhile is kept (and still unsaved).
  const [saved, setSaved] = useState({ body: doc.body_markdown, published: doc.published })
  const [p, setP] = useState({ return_window_days: 30, restocking_fee_percent: 0, handling_business_days: 2,
                               transit_business_days_min: 3, transit_business_days_max: 7 })
  const num = (k: keyof typeof p) => (e: React.ChangeEvent<HTMLInputElement>) => setP(s => ({ ...s, [k]: Number(e.target.value) || 0 }))

  const draft = useMutation({
    mutationFn: () => storeApi.policyDraft(store.id, { policy_type: doc.policy_type, ...p }),
    onSuccess: d => { setBody(d.body_markdown); setPublished(false); toast.success(t('Template inserted. Edit it, then save.')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const save = useMutation({
    mutationFn: (sent: { body_markdown: string; published: boolean }) => storeApi.putPolicy(store.id, doc.policy_type, sent),
    onSuccess: (r, sent) => {
      setSaved({ body: sent.body_markdown, published: sent.published })
      qc.invalidateQueries({ queryKey: ['m2m-policies', store.id] })
      qc.invalidateQueries({ queryKey: ['m2m-store-settings', store.id] })
      toast.success(r.published ? t('Saved and published') : t('Saved as a draft'))
    },
    onError: e => toast.error(errorMessage(e)),
  })
  const dirty = body !== saved.body || published !== saved.published
  const kind = doc.policy_type
  const numInput = (id: string, label: string, k: keyof typeof p, min: number, max: number) => (
    <label key={id} className="block text-xs text-slate-400">{t(label)}
      <input type="number" min={min} max={max} value={p[k]} onChange={num(k)} className="input mt-1 w-full" />
    </label>
  )

  return (
    <Panel title={t(title)}>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {kind === 'RETURN_POLICY' && <>{numInput('w', 'Return window (days)', 'return_window_days', 0, 365)}
          {numInput('f', 'Restocking fee (%)', 'restocking_fee_percent', 0, 50)}</>}
        {kind === 'SHIPPING_POLICY' && <>{numInput('h', 'Handling (business days)', 'handling_business_days', 0, 30)}
          {numInput('a', 'Transit min (days)', 'transit_business_days_min', 1, 60)}
          {numInput('b', 'Transit max (days)', 'transit_business_days_max', 1, 90)}</>}
      </div>
      <PanelActions>
        <Button type="button" variant="secondary" disabled={draft.isPending} onClick={() => draft.mutate()}>
          {draft.isPending ? <Loader2 className="animate-spin" /> : <Sparkles />} {t('Generate Template')}
        </Button>
      </PanelActions>
      <Row label={t('Text')} htmlFor={`pol-${kind}`}
           help={t('Plain text or Markdown, up to 8,000 characters. HTML is removed. Fill every [[…]] gap before publishing.')}>
        <textarea id={`pol-${kind}`} className="input min-h-[180px] font-mono text-xs" maxLength={8000} value={body}
                  onChange={e => setBody(e.target.value)} />
      </Row>
      <Row label={t('Publish to Public URL')} help={t('Off keeps it as a private draft. A published policy is public to anyone with the link.')}>
        <Switch checked={published} onChange={setPublished} label={t('Publish to Public URL')} />
      </Row>
      <Row label={t('Public URL')} help={doc.published ? t('Live while the store is visible to buyers.') : t('Not live until you publish.')}>
        <CopyField value={doc.public_url} label={t('Public URL')} />
      </Row>
      <PanelActions>
        <Button type="button" disabled={!dirty || save.isPending} onClick={() => save.mutate({ body_markdown: body, published })}>
          {save.isPending ? <Loader2 className="animate-spin" /> : <Save />} {t('Save')}
        </Button>
      </PanelActions>
    </Panel>
  )
}

// ── Evidence vault ────────────────────────────────────────────────────────────

function Vault({ store }: { store: Store }) {
  const qc = useQueryClient()
  const { t } = useUi()
  const q = useQuery({ queryKey: ['m2m-private-docs', store.id], queryFn: () => storeApi.privateDocs(store.id) })
  const [file, setFile] = useState<{ name: string; sha: string } | null>(null)
  const [hashing, setHashing] = useState(false)
  const blank = { category: 'SUPPLIER_INVOICE' as DocCategory, label: '', issuer: '', issued: '', expires: '', serial: '', product: '' }
  const [f, setF] = useState(blank)

  const pickSeq = useRef(0)
  const pick = async (picked: File | undefined) => {
    const seq = ++pickSeq.current
    setFile(null) // the previous fingerprint goes the moment another file is chosen, whatever happens next
    if (!picked) { setHashing(false); return }
    setHashing(true)
    try {
      const sha = await sha256Hex(picked)
      if (seq === pickSeq.current) setFile({ name: picked.name, sha })
    } catch (e) {
      if (seq === pickSeq.current) toast.error((e as Error).message)
    } finally {
      if (seq === pickSeq.current) setHashing(false)
    }
  }
  const add = useMutation({
    mutationFn: () => storeApi.addPrivateDoc(store.id, {
      category: f.category, document_label: f.label.trim(), issuer_name: f.issuer.trim(), file_sha256: file!.sha,
      issued_at: f.issued, expires_at: f.expires || null, linked_trademark_serial: f.serial.trim() || null,
      linked_product_id: f.product.trim() || null }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['m2m-private-docs', store.id] }); setF(blank); setFile(null); toast.success(t('Digest registered')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const ready = Boolean(file) && f.label.trim().length >= 2 && f.issuer.trim().length >= 2 && Boolean(f.issued)

  return (
    <div className="space-y-5">
      <Panel title={t('Register a document')}>
        <p className="text-sm text-slate-400">
          {t('Pick a file to compute its SHA-256 fingerprint in this browser. The file is never uploaded: only the fingerprint and the details below are stored. Keep the original file yourself.')}
        </p>
        <Row label={t('File')} htmlFor="vault-file" help={file ? `${file.name} · ${file.sha}` : t('No file chosen.')}>
          <input id="vault-file" type="file" className="input" onChange={e => pick(e.target.files?.[0])} />
          {hashing && <p className="mt-1 text-xs text-slate-400" role="status">{t('Computing…')}</p>}
        </Row>
        <Row label={t('Type')} htmlFor="vault-cat">
          <select id="vault-cat" className="input" value={f.category} onChange={e => setF({ ...f, category: e.target.value as DocCategory })}>
            {CATEGORIES.map(c => <option key={c.value} value={c.value}>{t(c.label)}</option>)}
          </select>
        </Row>
        <Row label={t('Label')} htmlFor="vault-label"><input id="vault-label" className="input" maxLength={140} value={f.label} onChange={e => setF({ ...f, label: e.target.value })} /></Row>
        <Row label={t('Issuer')} htmlFor="vault-issuer"><input id="vault-issuer" className="input" maxLength={140} value={f.issuer} onChange={e => setF({ ...f, issuer: e.target.value })} /></Row>
        <Row label={t('Issued on')} htmlFor="vault-issued"><input id="vault-issued" type="date" className="input w-48" value={f.issued} onChange={e => setF({ ...f, issued: e.target.value })} /></Row>
        <Row label={t('Expires on (optional)')} htmlFor="vault-exp"><input id="vault-exp" type="date" className="input w-48" min={f.issued} value={f.expires} onChange={e => setF({ ...f, expires: e.target.value })} /></Row>
        <Row label={t('Trademark serial (optional)')} htmlFor="vault-serial" help={t('7 or 8 digits.')}><input id="vault-serial" className="input w-48" inputMode="numeric" maxLength={8} value={f.serial} onChange={e => setF({ ...f, serial: e.target.value.replace(/\D/g, '') })} /></Row>
        <Row label={t('Product ID (optional)')} htmlFor="vault-product"><input id="vault-product" className="input" maxLength={128} value={f.product} onChange={e => setF({ ...f, product: e.target.value })} /></Row>
        <PanelActions>
          <Button type="button" disabled={!ready || add.isPending} onClick={() => add.mutate()}>
            {add.isPending ? <Loader2 className="animate-spin" /> : <FileCheck2 />} {t('Register digest')}
          </Button>
        </PanelActions>
      </Panel>

      <Panel title={t('Registered documents')}>
        {q.isLoading && <p className="text-sm text-slate-400" role="status">{t('Loading…')}</p>}
        {q.isError && <p className="text-sm text-red-300" role="alert">{errorMessage(q.error)}</p>}
        {q.data?.length === 0 && <p className="text-sm text-slate-500">{t('Nothing registered yet.')}</p>}
        <ul className="space-y-3">{q.data?.map(d => <VaultRow key={d.id} store={store} doc={d} />)}</ul>
      </Panel>
    </div>
  )
}

function VaultRow({ store, doc }: { store: Store; doc: PrivateDoc }) {
  const qc = useQueryClient()
  const { t } = useUi()
  const input = useRef<HTMLInputElement>(null)
  const [result, setResult] = useState<'match' | 'mismatch' | null>(null)
  const remove = useMutation({
    mutationFn: () => storeApi.deletePrivateDoc(store.id, doc.id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['m2m-private-docs', store.id] }); toast.success(t('Removed')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const check = useMutation({
    mutationFn: async (file: File) => storeApi.verifyPrivateDoc(store.id, doc.id, await sha256Hex(file)),
    onSuccess: r => setResult(r.matched ? 'match' : 'mismatch'),
    onError: e => toast.error(errorMessage(e)),
  })
  const pill = PILL[doc.freshness_status]
  return (
    <li className="rounded-lg border border-white/10 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-slate-100">{doc.document_label}</span>
        <span className={clsx('rounded-md border px-2 py-0.5 text-[11px] font-semibold', pill.cls)}>{t(pill.text)}</span>
        <span className="text-xs text-slate-500">{t(CATEGORIES.find(c => c.value === doc.category)?.label ?? doc.category)} · {doc.issuer_name}</span>
      </div>
      <p className="mt-1 break-all font-mono text-[11px] text-slate-500">{doc.file_sha256}</p>
      <p className="mt-1 text-xs text-slate-500">
        {t('Issued')} {doc.issued_at}{doc.expires_at ? ` · ${t('expires')} ${doc.expires_at}` : ''} · {doc.age_days} {t('days old')}
      </p>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <input ref={input} type="file" className="sr-only" aria-label={t('Verify Local File Hash')}
               onChange={e => { const x = e.target.files?.[0]; setResult(null); if (x) check.mutate(x); e.target.value = '' }} />
        <Button type="button" variant="secondary" disabled={check.isPending} onClick={() => input.current?.click()}>
          {check.isPending ? <Loader2 className="animate-spin" /> : <FileCheck2 />} {t('Verify Local File Hash')}
        </Button>
        <Button type="button" variant="destructive" disabled={remove.isPending} onClick={() => remove.mutate()}>
          <Trash2 /> {t('Remove')}
        </Button>
        {result && (
          <span role="status" className={clsx('text-sm', result === 'match' ? 'text-emerald-300' : 'text-red-300')}>
            {result === 'match' ? t('Match: this file has the registered fingerprint.') : t('No match: this is a different file.')}
          </span>
        )}
      </div>
    </li>
  )
}
