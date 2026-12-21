'use client'
// Product profile for shopping agents (Task 09). English only (owner, 2026-12-05).
//
// The seller types confirmed facts; the server scores them out of 100 and lists what
// is missing. The score is the seller's own checklist: it is not published, and it does
// not say an agent will find or buy the product. The AI draft may only restate the
// attributes typed here. Nothing about trademarks is asked or stored here.
import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, CheckCircle2, Loader2, Plus, Save, Sparkles, Trash2, X } from 'lucide-react'
import clsx from 'clsx'
import { Button } from '@/components/ui'
import {
  DISCLOSURE_LABEL, errorMessage, storeApi,
  type AgenticEvaluation, type AgenticProfile, type AgenticTier, type ProductCategoryContext, type Store, type StoreProduct,
} from '@/lib/storeApi'
import { checkGtin } from '@/lib/gtin'
import { previewScore } from '@/lib/profileScore'
import { SelectInput, TextArea, TextInput } from './fields'
import { ImagesPanel } from './ProductImages'

const TIER: Record<AgenticTier, { label: string; tone: string; icon: React.ElementType }> = {
  READY: { label: 'Profile complete', tone: 'border-emerald-500/40 text-emerald-300', icon: CheckCircle2 },
  NEEDS_ENRICHMENT: { label: 'Needs more facts', tone: 'border-amber-400/40 text-amber-300', icon: AlertTriangle },
  REVIEW_CLAIMS: { label: 'Review wording', tone: 'border-red-500/40 text-red-300', icon: AlertTriangle },
}
const PARTS: [keyof AgenticEvaluation['breakdown'], string, number][] = [
  ['photo', 'Photo', 20], ['identity', 'Identity', 15], ['specs', 'Description and attributes', 25],
  ['conversational', 'Uses, limits, answers', 15], ['english', 'English text', 10], ['trust', 'Wording and returns', 15],
]
const EMPTY: AgenticProfile = {
  brand_name: '', identifier_type: 'NONE', identifier_value: '', plain_description: '',
  technical_attributes: {}, use_cases: [], not_suitable_for: [], faq_pairs: [],
  english_title: '', english_summary: '', return_policy_url: '',
}
const lines = (v: string) => v.split('\n').map(s => s.trim()).filter(Boolean)

export function ReadinessBadge({ product, onOpen }: { product: StoreProduct; onOpen: () => void }) {
  const a = product.agentic
  const tier = a ? TIER[a.tier] : null
  return (
    <button type="button" onClick={onOpen} aria-label={`Open the product profile for ${product.name}`}
      className={clsx('mr-3 inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium hover:bg-white/5',
        tier?.tone ?? 'border-white/10 text-slate-400')}>
      {tier ? <tier.icon className="h-3.5 w-3.5" aria-hidden /> : <Sparkles className="h-3.5 w-3.5" aria-hidden />}
      {a ? `${a.score}/100` : 'Profile'}
    </button>
  )
}

function CategoryBanner({ ctx }: { ctx: ProductCategoryContext | null }) {
  if (!ctx) {
    return (
      <p className="rounded-xl border border-dashed border-white/10 p-3 text-xs text-slate-400" role="note">
        This product is not in a category yet. Put it in one (Categories tab) to get the facts that fit its kind.
      </p>
    )
  }
  return (
    <section aria-label="Category" className="space-y-2 rounded-xl border border-white/10 p-3">
      <p className="text-sm text-slate-200">
        <span className="text-slate-500">Category</span> {ctx.name}
        <span className="mx-2 text-slate-600" aria-hidden>·</span>
        <span className="text-slate-500">Archetype</span> {ctx.display_name}
        {ctx.archetype_source !== 'category' && <span className="ml-1 text-xs text-slate-500">({ctx.archetype_source === 'ancestor' ? 'inherited' : 'default'})</span>}
      </p>
      {ctx.disclosures.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label="Notices that apply">
          {ctx.disclosures.map(d => (
            <li key={d} className="inline-flex items-center gap-1 rounded border border-amber-400/40 px-2 py-0.5 text-xs text-amber-300">
              <AlertTriangle className="h-3 w-3" aria-hidden /> {DISCLOSURE_LABEL[d] ?? d}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export function AgenticDrawer({ store, product, onClose }: { store: Store; product: StoreProduct; onClose: () => void }) {
  const qc = useQueryClient()
  const loaded = useQuery({ queryKey: ['agentic', product.id], queryFn: () => storeApi.agenticProfile(product.id) })
  // The list entry the drawer was opened with is a snapshot: photos added here show up in the cached list.
  const list = useQuery({ queryKey: ['m2m-products', store.id], queryFn: () => storeApi.products(store.id) })
  const current = list.data?.find(p => p.id === product.id) ?? product
  const [f, setF] = useState<AgenticProfile>(EMPTY)
  const [attrs, setAttrs] = useState<{ k: string; v: string }[]>([])
  const [uses, setUses] = useState('')
  const [limits, setLimits] = useState('')
  const [result, setResult] = useState<AgenticEvaluation | null>(null)
  const [note, setNote] = useState('')
  const seeded = useRef(false)
  const latestEval = useRef(0) // the newest evaluation request or save wins; older answers are dropped
  const [stale, setStale] = useState(false)
  const closeRef = useRef<HTMLButtonElement>(null)

  // The store's own return policy stands in for an empty link. It is shown, never copied into
  // the product (Task 14): the server applies it when it scores.
  const settings = useQuery({ queryKey: ['m2m-store-settings', store.id], queryFn: () => storeApi.storeSettings(store.id) })
  const storeReturnUrl = settings.data?.effective_return_policy_url ?? ''

  useEffect(() => {
    if (!loaded.data || seeded.current) return
    seeded.current = true
    const p = loaded.data.profile
    setF(p)
    setAttrs(Object.entries(p.technical_attributes).map(([k, v]) => ({ k, v })))
    setUses(p.use_cases.join('\n'))
    setLimits(p.not_suitable_for.join('\n'))
    setResult(loaded.data.evaluation)
  }, [loaded.data])

  useEffect(() => {
    closeRef.current?.focus()
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  const set = <K extends keyof AgenticProfile>(k: K, v: AgenticProfile[K]) => setF(p => ({ ...p, [k]: v }))
  const attrMap = () => Object.fromEntries(attrs.filter(a => a.k.trim() && a.v.trim()).map(a => [a.k.trim(), a.v.trim()]))
  const body = (): AgenticProfile => ({ ...f, technical_attributes: attrMap(), use_cases: lines(uses), not_suitable_for: lines(limits) })

  const save = useMutation({
    mutationFn: () => storeApi.saveAgenticProfile(product.id, body()),
    onSuccess: r => {
      // Show the save's own score now, then ask once more: a photo committed while the save was
      // in flight is not in this answer, and the fresh request supersedes any older refresh.
      setStale(false)
      setResult(r)
      rescore()
      qc.invalidateQueries({ queryKey: ['m2m-products', store.id] })
      qc.invalidateQueries({ queryKey: ['agentic', product.id] })
      toast.success('Profile saved')
    },
    onError: e => toast.error(errorMessage(e)),
  })
  const draft = useMutation({
    mutationFn: () => storeApi.agenticDraft(product.id, { brand_name: f.brand_name, technical_attributes: attrMap() }),
    onSuccess: d => {
      setF(p => ({ ...p, plain_description: d.plain_description, faq_pairs: d.faq_pairs.length ? d.faq_pairs : p.faq_pairs }))
      setNote('Draft made from the attributes you confirmed. Read it, fix anything wrong, then save.')
    },
    onError: e => toast.error(errorMessage(e)),
  })

  // A photo is saved on the server at once, so the saved score changes with it: take the fresh
  // evaluation (the form fields the seller is typing are left alone).
  const rescore = () => {
    const seq = ++latestEval.current
    storeApi.agenticProfile(product.id)
      .then(r => { if (seq === latestEval.current) { setResult(r.evaluation); setStale(false) } })
      .catch(() => { if (seq === latestEval.current) setStale(true) })
  }

  const tier = result ? TIER[result.tier] : null
  // The estimate needs the store's return policy: without it, an empty fallback would show a
  // drop the seller never made. Until the settings are here the saved score stands alone.
  const preview = result && (settings.isSuccess || f.return_policy_url.trim()) ? previewScore(body(), {
    productName: product.name, photos: current.images.length, storeReturnUrl,
    wordingPoints: result.flags.length ? 0 : 10,
  }) : null
  const delta = result && preview !== null ? preview - result.readiness_score : 0
  const gtinError = f.identifier_type === 'GTIN' ? checkGtin(f.identifier_value).error : undefined
  const canDraft = Object.keys(attrMap()).length >= 2
  return (
    <div role="dialog" aria-modal="true" aria-label="Product profile for shopping agents"
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/40">
      <div className="flex h-full w-full max-w-2xl flex-col overflow-y-auto border-l border-white/10 bg-dark-800 p-4 sm:p-6">
        <div className="flex items-start justify-between gap-3 border-b border-white/10 pb-3">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-slate-100">Product profile</h2>
            <p className="truncate text-xs text-slate-500">{product.name}</p>
          </div>
          <button ref={closeRef} type="button" onClick={onClose} aria-label="Close"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-white/5"><X className="h-5 w-5" aria-hidden /></button>
        </div>

        {loaded.isLoading && <Loader2 className="mt-4 h-5 w-5 animate-spin text-slate-500" />}
        {loaded.isError && <p className="mt-4 text-sm text-red-400" role="alert">{errorMessage(loaded.error)}</p>}

        {loaded.data && (
          <form className="mt-4 space-y-5" onSubmit={e => { e.preventDefault(); save.mutate() }}>
            <CategoryBanner ctx={loaded.data.category} />
            {result && tier && (
              <section aria-label="Score" className="space-y-2 rounded-xl border border-white/10 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-base font-bold text-slate-100">{result.readiness_score} / 100</span>
                  <span className={clsx('inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs', tier.tone)}>
                    <tier.icon className="h-3.5 w-3.5" aria-hidden /> {tier.label}
                  </span>
                  <span className="ml-auto text-xs text-slate-500">Complete at {result.threshold}+ with no flagged wording. Last saved result.</span>
                </div>
                {stale && (
                  <p className="text-xs text-amber-300" role="status">
                    The photos changed, but the score could not be refreshed and may be out of date.{' '}
                    <button type="button" className="underline" onClick={rescore}>Retry</button>
                  </p>
                )}
                {settings.isError && !f.return_policy_url.trim() && (
                  <p className="text-xs text-slate-400" role="status">The preview before saving is unavailable: the store settings did not load.</p>
                )}
                {delta !== 0 && (
                  <p className="text-xs text-sky-300" role="status">
                    Preview before saving: {preview} / 100 ({delta > 0 ? '+' : ''}{delta}). An estimate; wording is checked when you save.
                  </p>
                )}
                <ul className="grid grid-cols-2 gap-2 font-mono text-xs text-slate-300 sm:grid-cols-3">
                  {PARTS.map(([k, label, max]) => (
                    <li key={k} className="rounded border border-white/10 px-2 py-1">{label}: {result.breakdown[k]}/{max}</li>
                  ))}
                </ul>
                {result.flags.length > 0 && (
                  <ul className="space-y-1 text-xs text-amber-300">
                    {result.flags.map(fl => (
                      <li key={`${fl.field}-${fl.term}`}>“{fl.term}” in the {fl.field}: {fl.basis}{fl.suggestion ? ` Try “${fl.suggestion}”.` : ''}</li>
                    ))}
                  </ul>
                )}
                {result.missing_requirements.length > 0 && (
                  <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-400">
                    {result.missing_requirements.map(m => <li key={m}>{m}</li>)}
                  </ul>
                )}
                <p className="text-xs text-slate-500">
                  This is your own checklist. It is not shown to buyers or published anywhere, and it does not mean any shopping agent will find or buy this product.
                </p>
              </section>
            )}

            <fieldset className="space-y-3">
              <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Identity</legend>
              <ImagesPanel store={store} product={current} onChanged={rescore} />
              <div className="grid gap-3 sm:grid-cols-3">
                <TextInput label="Brand" value={f.brand_name} maxLength={120} onChange={e => set('brand_name', e.target.value)} placeholder="As printed on the package" />
                <SelectInput label="Identifier type" value={f.identifier_type}
                  onChange={e => set('identifier_type', e.target.value as AgenticProfile['identifier_type'])}>
                  <option value="GTIN">GTIN / EAN / UPC</option>
                  <option value="MPN">Part number (MPN)</option>
                  <option value="SKU">Store SKU</option>
                  <option value="NONE">None</option>
                </SelectInput>
                <TextInput label="Identifier" value={f.identifier_value} maxLength={64} spellCheck={false} error={gtinError}
                  onChange={e => set('identifier_value', e.target.value)} />
              </div>
            </fieldset>

            <fieldset className="space-y-2">
              <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Confirmed attributes (4 or more)</legend>
              {loaded.data.category && loaded.data.category.fields.length > 0 && (
                <div aria-label="Quick add attributes">
                  <p className="text-xs text-slate-500">Quick add for {loaded.data.category.display_name}. Add the ones you can confirm, then fill in the value.</p>
                  <ul className="mt-1.5 flex flex-wrap gap-1.5">
                    {loaded.data.category.fields.map(fd => {
                      const key = fd.unit_hint ? `${fd.label} (${fd.unit_hint})` : fd.label
                      const has = attrs.some(a => a.k.trim().toLowerCase() === key.toLowerCase())
                      return (
                        <li key={fd.key}>
                          <button type="button" disabled={has || attrs.length >= 20}
                            title={fd.allowed_values?.length ? `One of: ${fd.allowed_values.join(', ')}` : undefined}
                            onClick={() => setAttrs(p => [...p.filter(a => a.k.trim() || a.v.trim()), { k: key, v: '' }])}
                            className={clsx('inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs disabled:opacity-50',
                              fd.required ? 'border-sky-500/40 text-sky-300 hover:bg-sky-500/10' : 'border-white/10 text-slate-300 hover:bg-white/5')}>
                            <Plus className="h-3 w-3" aria-hidden /> {key}{fd.required ? ' · required' : ''}
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                </div>
              )}
              {attrs.map((a, i) => (
                <div key={i} className="flex items-end gap-2">
                  <div className="flex-1"><TextInput label={i === 0 ? 'Attribute' : 'Attribute '} value={a.k} maxLength={60}
                    onChange={e => setAttrs(p => p.map((r, j) => (j === i ? { ...r, k: e.target.value } : r)))} placeholder="material" /></div>
                  <div className="flex-1"><TextInput label={i === 0 ? 'Confirmed value' : 'Confirmed value '} value={a.v} maxLength={200}
                    onChange={e => setAttrs(p => p.map((r, j) => (j === i ? { ...r, v: e.target.value } : r)))} placeholder="steel, 1000 ml" /></div>
                  <button type="button" onClick={() => setAttrs(p => p.filter((_, j) => j !== i))}
                    aria-label="Remove attribute" className="mb-1 rounded p-2 text-slate-400 hover:text-red-400"><Trash2 className="h-4 w-4" aria-hidden /></button>
                </div>
              ))}
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="outline" size="sm" disabled={attrs.length >= 20}
                  onClick={() => setAttrs(p => [...p, { k: '', v: '' }])}><Plus className="h-4 w-4" /> Add attribute</Button>
                <Button type="button" variant="outline" size="sm"
                  disabled={draft.isPending || !canDraft} onClick={() => draft.mutate()}>
                  {draft.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />} Draft from confirmed facts
                </Button>
              </div>
              {!canDraft && (
                <p className="text-xs text-amber-300">To draft, first add at least 2 attributes, each with a name and a value.</p>
              )}
              <p className="text-xs text-slate-500">The draft only restates what you typed above. It never adds specs, uses or claims, and nothing is saved until you press Save.</p>
              {note && <p className="text-xs text-emerald-300" role="status">{note}</p>}
            </fieldset>

            <fieldset className="space-y-3">
              <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Description and answers</legend>
              <TextArea label="Plain-text description (150+ characters, facts only)" rows={4} value={f.plain_description} maxLength={2000}
                onChange={e => set('plain_description', e.target.value)} />
              <div className="grid gap-3 sm:grid-cols-2">
                <TextArea label="Confirmed uses (one per line, 2 or more)" value={uses} onChange={e => setUses(e.target.value)} />
                <TextArea label="Not suitable for (one per line)" value={limits} onChange={e => setLimits(e.target.value)} />
              </div>
              {f.faq_pairs.map((q, i) => (
                <div key={i} className="grid gap-2 sm:grid-cols-2">
                  <TextInput label={`Question ${i + 1}`} value={q.question} maxLength={200}
                    onChange={e => set('faq_pairs', f.faq_pairs.map((r, j) => (j === i ? { ...r, question: e.target.value } : r)))} />
                  <TextInput label={`Answer ${i + 1}`} value={q.answer} maxLength={500}
                    onChange={e => set('faq_pairs', f.faq_pairs.map((r, j) => (j === i ? { ...r, answer: e.target.value } : r)))} />
                </div>
              ))}
              <Button type="button" variant="outline" size="sm" disabled={f.faq_pairs.length >= 8}
                onClick={() => set('faq_pairs', [...f.faq_pairs, { question: '', answer: '' }])}><Plus className="h-4 w-4" /> Add question</Button>
            </fieldset>

            <fieldset className="space-y-3">
              <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">English text and returns</legend>
              <TextInput label="English title (needed when the name is not in Latin letters)" value={f.english_title} maxLength={200}
                onChange={e => set('english_title', e.target.value)} />
              <TextArea label="English summary" rows={2} value={f.english_summary} maxLength={2000}
                onChange={e => set('english_summary', e.target.value)} />
              <TextInput label="Return policy page (https)" type="url" value={f.return_policy_url} maxLength={300} spellCheck={false}
                onChange={e => set('return_policy_url', e.target.value)} placeholder={storeReturnUrl || 'https://your-shop.example/returns'} />
              {!f.return_policy_url && storeReturnUrl && (
                <p className="break-all text-xs text-slate-500">Left empty, your store’s return policy is used: {storeReturnUrl}</p>
              )}
            </fieldset>

            <div className="flex justify-end gap-2 border-t border-white/10 pt-3">
              <Button type="button" variant="outline" onClick={onClose}>Close</Button>
              <Button type="submit" disabled={save.isPending || Boolean(gtinError)}>
                {save.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />} Save profile
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  )
}
