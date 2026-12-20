'use client'
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, ArrowLeft, Loader2, Save, Send, Sparkles, X } from 'lucide-react'
import { Button } from '@/components/ui'
import {
  errorMessage, storeApi, toMinor,
  type CardDraftResult, type CardFact, type EvidenceStatus, type Store, type StoreProduct,
} from '@/lib/storeApi'
import { mergeCardSpecs, mergeHighlights } from '@/lib/cardMerge'
import { checkGtin } from '@/lib/gtin'
import { flatten, useCategories } from './CategoriesTab'
import { SelectInput, TextArea, TextInput } from './fields'

const STEPS = ['Source', 'Category', 'Review facts', 'Missing facts', 'Preview & save'] as const

const show = (v: unknown): string =>
  Array.isArray(v) ? v.map(String).join(', ') : typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v ?? '')

/**
 * AI Card Studio: paste what you have, review what the draft could verify, answer what is missing,
 * and only then save. The draft never fills a price, GTIN, customs code or cost; nothing is saved
 * until the last step.
 */
export function CardStudio({ store, product, onClose, onSaved }: {
  store: Store; product?: StoreProduct; onClose: () => void; onSaved: (id: string) => void
}) {
  const qc = useQueryClient()
  const cats = flatten(useCategories(store.id).data ?? [])
  const templates = useQuery({ queryKey: ['m2m-card-templates'], queryFn: storeApi.cardTemplates, staleTime: 3600_000 })
  const [step, setStep] = useState(0)
  // An existing product starts from its own text and saved facts; its price, stock and codes are kept as they are.
  const [raw, setRaw] = useState(() => product
    ? [product.name, product.description, ...Object.entries(product.structured_specs ?? {}).map(([k, v]) => `${k}: ${show(v)}`)]
        .filter(Boolean).join('\n').slice(0, 6000)
    : '')
  const [hint, setHint] = useState('')
  const [gtinRaw, setGtinRaw] = useState(product?.gtin ?? '')
  const [categoryId, setCategoryId] = useState(product?.category_id ?? '')
  const [archetype, setArchetype] = useState('')
  const [result, setResult] = useState<CardDraftResult | null>(null)
  const [title, setTitle] = useState(product?.name ?? '')
  const [suggested, setSuggested] = useState('')
  const [subtitle, setSubtitle] = useState(product?.subtitle_en ?? '')
  const [removedFacts, setRemovedFacts] = useState<string[]>([])
  const [removedHighlights, setRemovedHighlights] = useState<string[]>([])
  const [facts, setFacts] = useState<Record<string, CardFact>>({})
  const [highlights, setHighlights] = useState<string[]>(product?.highlights ?? [])
  const [answers, setAnswers] = useState<Record<string, string>>({})
  const [price, setPrice] = useState('')
  const [stock, setStock] = useState('0')
  const [unit, setUnit] = useState('unit')
  const [description, setDescription] = useState(product?.description ?? '')
  const gtin = checkGtin(gtinRaw)

  const draft = useMutation({
    mutationFn: () => storeApi.aiCardDraft(store.id, {
      raw_text: raw, source_hint: hint, gtin: gtinRaw, selected_category_id: categoryId,
      ...(archetype ? { preferred_archetype: archetype } : {}),
    }),
    onSuccess: r => {
      setResult(r)
      // An existing product keeps its own name and subtitle; the draft's wording is offered, not applied.
      if (product) setSuggested(r.draft.english_title)
      else setTitle(r.draft.english_title)
      setSubtitle(cur => cur || (r.draft.english_subtitle ?? ''))
      setHighlights(mergeHighlights(product?.highlights ?? [], r.draft.highlights, removedHighlights))
      const kept = r.draft.fields.filter(f => f.evidence_status !== 'MISSING_NEEDS_FACT' && f.value !== null && f.value !== '')
      setFacts(Object.fromEntries(kept.map(f => [f.key, f])))
      // A fact the new draft shows again is on screen, so it is saved; the seller can remove it again.
      setRemovedFacts(cur => cur.filter(k => !kept.some(f => f.key === k)))
      setAnswers({})
      setStep(2)
    },
    onError: e => toast.error(errorMessage(e)),
  })

  const missing = useMemo(
    () => (result?.template.fields ?? []).filter(f => f.required_for_ai_ready && !facts[f.key]),
    [result, facts])

  // What would be stored: verified facts and the seller's own answers, each with where it came from.
  const specs = useMemo(() => mergeCardSpecs({
    existingSpecs: product?.structured_specs, existingEvidence: product?.spec_evidence,
    drafted: Object.fromEntries(Object.values(facts).map(f => [f.key, f])),
    answers, removed: removedFacts,
  }) as { structured: Record<string, unknown>; evidence: Record<string, { evidence_status: EvidenceStatus; source_excerpt?: string | null }> },
  [facts, answers, removedFacts, product])

  const priceMinor = toMinor(price, 'USD')
  const canSave = title.trim().length >= 5 && (product ? true : priceMinor !== null) && !gtin.error

  const save = useMutation({
    mutationFn: (active: boolean) => storeApi.saveProduct({
      ...(product ? { id: product.id } : {}),
      store_id: store.id, category_id: categoryId, name: title.trim(), description: description.trim(),
      price_minor: product ? product.price_minor : (priceMinor ?? 0),
      stock: product ? product.stock : Math.max(0, Math.floor(Number(stock) || 0)),
      unit: product ? product.unit : (unit.trim() || 'unit'),
      gtin: product ? product.gtin : gtin.error ? '' : gtin.value, fnsku: product?.fnsku ?? '', gpsr: product?.gpsr ?? {},
      active: product ? product.active : active,
      structured_specs: specs.structured, highlights, subtitle_en: subtitle.trim(), spec_evidence: specs.evidence,
    }),
    onSuccess: (p, active) => {
      qc.invalidateQueries({ queryKey: ['m2m-products', store.id] })
      toast.success(active ? 'Published' : 'Saved as a hidden draft')
      onSaved(p.id)
    },
    onError: e => toast.error(errorMessage(e)),
  })

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-base font-bold text-slate-100"><Sparkles className="h-4 w-4 text-brand-400" aria-hidden />New with AI</h2>
        <Button variant="outline" onClick={onClose}><X /> Close</Button>
      </div>
      <ol className="flex flex-wrap gap-2 text-xs" aria-label="Steps">
        {STEPS.map((s, i) => (
          <li key={s} aria-current={i === step ? 'step' : undefined}
              className={i === step ? 'rounded-full bg-brand-500 px-3 py-1 font-semibold text-[#fff]' : 'rounded-full border border-white/10 px-3 py-1 text-slate-400'}>
            {i + 1}. {s}
          </li>
        ))}
      </ol>

      {step === 0 && (
        <div className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4">
          <TextArea label="Paste what you have" rows={8} value={raw} maxLength={6000} onChange={e => setRaw(e.target.value)}
                    hint="Spec sheet, supplier text or your own notes (up to 6,000 characters). Only facts that appear here are used; claims without proof are set aside." />
          <TextInput label="Product name or hint (optional)" value={hint} maxLength={200} onChange={e => setHint(e.target.value)} />
          <TextInput label="GTIN (optional)" value={gtinRaw} inputMode="numeric" onChange={e => setGtinRaw(e.target.value)}
                     error={gtinRaw.trim() && gtin.error ? gtin.error : undefined} disabled={Boolean(product)}
                     hint="Typed by you and checked for shape only. It is never filled in for you." />
          <div className="flex justify-end">
            <Button onClick={() => setStep(1)} disabled={!raw.trim() && !hint.trim()}>Next</Button>
          </div>
        </div>
      )}

      {step === 1 && (
        <div className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4">
          <SelectInput label="Category" value={categoryId} onChange={e => setCategoryId(e.target.value)}
                       hint="The card template follows the category. Leave it empty and the text decides.">
            <option value="">No category yet</option>
            {cats.map(([c, d]) => <option key={c.id} value={c.id}>{'\u2003'.repeat(d)}{c.name}</option>)}
          </SelectInput>
          <SelectInput label="Card template" value={archetype} onChange={e => setArchetype(e.target.value)}
                       hint="Optional override of the template picked from the category or the text.">
            <option value="">Pick automatically</option>
            {(templates.data?.templates ?? []).map(t => <option key={t.archetype} value={t.archetype}>{t.display_name}</option>)}
          </SelectInput>
          <div className="flex justify-between">
            <Button variant="outline" onClick={() => setStep(0)}><ArrowLeft /> Back</Button>
            <Button onClick={() => draft.mutate()} disabled={draft.isPending}>
              {draft.isPending ? <Loader2 className="animate-spin" /> : <Sparkles />} Draft the card
            </Button>
          </div>
        </div>
      )}

      {result && step >= 2 && (
        <div className="space-y-2 text-xs text-slate-400">
          <p>
            Template: <span className="font-semibold text-slate-200">{result.template.display_name}</span>
            {' \u00b7 '}{result.mode === 'ai' ? 'AI draft' : 'Template only'}{' \u00b7 '}{result.readiness.template_completeness_pct}% of required facts
          </p>
          {result.mode === 'template_only' && <p role="note">{result.note || 'No model was used; facts come from "Label: value" lines in your text.'}</p>}
        </div>
      )}

      {result && step === 2 && (
        <div className="space-y-4 rounded-xl border border-white/10 bg-dark-800 p-4">
          <TextInput label="Title" value={title} maxLength={150} onChange={e => setTitle(e.target.value)} />
          {suggested && suggested !== title && (
            <p className="text-xs text-slate-400">Suggested English title: <span className="text-slate-200">{suggested}</span>{' '}
              <button type="button" className="text-brand-300 hover:underline" onClick={() => setTitle(suggested)}>Use it</button></p>
          )}
          <TextInput label="Subtitle" value={subtitle} maxLength={160} onChange={e => setSubtitle(e.target.value)} />
          <div>
            <h3 className="mb-1 text-xs font-semibold text-slate-400">Facts the draft could verify</h3>
            {Object.values(facts).length === 0 && <p className="text-sm text-slate-400">No fact could be confirmed from the text.</p>}
            <ul className="divide-y divide-white/[0.06] text-sm">
              {Object.values(facts).map(f => (
                <li key={f.key} className="flex items-start justify-between gap-3 py-2">
                  <span className="min-w-0">
                    <span className="block text-slate-100">{result.template.fields.find(x => x.key === f.key)?.label ?? f.key}: {show(f.value)}</span>
                    {f.source_excerpt && <span className="block truncate text-xs text-slate-400">&ldquo;{f.source_excerpt}&rdquo;</span>}
                  </span>
                  <button type="button" onClick={() => { setRemovedFacts(r => [...r, f.key]); setFacts(p => { const n = { ...p }; delete n[f.key]; return n }) }}
                          className="shrink-0 text-xs text-slate-400 hover:text-red-400">Remove</button>
                </li>
              ))}
            </ul>
          </div>
          {highlights.length > 0 && (
            <div>
              <h3 className="mb-1 text-xs font-semibold text-slate-400">Highlights (only wording your facts carry)</h3>
              <ul className="space-y-1 text-sm text-slate-200">
                {highlights.map(h => (
                  <li key={h} className="flex justify-between gap-3"><span>{h}</span>
                    <button type="button" onClick={() => { setRemovedHighlights(r => [...r, h]); setHighlights(p => p.filter(x => x !== h)) }} className="text-xs text-slate-400 hover:text-red-400">Remove</button></li>
                ))}
              </ul>
            </div>
          )}
          {result.draft.rejected_unverified_claims.length > 0 && (
            <div role="note" className="rounded-lg border border-amber-400/30 bg-amber-400/10 p-3 text-sm text-amber-200">
              <p className="mb-1 flex items-center gap-1.5 font-semibold"><AlertTriangle className="h-4 w-4" aria-hidden />Set aside: no proof in your text</p>
              <ul className="list-disc ps-5">{result.draft.rejected_unverified_claims.map(c => <li key={c}>{c}</li>)}</ul>
              <p className="mt-1 text-xs">These are not published. Add the proof to your text and draft again to use one.</p>
            </div>
          )}
          <div className="flex justify-between">
            <Button variant="outline" onClick={() => setStep(1)}><ArrowLeft /> Back</Button>
            <Button onClick={() => setStep(3)}>Next</Button>
          </div>
        </div>
      )}

      {result && step === 3 && (
        <div className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4">
          {missing.length === 0 ? <p className="text-sm text-slate-300">Every required fact is filled.</p> : (
            <>
              <p className="text-sm text-slate-300">{missing.length} required {missing.length === 1 ? 'fact is' : 'facts are'} missing. Answer only what you know; what you type is saved as confirmed by you.</p>
              {missing.map(f => {
                const q = result.readiness.missing_questions.find(m => m.key === f.key)
                return f.allowed_values?.length ? (
                  <SelectInput key={f.key} label={q?.question ?? f.label} value={answers[f.key] ?? ''}
                               onChange={e => setAnswers(a => ({ ...a, [f.key]: e.target.value }))}>
                    <option value="">Not sure</option>
                    {f.allowed_values.map(v => <option key={v} value={v}>{v}</option>)}
                  </SelectInput>
                ) : (
                  <TextInput key={f.key} label={q?.question ?? f.label} value={answers[f.key] ?? ''}
                             hint={f.unit_hint ? `Unit: ${f.unit_hint}` : undefined}
                             onChange={e => setAnswers(a => ({ ...a, [f.key]: e.target.value }))} />
                )
              })}
            </>
          )}
          <div className="flex justify-between">
            <Button variant="outline" onClick={() => setStep(2)}><ArrowLeft /> Back</Button>
            <Button onClick={() => setStep(4)}>Next</Button>
          </div>
        </div>
      )}

      {result && step === 4 && (
        <div className="space-y-4">
          <div className="grid gap-3 rounded-xl border border-white/10 bg-dark-800 p-4 sm:grid-cols-4">
            {product ? <p className="text-xs text-slate-400 sm:col-span-4">Price, stock, unit and codes stay as they are. Only the card text and facts change.</p> : (<>
            <TextInput label="Price (USD)" value={price} inputMode="decimal" onChange={e => setPrice(e.target.value)}
                       error={price && priceMinor === null ? 'Enter an amount like 19.99' : undefined} hint="You set the price; a draft never does." />
            <TextInput label="Stock" value={stock} inputMode="numeric" onChange={e => setStock(e.target.value)} />
            <TextInput label="Unit" value={unit} onChange={e => setUnit(e.target.value)} />
            </>)}
            <TextInput label="Category" value={cats.find(([c]) => c.id === categoryId)?.[0].name ?? 'None'} readOnly />
            <div className="sm:col-span-4"><TextArea label="Description (optional)" value={description} onChange={e => setDescription(e.target.value)} /></div>
          </div>
          {result.three_pl_warnings.length > 0 && (
            <ul role="note" className="space-y-1 rounded-lg border border-white/10 p-3 text-xs text-slate-300">
              {result.three_pl_warnings.map(w => <li key={w.field}><span className="font-semibold">{w.field}:</span> {w.message}</li>)}
            </ul>
          )}
          <Previews title={title} subtitle={subtitle} highlights={highlights} specs={specs.structured}
                    result={result} price={price} />
          <div className="flex flex-wrap justify-between gap-2">
            <Button variant="outline" onClick={() => setStep(3)}><ArrowLeft /> Back</Button>
            <div className="flex gap-2">
              {product ? (
                <Button disabled={!canSave || save.isPending} onClick={() => save.mutate(product.active)}>
                  {save.isPending ? <Loader2 className="animate-spin" /> : <Save />} Save changes
                </Button>
              ) : (<>
                <Button variant="outline" disabled={!canSave || save.isPending} onClick={() => save.mutate(false)}><Save /> Save as draft</Button>
                <Button disabled={!canSave || save.isPending} onClick={() => save.mutate(true)}>
                  {save.isPending ? <Loader2 className="animate-spin" /> : <Send />} Publish
                </Button>
              </>)}
            </div>
          </div>
          <p className="text-xs text-slate-400">A draft is saved hidden. A photo, shipping zone and stock make it ready for buyers.</p>
        </div>
      )}
    </div>
  )
}

/** The same card three ways: a grid tile, the product page and the JSON an agent reads. */
function Previews({ title, subtitle, highlights, specs, result, price }: {
  title: string; subtitle: string; highlights: string[]; specs: Record<string, unknown>
  result: CardDraftResult; price: string
}) {
  const chips = result.template.fields.filter(f => f.show_on_sales_sheet && specs[f.key] != null && specs[f.key] !== '')
    .slice(0, 3).map(f => `${f.label}: ${show(specs[f.key])}`.slice(0, 48))
  const json = useMemo(() => JSON.stringify({
    name: title, subtitle: subtitle || undefined, archetype: result.template.archetype,
    highlights, specs,
  }, null, 2), [title, subtitle, highlights, specs, result])
  return (
    <div className="grid gap-4 lg:grid-cols-3" aria-label="Previews">
      <figure className="space-y-1.5">
        <figcaption className="text-xs font-semibold text-slate-400">Grid tile</figcaption>
        <div className="max-w-[220px] overflow-hidden rounded-xl border border-white/10 bg-dark-800">
          <div className="aspect-square bg-dark-700" />
          <div className="space-y-1.5 p-3">
            <p className="line-clamp-2 text-sm font-semibold text-slate-100">{title || 'Title'}</p>
            <ul className="flex flex-wrap gap-1">{chips.map(c => <li key={c} className="rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-slate-300">{c}</li>)}</ul>
            <p className="font-mono text-sm font-bold text-slate-100">{price ? `$${price}` : '\u2014'}</p>
          </div>
        </div>
      </figure>
      <figure className="space-y-1.5">
        <figcaption className="text-xs font-semibold text-slate-400">Product page</figcaption>
        <div className="space-y-2 rounded-xl border border-white/10 bg-dark-800 p-3 text-sm">
          {result.template.compatibility_banner && <p className="rounded bg-amber-400/10 px-2 py-1 text-xs text-amber-200">{result.template.compatibility_banner}</p>}
          <p className="font-bold text-slate-100">{title || 'Title'}</p>
          {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
          {highlights.length > 0 && <ul className="list-disc ps-4 text-xs text-slate-200">{highlights.map(h => <li key={h}>{h}</li>)}</ul>}
          <dl className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-xs">
            {Object.entries(specs).slice(0, 8).map(([k, v]) => <div key={k} className="contents"><dt className="text-slate-400">{k}</dt><dd className="text-slate-200">{show(v)}</dd></div>)}
          </dl>
        </div>
      </figure>
      <figure className="space-y-1.5">
        <figcaption className="text-xs font-semibold text-slate-400">Agent JSON</figcaption>
        <pre className="max-h-64 overflow-auto rounded-xl border border-white/10 bg-dark-800 p-3 text-[11px] text-slate-300">{json}</pre>
      </figure>
    </div>
  )
}
