'use client'
// Store Help Assistant (PR-HA1). English only, like the rest of the store editor.
//
// The readiness matrix is read from the store's own records, with no AI. A draft is never saved:
// it shows the current and proposed value of each field, where each value came from, and what
// the record's own rules say about it. Only the fields you tick are written, in one step that
// refuses a record changed since the draft. Orders, refunds, disputes and stock are shown
// read-only with a link to their own screen; the Assistant never changes them.
// The draft in progress is kept in this browser tab only (sessionStorage), never on the server.
import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, ArrowRight, Check, Loader2, Sparkles } from 'lucide-react'
import { Button } from '@/components/ui'
import { useMe } from '@/hooks/useMe'
import { readStored, removeStored, writeStored } from '@/lib/sessionDraft'
import {
  errorMessage, storeApi, type Category, type HelpDraftRubric, type HelpGap, type HelpPlan,
  type HelpProvenance, type HelpRubric, type HelpTableRubric, type Store,
} from '@/lib/storeApi'
import { HelpTablesPanel, type TablePreset } from './BulkTablePreviewGrid'
import { HelpGuidancePanel, type HelpView } from './HelpGuidancePanel'
import type { TabId } from './StoreEditor'

const BOX = 'rounded-xl border border-white/10 bg-dark-800 p-4'
const FIELD = 'w-full rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white placeholder:text-slate-500'

const RUBRIC_LABEL: Record<HelpRubric, string> = {
  categories: 'Categories', products: 'Products', connected_sites: 'Connected sites', ai_feeds: 'AI Feeds',
  sales_agent: 'Sales Agent', payments_checkout: 'Payments & Checkout', shipping_3pl: 'Shipping & 3PL',
  documents_settings: 'Documents & Settings',
}
const DRAFT_LABEL: Record<HelpDraftRubric, string> = {
  categories: 'Category content', product_profile: 'Product AI profile', sales_agent: 'Sales Agent texts',
  documents_settings: 'Store contact & policy links',
}
const PROVENANCE: Record<HelpProvenance, [string, string]> = {
  MERCHANT_PROVIDED: ['From your facts', 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300'],
  STORE_DERIVED: ['From your store', 'border-sky-400/30 bg-sky-400/10 text-sky-300'],
  TEMPLATE_STRUCTURE: ['Drafted wording', 'border-amber-400/30 bg-amber-400/10 text-amber-300'],
}
// Where a gap's link opens in the store editor.
const LINK_LABEL: Record<string, string> = {
  payments: 'Payments & Checkout', warehouses: 'Shipping & 3PL', shipping: 'Shipping & 3PL', categories: 'Categories',
  products: 'Products', 'connected-sites': 'Connected sites', 'ai-feeds': 'AI Feeds', settings: 'Settings',
}
const LINK_TAB: Record<string, TabId> = {
  payments: 'payments', warehouses: 'shipping', shipping: 'shipping', categories: 'categories',
  products: 'products', 'connected-sites': 'sites', 'ai-feeds': 'feeds', settings: 'settings',
}
const PLACEHOLDER: Record<HelpDraftRubric, string> = {
  categories: 'How buyers should choose: water-based paint for indoor walls, low odour.\nArchetype: INDUSTRIAL_CHEMICALS_PAINT',
  product_profile: 'Water-based wall paint for indoor rooms.\n- Brand: Acme\n- Finish: matte\n- Volume: 750 ml',
  sales_agent: 'Ask about a paint, compare two, or request a quote.\nWhich paint suits a garage floor?\nDo you ship abroad?',
  documents_settings: 'Write to help@yourshop.com\nLegal name: Your Company Ltd\nhttps://yourshop.com/returns',
}
const TABLES: HelpTableRubric[] = ['products_bulk_table', 'shipping_zones_table']
const isTable = (r: string): r is HelpTableRubric => (TABLES as string[]).includes(r)
// Field names as a seller reads them, for "already saved" and the question list.
const FIELD_LABEL: Record<string, string> = {
  welcome_message: 'Greeting', agent_display_name: 'Display name', starter_prompts: 'Starter questions',
  ai_buying_guide: 'Buying guide', card_archetype: 'Card layout', support_email: 'Support email',
  legal_business_name: 'Legal name', plain_description: 'Description', technical_attributes: 'Attributes',
  brand_name: 'Brand', custom_return_policy_url: 'Return policy link', custom_shipping_policy_url: 'Shipping policy link',
}
const fieldLabel = (f: string) => FIELD_LABEL[f] ?? f.replace(/_/g, ' ')

interface Draft {
  rubric: HelpDraftRubric
  target: string
  input: string
  answers: Record<string, string>
  plan: HelpPlan | null
  picked: string[]
  key: string
  /** The checklist item being fixed, if any: its code shapes the questions, its lines become chips. */
  gap?: string
  chips?: string[]
  forItem?: string
}
const EMPTY: Draft = { rubric: 'product_profile', target: '', input: '', answers: {}, plan: null, picked: [], key: '' }

function show(v: unknown): string {
  if (v === null || v === undefined || v === '') return '—'
  if (typeof v === 'string') return v
  if (Array.isArray(v) && v.length === 0) return '—'
  return JSON.stringify(v, null, 1)
}

function needsTargetFor(rubric: HelpDraftRubric): boolean {
  return rubric === 'categories' || rubric === 'product_profile'
}

function flatten(nodes: Category[], depth = 0): { id: string; label: string }[] {
  return nodes.flatMap(n => [{ id: n.id, label: `${'— '.repeat(depth)}${n.name}` }, ...flatten(n.children ?? [], depth + 1)])
}

function newKey() {
  return `ha-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
}

export function HelpAssistantTab({ store, onOpenTab, initialView }: { store: Store; onOpenTab: (tab: TabId) => void; initialView?: HelpView }) {
  const qc = useQueryClient()
  const me = useMe()
  const storageKey = me.data ? `help-assistant:${me.data.tenant_id}:${store.id}` : ''
  const [draft, setDraft] = useState<Draft>(EMPTY)
  const [loaded, setLoaded] = useState(false)
  const [tablePreset, setTablePreset] = useState<TablePreset | null>(null)

  useEffect(() => {  // restore the draft of this tenant and store, once the tenant is known
    if (!storageKey || loaded) return
    try {
      const raw = readStored(storageKey)
      if (raw) setDraft({ ...EMPTY, ...JSON.parse(raw) })
    } catch { removeStored(storageKey) /* a broken entry starts a fresh draft */ }
    setLoaded(true)
  }, [storageKey, loaded])
  useEffect(() => {
    if (storageKey && loaded) writeStored(storageKey, draft)
  }, [storageKey, loaded, draft])

  const audit = useQuery({ queryKey: ['help-audit', store.id], queryFn: () => storeApi.helpAudit(store.id) })
  // A link to one view goes there once the checklist above has its height, so the page does not jump away.
  const ready = !audit.isPending
  useEffect(() => {
    if (initialView && ready) document.getElementById('guidance')?.scrollIntoView({ block: 'start' })
  }, [initialView, ready])
  const products = useQuery({ queryKey: ['m2m-products', store.id], queryFn: () => storeApi.products(store.id) })
  const cats = useQuery({ queryKey: ['m2m-categories', store.id], queryFn: () => storeApi.categories(store.id) })
  const catOptions = useMemo(() => flatten(cats.data ?? []), [cats.data])

  const needsTarget = needsTargetFor(draft.rubric)
  const targets = draft.rubric === 'categories' ? catOptions
    : (products.data ?? []).map(p => ({ id: p.id, label: p.name }))

  // A draft answers the selection it was asked for: one that arrives after the seller picked another
  // record or kind of record is dropped, so the preview and the write always name the same record.
  const plan = useMutation({
    mutationFn: (sel: { rubric: HelpDraftRubric; target: string }) => storeApi.helpPlan(store.id, {
      rubric: sel.rubric, target_id: sel.target, merchant_input: draft.input, answers: draft.answers,
      ...(draft.gap ? { gap_code: draft.gap } : {}),
    }),
    onSuccess: (p, sel) => setDraft(d => (d.rubric !== sel.rubric || (needsTargetFor(d.rubric) ? d.target : '') !== sel.target)
      ? d
      : { ...d, plan: p, key: newKey(), picked: p.items.filter(i => i.selected_default).map(i => i.field) }),
    onError: e => toast.error(errorMessage(e)),
  })
  const apply = useMutation({
    mutationFn: (_key: string) => {
      const p = draft.plan!
      const changes = Object.fromEntries(p.items.filter(i => draft.picked.includes(i.field)).map(i => [i.field, i.proposed]))
      return storeApi.helpApply(store.id, {
        rubric: p.rubric, target_id: p.target_id, idempotency_key: draft.key,
        expected_revision: p.expected_revision, changes,
      })
    },
    onSuccess: (r, key) => {
      toast.success(r.replayed ? 'These changes were already applied.' : 'Changes applied.')
      setDraft(d => (d.key === key ? { ...d, plan: null, picked: [], key: '' } : d))
      qc.invalidateQueries({ queryKey: ['help-audit', store.id] })
      qc.invalidateQueries({ queryKey: ['m2m-products', store.id] })
      qc.invalidateQueries({ queryKey: ['m2m-categories', store.id] })
    },
    onError: e => toast.error(errorMessage(e)),
  })

  const fix = (g: HelpGap) => {
    const r = g.draft_rubric
    if (!r) return
    const label = `${RUBRIC_LABEL[g.rubric]} · ${g.message}`
    if (isTable(r)) {
      setTablePreset({ rubric: r, target: r === 'products_bulk_table' ? g.target_id : '', input: g.prefill ?? '',
                       label, chips: g.suggestions ?? [], nonce: Date.now() })
      return
    }
    setDraft({ ...EMPTY, rubric: r, target: g.target_id, input: g.prefill ?? '', gap: g.code,
               chips: g.suggestions ?? [], forItem: label })
    document.getElementById('help-workspace')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }
  const addLine = (line: string) =>
    setDraft(d => ({ ...d, input: d.input.trim() ? `${d.input.replace(/\s+$/, '')}\n${line}` : line }))
  // A different set of fields is a different request: it gets its own idempotency key.
  const togglePick = (field: string) =>
    setDraft(d => ({ ...d, key: newKey(),
      picked: d.picked.includes(field) ? d.picked.filter(f => f !== field) : [...d.picked, field] }))

  const gaps = audit.data?.gaps ?? []
  const config = gaps.filter(g => g.kind === 'CONFIG_GAP')
  const reviews = gaps.filter(g => g.kind === 'OPERATIONAL_REVIEW')
  const p = draft.plan
  const canApply = !!p && p.dry_run_summary.ok && draft.picked.length > 0 && !apply.isPending

  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-400">
        A checklist read from your own store records, and drafts you review before anything changes.
        Orders, refunds, disputes and stock are only shown here, with a link to where you handle them.
      </p>

      <section aria-labelledby="readiness" className={BOX}>
        <h3 id="readiness" className="text-sm font-medium text-white">Store readiness</h3>
        {audit.isPending ? (
          <p className="mt-2 flex items-center gap-2 text-xs text-slate-400"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Checking your store…</p>
        ) : audit.isError ? (
          <p className="mt-2 text-xs text-red-300">{errorMessage(audit.error)}</p>
        ) : (
          <div className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {audit.data!.rubrics.map(r => (
              <div key={r.rubric} className="rounded-lg border border-white/10 bg-dark-900 p-3">
                <div className="flex items-baseline justify-between gap-2">
                  <p className="text-sm text-slate-200">{RUBRIC_LABEL[r.rubric]}</p>
                  <p className="font-mono text-xs text-slate-300">{r.completion_pct === null ? '—' : `${r.completion_pct}%`}</p>
                </div>
                <div className="mt-2 h-1.5 rounded-full bg-white/10" role="presentation">
                  {r.completion_pct !== null && (
                    <div className="h-1.5 rounded-full bg-brand-400" style={{ width: `${r.completion_pct}%` }} />
                  )}
                </div>
                <p className="mt-2 text-xs text-slate-400">
                  {r.note ? r.note : r.config_gaps === 0 ? 'Nothing to fill in' : `${r.config_gaps} to fill in`}
                </p>
                {r.operational_reviews > 0 && (
                  <p className="mt-1 inline-flex items-center gap-1 rounded-md border border-amber-400/30 bg-amber-400/10 px-1.5 py-0.5 text-xs text-amber-300">
                    <AlertTriangle className="h-3 w-3" aria-hidden /> {r.operational_reviews} to review
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {reviews.length > 0 && (
        <section aria-labelledby="reviews" className={BOX}>
          <h3 id="reviews" className="text-sm font-medium text-white">Needs your review</h3>
          <p className="mt-1 text-xs text-slate-400">The Assistant does not change orders, refunds, disputes or stock.</p>
          <ul className="mt-2 space-y-2">
            {reviews.map(g => (
              <li key={g.code} className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-300">
                <span>{g.message}</span>
                {LINK_TAB[g.link] && (
                  <Button size="sm" variant="outline" onClick={() => onOpenTab(LINK_TAB[g.link])}>
                    Open {RUBRIC_LABEL[g.rubric]} <ArrowRight className="ml-1 h-3.5 w-3.5" aria-hidden />
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      {config.length > 0 && (
        <section aria-labelledby="gaps" className={BOX}>
          <h3 id="gaps" className="text-sm font-medium text-white">To fill in</h3>
          <ul className="mt-2 divide-y divide-white/5">
            {config.map((g, n) => (
              <li key={`${g.code}-${g.target_id}-${n}`} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm text-slate-300">
                <span><span className="text-slate-500">{RUBRIC_LABEL[g.rubric]} · </span>{g.message}</span>
                <span className="flex items-center gap-1">
                  {g.draft_rubric && (
                    <Button size="sm" variant="outline" onClick={() => fix(g)}>
                      Fix with Assistant <ArrowRight className="ml-1 h-3.5 w-3.5" aria-hidden />
                    </Button>
                  )}
                  {LINK_TAB[g.link] && (
                    <Button size="sm" variant="ghost" onClick={() => onOpenTab(LINK_TAB[g.link])}>
                      {g.draft_rubric ? `Open ${LINK_LABEL[g.link]}` : 'Open'}
                    </Button>
                  )}
                </span>
              </li>
            ))}
          </ul>
          {audit.data && audit.data.gaps_total > gaps.length && (
            <p className="mt-2 text-xs text-slate-500">Showing {gaps.length} of {audit.data.gaps_total}.</p>
          )}
        </section>
      )}

      <section id="help-workspace" aria-labelledby="workspace" className={BOX}>
        <h3 id="workspace" className="flex items-center gap-2 text-sm font-medium text-white">
          <Sparkles className="h-4 w-4 text-brand-300" aria-hidden /> Draft a change
        </h3>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <label className="text-xs text-slate-400">What to draft
            <select className={`${FIELD} mt-1`} value={draft.rubric}
                    onChange={e => setDraft({ ...EMPTY, rubric: e.target.value as HelpDraftRubric })}>
              {(Object.keys(DRAFT_LABEL) as HelpDraftRubric[]).map(r => <option key={r} value={r}>{DRAFT_LABEL[r]}</option>)}
            </select>
          </label>
          {needsTarget && (
            <label className="text-xs text-slate-400">{draft.rubric === 'categories' ? 'Category' : 'Product'}
              <select className={`${FIELD} mt-1`} value={draft.target}
                      onChange={e => setDraft(d => ({ ...d, target: e.target.value, plan: null, picked: [] }))}>
                <option value="">Choose…</option>
                {targets.map(t => <option key={t.id} value={t.id}>{t.label}</option>)}
              </select>
            </label>
          )}
        </div>
        {draft.forItem && (
          <p className="mt-3 rounded-lg border border-white/10 bg-white/[0.04] px-3 py-2 text-xs text-slate-300">
            For: <strong className="text-slate-100">{draft.forItem}</strong>
          </p>
        )}
        <label className="mt-3 block text-xs text-slate-400">Your facts
          <span className="mt-0.5 block text-slate-500">
            Write the way you would to a colleague: sentences, a bullet list, text from the label, or lines such
            as “Brand: Acme”. Only what you write here, or what your store already holds, is used.
          </span>
          <textarea className={`${FIELD} mt-1 min-h-28`} maxLength={4000} value={draft.input}
                    placeholder={PLACEHOLDER[draft.rubric]}
                    onChange={e => setDraft(d => ({ ...d, input: e.target.value }))} />
        </label>
        {(draft.chips?.length ?? 0) > 0 && (
          <div className="mt-2">
            <p className="text-xs text-slate-500">Starters from your ready products. Click to add one, then edit it.</p>
            <div className="mt-1 flex flex-wrap gap-1.5">
              {draft.chips!.map(c => (
                <button key={c} type="button" onClick={() => addLine(c)}
                        className="rounded-full border border-white/15 px-2.5 py-1 text-xs text-slate-300 hover:border-brand-400/50 hover:text-slate-100">
                  + {c}
                </button>
              ))}
            </div>
          </div>
        )}

        {p && p.missing_required_facts.length > 0 && (
          <fieldset className="mt-3 rounded-lg border border-amber-400/30 bg-amber-400/5 p-3">
            <legend className="px-1 text-xs font-medium text-amber-300">A few facts are still needed</legend>
            <p className="text-xs text-slate-400">Answer what you can and draft again. Nothing is guessed for you.</p>
            <div className="mt-2 space-y-2">
              {p.missing_required_facts.map(m => (
                <label key={m.key} className="block text-xs text-slate-300">{m.question}
                  <input className={`${FIELD} mt-1`} value={draft.answers[m.key] ?? ''} maxLength={500}
                         onChange={e => setDraft(d => ({ ...d, answers: { ...d.answers, [m.key]: e.target.value } }))} />
                </label>
              ))}
            </div>
          </fieldset>
        )}

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button onClick={() => plan.mutate({ rubric: draft.rubric, target: needsTarget ? draft.target : '' })} disabled={plan.isPending || (needsTarget && !draft.target)}>
            {plan.isPending ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" aria-hidden /> : null}
            {p ? 'Draft again' : 'Draft'}
          </Button>
          {p && <span className="text-xs text-slate-500">
            {p.mode === 'LLM' ? 'Drafted with AI from your facts.' : 'Filled from your facts and templates (no AI).'}
          </span>}
        </div>

        {p && (
          <div className="mt-4 space-y-3">
            {(p.already_matching_fields?.length ?? 0) > 0 && (
              <p className="flex items-start gap-1.5 text-xs text-slate-400">
                <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden />
                {p.already_matching_fields!.map(fieldLabel).join(' and ')} already match{p.already_matching_fields!.length === 1 ? 'es' : ''} your saved settings.
              </p>
            )}
            {p.items.length === 0 ? (
              <p className="text-sm text-slate-400">
                {p.nothing_reason === 'needs_facts' ? 'Answer the questions above, then draft again.'
                  : p.nothing_reason === 'already_saved' ? 'Everything you wrote is already saved: there is nothing to change.'
                    : 'No fact for this record was found in your text. Add a sentence or a line such as “Brand: Acme”.'}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400">
                    <tr>
                      <th className="py-1 pr-2"><span className="sr-only">Apply</span></th>
                      <th className="pr-3">Field</th><th className="pr-3">Current</th><th className="pr-3">Proposed</th><th>Source</th>
                    </tr>
                  </thead>
                  <tbody className="align-top text-slate-300">
                    {p.items.map(i => (
                      <tr key={i.field} className="border-t border-white/5">
                        <td className="py-2 pr-2">
                          <input type="checkbox" aria-label={`Apply ${i.field}`} checked={draft.picked.includes(i.field)}
                                 onChange={() => togglePick(i.field)} />
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-200">{i.field}</td>
                        <td className="max-w-[16rem] whitespace-pre-wrap break-words py-2 pr-3 text-slate-500">{show(i.current)}</td>
                        <td className="max-w-[16rem] whitespace-pre-wrap break-words py-2 pr-3">{show(i.proposed)}</td>
                        <td className="py-2">
                          <span className={`whitespace-nowrap rounded-md border px-1.5 py-0.5 ${PROVENANCE[i.provenance][1]}`}>
                            {PROVENANCE[i.provenance][0]}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <p className="mt-1 text-xs text-slate-500">Fields that already have a value start unticked.</p>
              </div>
            )}
            {p.dry_run_summary.score_before !== undefined && (
              <p className="text-xs text-slate-300">
                Readiness score {p.dry_run_summary.score_before} → <strong>{p.dry_run_summary.score_after}</strong>
                {p.dry_run_summary.tier_after ? ` (${p.dry_run_summary.tier_after})` : ''}
              </p>
            )}
            {p.dry_run_summary.errors.length > 0 && (
              <ul className="space-y-1 text-xs text-red-300">
                {p.dry_run_summary.errors.map(e => <li key={e}>{e}</li>)}
              </ul>
            )}
            {p.dry_run_summary.warnings.length > 0 && (
              <ul className="space-y-1 text-xs text-amber-300">
                {p.dry_run_summary.warnings.map(w => <li key={w} className="flex gap-1"><AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" aria-hidden />{w}</li>)}
              </ul>
            )}
            <Button onClick={() => apply.mutate(draft.key)} disabled={!canApply}>
              {apply.isPending ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" aria-hidden /> : <Check className="mr-1.5 h-4 w-4" aria-hidden />}
              Apply Selected Changes
            </Button>
          </div>
        )}
      </section>

      <HelpTablesPanel store={store} storageKey={storageKey} preset={tablePreset} />
      <HelpGuidancePanel store={store} onOpenTab={onOpenTab} initialView={initialView} />
    </div>
  )
}
