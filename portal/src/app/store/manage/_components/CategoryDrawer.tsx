'use client'
// Edit Category drawer (Catalog Pro, PR-B). Everything here is the seller's own setup: the archetype
// decides which facts the product profile asks for, the taxonomy path and notices go into the public
// product feeds, and the buying guide is the seller's text shown to buyers as such.
import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Loader2, Save, X } from 'lucide-react'
import clsx from 'clsx'
import { Button } from '@/components/ui'
import {
  DISCLOSURES, errorMessage, storeApi,
  type CategoryEditBody, type CategoryNode, type CollectionMode, type Disclosure, type SmartRules, type Store,
} from '@/lib/storeApi'
import { SelectInput, TextArea, TextInput } from './fields'

export const MAX_DEPTH = 5
export const MODE_LABEL: Record<CollectionMode, string> = { MANUAL: 'Manual', SMART: 'Smart', HYBRID: 'Hybrid' }
const MODE_HINT: Record<CollectionMode, string> = {
  MANUAL: 'You choose the products.',
  SMART: 'Products join by the rules below.',
  HYBRID: 'Your products plus those that match the rules.',
}
const GUIDE_MAX = 600

/** Levels of a subtree, the node itself included. */
export function height(node: CategoryNode): number {
  return 1 + Math.max(0, ...node.children.map(height))
}
function within(node: CategoryNode, id: string): boolean {
  return node.id === id || node.children.some(c => within(c, id))
}

export function CategoryDrawer({ store, node, all, onClose }: {
  store: Store; node: CategoryNode; all: CategoryNode[]; onClose: () => void
}) {
  const qc = useQueryClient()
  const closeRef = useRef<HTMLButtonElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const [name, setName] = useState(node.name)
  const [slug, setSlug] = useState(node.slug)
  const [parent, setParent] = useState(node.parent_id)
  const [arche, setArche] = useState(node.card_archetype)
  const [tax, setTax] = useState(node.standard_taxonomy_path)
  const [mode, setMode] = useState<CollectionMode>(node.collection_mode)
  const [rules, setRules] = useState<SmartRules>(node.smart_rules ?? {})
  const [guide, setGuide] = useState(node.ai_buying_guide)
  const [notices, setNotices] = useState<Disclosure[]>(node.disclosures)
  const [visible, setVisible] = useState(node.is_visible)
  const [showTax, setShowTax] = useState(false)

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null
    closeRef.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { onClose(); return }
      if (e.key !== 'Tab' || !panelRef.current) return
      const items = panelRef.current.querySelectorAll<HTMLElement>(
        'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled])')
      if (!items.length) return
      const first = items[0], last = items[items.length - 1]
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
    }
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('keydown', onKey); opener?.focus() }
  }, [onClose])

  const templates = useQuery({ queryKey: ['m2m-card-templates'], queryFn: storeApi.cardTemplates, staleTime: 3_600_000 })
  const found = useQuery({
    queryKey: ['m2m-taxonomy', tax], queryFn: () => storeApi.taxonomySearch(tax),
    enabled: showTax || Boolean(tax), staleTime: 60_000,
  })

  const flat = useMemo(() => {
    const out: CategoryNode[] = []
    const walk = (ns: CategoryNode[]) => ns.forEach(n => { out.push(n); walk(n.children) })
    walk(all)
    return out
  }, [all])
  // A parent may not be the category or anything below it, and the subtree must still fit in five levels.
  const parents = flat.filter(p => !within(node, p.id) && p.depth + height(node) <= MAX_DEPTH)

  const byArch = new Map((templates.data?.templates ?? []).map(t => [t.archetype, t]))
  const inherited = parent ? flat.find(c => c.id === parent)?.archetype.archetype : undefined
  const shown = byArch.get(arche || inherited || templates.data?.default || '')

  const slugError = slug && (slug.length > 64 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) ? 'Lowercase letters, digits and hyphens.' : undefined
  const taxOk = !tax || tax === node.standard_taxonomy_path || (found.data ?? []).includes(tax)
  const bad = !name.trim() || !slug || Boolean(slugError) || !taxOk

  const save = useMutation({
    mutationFn: () => {
      const body: CategoryEditBody = {
        name: name.trim(), slug, parent_id: parent, card_archetype: arche, standard_taxonomy_path: tax,
        collection_mode: mode, ai_buying_guide: guide.trim(), disclosures: notices, is_visible: visible,
      }
      if (mode !== 'MANUAL') {
        const r: SmartRules = {}
        if (rules.in_stock_only) r.in_stock_only = true
        if (rules.min_ai_score != null && String(rules.min_ai_score) !== '') r.min_ai_score = Number(rules.min_ai_score)
        if (rules.min_price) r.min_price = rules.min_price
        if (rules.max_price) r.max_price = rules.max_price
        if (rules.brand_equals?.trim()) r.brand_equals = rules.brand_equals.trim()
        if (rules.keyword_contains?.trim()) r.keyword_contains = rules.keyword_contains.trim()
        body.smart_rules = r
      }
      return storeApi.editCategory(store.id, node.id, body)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['m2m-catalog-tree', store.id] })
      qc.invalidateQueries({ queryKey: ['m2m-categories', store.id] })
      qc.invalidateQueries({ queryKey: ['agentic'] })
      toast.success('Category saved')
      onClose()
    },
    onError: e => toast.error(errorMessage(e)),
  })

  const toggle = (d: Disclosure) => setNotices(p => (p.includes(d) ? p.filter(x => x !== d) : [...p, d]))

  return (
    <div role="dialog" aria-modal="true" aria-label={`Edit category ${node.name}`}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/40">
      <div ref={panelRef} className="flex h-full w-full max-w-2xl flex-col overflow-y-auto border-l border-white/10 bg-dark-800 p-4 sm:p-6">
        <div className="flex items-start justify-between gap-3 border-b border-white/10 pb-3">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-slate-100">Edit category</h2>
            <p className="truncate text-xs text-slate-500">{node.name}</p>
          </div>
          <button ref={closeRef} type="button" onClick={onClose} aria-label="Close"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-white/5"><X className="h-5 w-5" aria-hidden /></button>
        </div>

        <form className="mt-4 space-y-5" onSubmit={e => { e.preventDefault(); if (!bad) save.mutate() }}>
          <fieldset className="space-y-3">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Basics</legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <TextInput label="Name" value={name} maxLength={120} required onChange={e => setName(e.target.value)} />
              <TextInput label="Slug" value={slug} spellCheck={false} required error={slugError}
                onChange={e => setSlug(e.target.value.toLowerCase())} />
            </div>
            <SelectInput label="Parent" value={parent} onChange={e => setParent(e.target.value)}
              hint={`Up to ${MAX_DEPTH} levels. Choices that would go deeper, or loop back into this branch, are not listed.`}>
              <option value="">Top level</option>
              {parents.map(p => <option key={p.id} value={p.id}>{'— '.repeat(p.depth - 1)}{p.name}</option>)}
            </SelectInput>
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input type="checkbox" checked={visible} onChange={e => setVisible(e.target.checked)} className="h-4 w-4 accent-sky-500" />
              Visible on the storefront
            </label>
          </fieldset>

          <fieldset className="space-y-3">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Card archetype</legend>
            <SelectInput label="Archetype" value={arche} onChange={e => setArche(e.target.value)}
              hint="Decides which facts the product profile asks for. Subcategories inherit it unless they set their own.">
              <option value="">Inherit{inherited ? ` (${byArch.get(inherited)?.display_name ?? inherited})` : ''}</option>
              {(templates.data?.templates ?? []).map(t => <option key={t.archetype} value={t.archetype}>{t.display_name}</option>)}
            </SelectInput>
            {templates.isError && <p className="text-xs text-red-400" role="alert">{errorMessage(templates.error)}</p>}
            {shown && (
              <div className="rounded-lg border border-white/10 p-3" aria-label="Archetype preview">
                <p className="text-xs text-slate-400">Facts the product profile asks for under <strong className="text-slate-200">{shown.display_name}</strong>:</p>
                <ul className="mt-2 flex flex-wrap gap-1.5">
                  {shown.fields.map(f => (
                    <li key={f.key} className={clsx('rounded border px-2 py-0.5 text-xs',
                      f.required_for_ai_ready ? 'border-sky-500/40 text-sky-300' : 'border-white/10 text-slate-400')}>
                      {f.label}{f.required_for_ai_ready ? ' · required' : ''}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </fieldset>

          <fieldset className="space-y-2">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Standard taxonomy</legend>
            <TextInput label="Taxonomy path" value={tax} maxLength={200} autoComplete="off" spellCheck={false}
              onFocus={() => setShowTax(true)}
              onChange={e => { setTax(e.target.value); setShowTax(true) }}
              placeholder="Start typing, for example Beauty or Paint"
              error={tax && !taxOk && !found.isFetching && !(showTax && (found.data ?? []).length > 0) ? 'Pick a path from the list.' : undefined}
              hint="Goes into the public product feeds as the product category. A path from our own list, not Google's or Shopify's." />
            {showTax && (found.data ?? []).length > 0 && !(found.data ?? []).includes(tax) && (
              <ul className="max-h-44 overflow-y-auto rounded-lg border border-white/10" aria-label="Taxonomy suggestions">
                {(found.data ?? []).map(p => (
                  <li key={p}>
                    <button type="button" className="block w-full px-3 py-1.5 text-left text-sm text-slate-300 hover:bg-white/5"
                      onClick={() => { setTax(p); setShowTax(false) }}>{p}</button>
                  </li>
                ))}
              </ul>
            )}
            {tax && <button type="button" className="text-xs text-slate-400 underline" onClick={() => setTax('')}>Clear path</button>}
          </fieldset>

          <fieldset className="space-y-3">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Collection mode</legend>
            <div role="radiogroup" aria-label="Collection mode" className="flex flex-wrap gap-2">
              {(Object.keys(MODE_LABEL) as CollectionMode[]).map(m => (
                <button key={m} type="button" role="radio" aria-checked={mode === m} onClick={() => setMode(m)}
                  className={clsx('rounded-lg border px-3 py-1.5 text-sm',
                    mode === m ? 'border-sky-500/60 bg-sky-500/10 text-sky-300' : 'border-white/10 text-slate-300 hover:bg-white/5')}>
                  {MODE_LABEL[m]}
                </button>
              ))}
            </div>
            <p className="text-xs text-slate-500">{MODE_HINT[mode]}</p>
            {mode !== 'MANUAL' && (
              <div className="grid gap-3 rounded-lg border border-white/10 p-3 sm:grid-cols-2">
                <TextInput label="Name contains" value={rules.keyword_contains ?? ''} maxLength={80}
                  onChange={e => setRules(r => ({ ...r, keyword_contains: e.target.value }))} />
                <TextInput label="Brand is" value={rules.brand_equals ?? ''} maxLength={120}
                  onChange={e => setRules(r => ({ ...r, brand_equals: e.target.value }))} />
                <TextInput label="Minimum price" inputMode="decimal" value={rules.min_price ?? ''}
                  onChange={e => setRules(r => ({ ...r, min_price: e.target.value }))} />
                <TextInput label="Maximum price" inputMode="decimal" value={rules.max_price ?? ''}
                  onChange={e => setRules(r => ({ ...r, max_price: e.target.value }))} />
                <TextInput label="Minimum profile score (0-100)" type="number" min={0} max={100} value={rules.min_ai_score ?? ''}
                  onChange={e => setRules(r => ({ ...r, min_ai_score: e.target.value === '' ? null : Number(e.target.value) }))} />
                <label className="flex items-center gap-2 self-end text-sm text-slate-300">
                  <input type="checkbox" checked={Boolean(rules.in_stock_only)} className="h-4 w-4 accent-sky-500"
                    onChange={e => setRules(r => ({ ...r, in_stock_only: e.target.checked }))} />
                  In stock only
                </label>
                <p className="text-xs text-slate-500 sm:col-span-2">Prices are in the store currency. A rule left blank matches nothing.</p>
              </div>
            )}
          </fieldset>

          <fieldset className="space-y-2">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Sales agent buying guide</legend>
            <TextArea label="Buying guide" rows={4} maxLength={GUIDE_MAX} value={guide} onChange={e => setGuide(e.target.value)}
              hint={`${guide.length}/${GUIDE_MAX}. Your own advice; the sales agent shows it to buyers as the seller's guide.`} />
          </fieldset>

          <fieldset className="space-y-2">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-500">Compliance disclosures</legend>
            <p className="text-xs text-slate-500">
              Notices you declare for products in this category and below. They go into the product feeds as you set them; we do not check them.
            </p>
            <ul className="grid gap-1.5 sm:grid-cols-2">
              {DISCLOSURES.map(([code, label]) => (
                <li key={code}>
                  <label className="flex items-center gap-2 text-sm text-slate-300">
                    <input type="checkbox" checked={notices.includes(code)} onChange={() => toggle(code)} className="h-4 w-4 accent-sky-500" />
                    {label}
                  </label>
                </li>
              ))}
            </ul>
            {node.resolved_disclosures.filter(d => !node.disclosures.includes(d)).length > 0 && (
              <p className="text-xs text-slate-500">
                Also applies from a parent: {node.resolved_disclosures.filter(d => !node.disclosures.includes(d))
                  .map(d => DISCLOSURES.find(x => x[0] === d)?.[1] ?? d).join(', ')}.
              </p>
            )}
          </fieldset>

          <div className="sticky bottom-0 -mx-4 flex justify-end gap-2 border-t border-white/10 bg-dark-800 px-4 py-3 sm:-mx-6 sm:px-6">
            <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
            <Button type="submit" disabled={bad || save.isPending}>
              {save.isPending ? <Loader2 className="animate-spin" /> : <Save />} Save category
            </Button>
          </div>
        </form>
      </div>
    </div>
  )
}
