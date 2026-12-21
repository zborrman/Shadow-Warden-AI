'use client'
import { fmt, useUi } from '@/lib/ui-i18n'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Loader2, Pencil, Plus, Trash2 } from 'lucide-react'
import clsx from 'clsx'
import { Button } from '@/components/ui'
import { SLUG_RE, errorMessage, storeApi, type Category, type CategoryNode, type Store } from '@/lib/storeApi'
import { EmptyState, SelectInput, TextInput } from './fields'
import { CategoryDrawer, MAX_DEPTH, MODE_LABEL } from './CategoryDrawer'

export { MAX_DEPTH }

/** Depth-first list of [category, depth] — for indenting and for parent pickers. */
export function flatten(nodes: Category[], depth = 0): [Category, number][] {
  return nodes.flatMap(n => [[n, depth] as [Category, number], ...flatten(n.children, depth + 1)])
}

export function useCategories(storeId: string) {
  return useQuery({ queryKey: ['m2m-categories', storeId], queryFn: () => storeApi.categories(storeId) })
}

/** The seller's tree with counts, archetypes and notices (portal route). */
export function useCatalogTree(storeId: string) {
  return useQuery({ queryKey: ['m2m-catalog-tree', storeId], queryFn: () => storeApi.catalogTree(storeId) })
}

function walk(nodes: CategoryNode[]): CategoryNode[] {
  return nodes.flatMap(n => [n, ...walk(n.children)])
}

const ARCHETYPE_NAME: Record<string, string> = {
  AUTOMOTIVE_FITMENT: 'Automotive parts', ELECTRONICS_HARDWARE: 'Electronics and hardware',
  INDUSTRIAL_CHEMICALS_PAINT: 'Paint, chemicals and coatings', BEAUTY_COSMETICS_FRAGRANCE: 'Beauty, cosmetics and fragrance',
  APPAREL_FOOTWEAR: 'Apparel and footwear', HOME_AUDIO_FURNITURE: 'Home, audio and furniture',
  FOOD_SUPPLEMENTS: 'Food and supplements', GENERAL_MERCHANDISE: 'General merchandise',
}
const archetypeName = (a: string) => ARCHETYPE_NAME[a] ?? a

export function CategoriesTab({ store }: { store: Store }) {
  const qc = useQueryClient()
  const tree = useCategories(store.id)
  const catalog = useCatalogTree(store.id)
  const rows = walk(catalog.data?.tree ?? [])
  const [editing, setEditing] = useState<string | null>(null)
  const editNode = rows.find(r => r.id === editing)
  const flat = flatten(tree.data ?? [])
  const { t } = useUi()
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [parent, setParent] = useState('')

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['m2m-categories', store.id] })
    qc.invalidateQueries({ queryKey: ['m2m-catalog-tree', store.id] })
  }
  const create = useMutation({
    mutationFn: () => storeApi.createCategory(store.id, {
      name: name.trim(), slug, parent_id: parent, position: flat.length,
    }),
    onSuccess: () => { setName(''); setSlug(''); refresh(); toast.success(t('Category added')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({
    mutationFn: storeApi.deleteCategory,
    onSuccess: () => { refresh(); toast.success(t('Category deleted')) },
    onError: e => toast.error(errorMessage(e)),
  })

  const slugError = slug && !SLUG_RE.test(slug) ? t('Lowercase letters, digits and hyphens.') : undefined
  // A parent at depth 4 would put the new category at depth 5, one past the limit.
  const parents = flat.filter(([, d]) => d < MAX_DEPTH - 1)

  return (
    <div className="space-y-6">
      <form
        onSubmit={e => { e.preventDefault(); if (name.trim() && slug && !slugError) create.mutate() }}
        className="grid gap-4 rounded-xl border border-white/10 bg-dark-800 p-4 sm:grid-cols-[1fr_1fr_1fr_auto] sm:items-end"
      >
        <TextInput
          label={t('Name')}
          value={name}
          onChange={e => {
            setName(e.target.value)
            setSlug(e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40))
          }}
          maxLength={120}
          required
        />
        <TextInput label={t('Slug')} value={slug} onChange={e => setSlug(e.target.value.toLowerCase())}
                   error={slugError} spellCheck={false} required />
        <SelectInput label={t('Parent')} value={parent} onChange={e => setParent(e.target.value)}>
          <option value="">{t('Top level')}</option>
          {parents.map(([c, d]) => <option key={c.id} value={c.id}>{'— '.repeat(d)}{c.name}</option>)}
        </SelectInput>
        <Button type="submit" disabled={!name.trim() || !slug || Boolean(slugError) || create.isPending}>
          {create.isPending ? <Loader2 className="animate-spin" /> : <Plus />} {t('Add')}
        </Button>
      </form>

      {(tree.isLoading || catalog.isLoading) && <p className="text-sm text-slate-500">{t('Loading categories…')}</p>}
      {tree.isError && <p className="text-sm text-red-400" role="alert">{errorMessage(tree.error)}</p>}
      {catalog.isError && <p className="text-sm text-red-400" role="alert">{errorMessage(catalog.error)}</p>}
      {tree.data && flat.length === 0 && (
        <EmptyState title={t('No categories')} body={fmt(t('Group products into a tree up to {n} levels deep.'), { n: MAX_DEPTH })} />
      )}
      {rows.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-white/10 bg-dark-800">
          <ul role="tree" aria-label={t('Categories')} className="min-w-[760px] divide-y divide-white/[0.06]">
            <li role="presentation" className="grid grid-cols-[minmax(0,1fr)_170px_84px_56px_76px_84px] items-center gap-3 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
              <span>{t('Category')}</span><span>{t('Archetype')}</span><span>{t('Mode')}</span>
              <span className="text-right">{t('SKUs')}</span><span className="text-right">{t('AI-ready')}</span><span />
            </li>
            {rows.map(c => (
              <li key={c.id} role="treeitem" aria-level={c.depth} aria-selected={false}
                className="grid grid-cols-[minmax(0,1fr)_170px_84px_56px_76px_84px] items-center gap-3 px-4 py-2.5"
                style={{ paddingLeft: 16 + (c.depth - 1) * 20 }}>
                <span className="min-w-0">
                  <span className={clsx('block truncate text-sm text-slate-200', !c.is_visible && 'opacity-60')}>
                    {c.name}{!c.is_visible && <span className="ml-2 text-xs text-slate-500">{t('hidden')}</span>}
                  </span>
                  <span className="block truncate font-mono text-xs text-slate-500">{c.slug}</span>
                </span>
                <span className="min-w-0">
                  <span className="inline-block max-w-full truncate rounded border border-white/10 px-2 py-0.5 text-xs text-slate-300"
                    title={c.archetype.source === 'category' ? undefined : c.archetype.source === 'ancestor' ? t('Inherited from a parent') : t('Default')}>
                    {archetypeName(c.archetype.archetype)}{c.archetype.source !== 'category' && ' ·'}
                  </span>
                </span>
                <span>
                  <span className={clsx('inline-block rounded border px-2 py-0.5 text-xs',
                    c.collection_mode === 'MANUAL' ? 'border-white/10 text-slate-400' : 'border-sky-500/40 text-sky-300')}>
                    {t(MODE_LABEL[c.collection_mode])}
                  </span>
                </span>
                <span className="text-right font-mono text-sm text-slate-300">{c.sku_count}</span>
                <span className="text-right font-mono text-sm text-slate-300" title={c.ai_ready_pct === null ? t('No products yet') : undefined}>
                  {c.ai_ready_pct === null ? '—' : `${c.ai_ready_pct}%`}
                </span>
                <span className="flex justify-end gap-1">
                  <Button variant="ghost" size="icon-sm" aria-label={`Edit ${c.name}`} title={t('Edit')} onClick={() => setEditing(c.id)}>
                    <Pencil />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Delete ${c.name}`}
                    title={c.children.length ? t('Delete its subcategories first') : t('Delete')}
                    disabled={c.children.length > 0 || remove.isPending}
                    onClick={() => { if (confirm(fmt(t('Delete category "{name}"?'), { name: c.name }))) remove.mutate(c.id) }}
                  >
                    <Trash2 />
                  </Button>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {editNode && (
        <CategoryDrawer key={editNode.id} store={store} node={editNode} all={catalog.data?.tree ?? []} onClose={() => setEditing(null)} />
      )}
    </div>
  )
}
