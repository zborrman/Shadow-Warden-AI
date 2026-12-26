'use client'
import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import Link from 'next/link'
import { useSearchParams } from 'next/navigation'
import { Package, Plus, Search, SlidersHorizontal } from 'lucide-react'
import { buildFacets, facetLabels, productFacetValues, useColumns } from '@/lib/storefront/card'
import { useCart } from '@/lib/storefront/cart'
import { fmt } from '@/lib/storefront/i18n'
import { cn } from '@/lib/utils'
import type { Feed, FeedProduct, PublicCategory } from '@/lib/storefront/types'
import { imageSrc, Price } from './Price'
import { QuickView } from './QuickView'
import { useStorefront } from './StorefrontProvider'

/** Every category id under (and including) each category. */
function subtrees(cats: PublicCategory[]): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  const walk = (c: PublicCategory): Set<string> => {
    const ids = new Set([c.id])
    c.children.forEach(ch => walk(ch).forEach(id => ids.add(id)))
    out.set(c.id, ids)
    return ids
  }
  cats.forEach(walk)
  return out
}

function findCategory(cats: PublicCategory[], id: string): PublicCategory | null {
  for (const c of cats) {
    if (c.id === id) return c
    const hit = findCategory(c.children, id)
    if (hit) return hit
  }
  return null
}

export function ProductCard({ product, onQuickView, open }: {
  product: FeedProduct; onQuickView?: (id: string) => void; open?: boolean
}) {
  const { t, base, store, nameOf } = useStorefront()
  const cart = useCart(store.slug)
  const name = nameOf(product)
  const img = product.images[0]
  const inCart = cart.qtyOf(product.id)
  const soldOut = product.available <= 0
  const options = product.variant_cards?.length ?? 0
  const chips = (product.sales_sheet_chips ?? []).slice(0, 3)
  return (
    <li className={cn('group flex flex-col overflow-hidden rounded-xl border bg-dark-800 transition-colors hover:border-brand-400/40',
                      open ? 'border-brand-400/60' : 'border-white/10')}>
      <Link href={`${base}/p/${product.id}/`} className="flex flex-1 flex-col focus-visible:outline-none
                                                        focus-visible:ring-2 focus-visible:ring-brand-400">
        <div className="aspect-square bg-dark-700">
          {img ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img src={imageSrc(img.url)} alt={fmt(t.photoOf, { name })} width={img.width} height={img.height}
                 loading="lazy" className="h-full w-full object-cover" />
          ) : (
            <div className="flex h-full items-center justify-center text-slate-400">
              <Package className="h-10 w-10" aria-hidden />
            </div>
          )}
        </div>
        <div className="flex flex-1 flex-col gap-1.5 p-3">
          <h2 className="line-clamp-2 text-sm font-semibold text-slate-100">{name}</h2>
          {chips.length > 0 && (
            <ul className="flex flex-wrap gap-1">
              {chips.map(c => (
                <li key={c} className="max-w-full truncate rounded bg-white/[0.06] px-1.5 py-0.5 text-[11px] text-slate-300">{c}</li>
              ))}
            </ul>
          )}
          <Price product={product} />
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
            <span className={soldOut ? 'text-red-400' : 'text-slate-400'}>
              {soldOut ? t.outOfStock : fmt(t.available, { n: product.available })}
            </span>
            {options > 1 && <span className="rounded-full border border-white/10 px-1.5 text-[11px] text-slate-300">{fmt(t.cardOptionsCount, { n: options })}</span>}
            {product.badges?.includes('Verified specs') && <span className="text-emerald-400">{t.verifiedSpecs}</span>}
          </div>
        </div>
      </Link>
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1.5 border-t border-white/[0.06] px-3 py-2">
        {onQuickView ? (
          <button type="button" onClick={() => onQuickView(product.id)} aria-expanded={!!open}
                  className="whitespace-nowrap text-xs text-brand-300 hover:underline focus-visible:outline-none focus-visible:ring-2
                             focus-visible:ring-brand-400">
            {t.cardQuickView}
          </button>
        ) : (
          <span className="text-xs text-brand-300" aria-live="polite">{inCart > 0 ? fmt(t.inCart, { n: inCart }) : ''}</span>
        )}
        <button type="button" disabled={soldOut || inCart >= product.available}
                onClick={() => cart.add(product.id, 1, product.available)}
                className="flex h-8 items-center gap-1 whitespace-nowrap rounded-lg bg-brand-500 px-3 text-xs font-bold
                           text-dark-950 transition-[filter,transform] hover:brightness-110 active:scale-[.97]
                           disabled:cursor-not-allowed disabled:opacity-40">
          <Plus className="h-3.5 w-3.5" aria-hidden />{t.addToCart}
        </button>
      </div>
    </li>
  )
}

export function Catalog({ feed }: { feed: Feed }) {
  const { t, store, nameOf, descriptionOf } = useStorefront()
  const params = useSearchParams()
  const categoryId = params.get('c') ?? ''
  const [query, setQuery] = useState('')
  const [inStock, setInStock] = useState(false)
  const [picked, setPicked] = useState<Record<string, string[]>>({})
  const [openId, setOpenId] = useState<string | null>(null)
  const cols = useColumns()
  const closeView = useCallback(() => setOpenId(null), [])
  // Filters and an open preview belong to the category they were set in.
  useEffect(() => { setPicked({}); setOpenId(null) }, [categoryId])

  const trees = useMemo(() => subtrees(feed.categories), [feed.categories])
  const category = categoryId ? findCategory(feed.categories, categoryId) : null

  const inCategory = useMemo(() => {
    const allowed = category ? trees.get(category.id) : null
    return feed.products.filter(p => !allowed || allowed.has(p.category_id) || (p.category_ids ?? []).some(id => allowed.has(id)))
  }, [feed.products, category, trees])
  const facets = useMemo(() => buildFacets(inCategory), [inCategory])
  // A choice counts only while the current feed still offers it, so a refreshed feed never keeps a
  // stale choice that hides every product.
  const active = useMemo(() => {
    const out: Record<string, string[]> = {}
    for (const f of facets) {
      const vals = (picked[f.key] ?? []).filter(v => f.values.includes(v))
      if (vals.length) out[f.key] = vals
    }
    return out
  }, [facets, picked])
  const activeFilters = Object.values(active).reduce((n, v) => n + v.length, 0)

  const shown = useMemo(() => {
    const q = query.trim().toLocaleLowerCase()
    return inCategory.filter(p =>
      (!inStock || p.available > 0)
      && (!q || `${nameOf(p)} ${descriptionOf(p)} ${p.name}`.toLocaleLowerCase().includes(q))
      && Object.entries(active).every(([k, vals]) =>
        vals.length === 0 || productFacetValues(p, k).some(v => vals.includes(v))))
  }, [inCategory, inStock, query, active, nameOf, descriptionOf])

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">{category?.name ?? store.name}</h1>
        {!category && store.description && (
          <p className="mt-1 max-w-2xl text-sm text-slate-400">{store.description}</p>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <label className="relative min-w-[200px] flex-1 sm:max-w-sm">
          <span className="sr-only">{t.search}</span>
          <Search className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden />
          <input type="search" value={query} onChange={e => setQuery(e.target.value)} placeholder={t.search}
                 className="h-10 w-full rounded-lg border border-white/10 bg-dark-800 ps-9 pe-3 text-sm
                            text-slate-100 placeholder:text-slate-400 focus:outline-none
                            focus-visible:ring-2 focus-visible:ring-brand-400" />
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={inStock} onChange={e => setInStock(e.target.checked)}
                 className="h-4 w-4 accent-sky-500" />
          {t.inStockOnly}
        </label>
      </div>

      <div className="lg:flex lg:items-start lg:gap-6">
        {facets.length > 0 && (
          <details className="mb-4 rounded-xl border border-white/10 bg-dark-800 p-3 lg:sticky lg:top-4 lg:mb-0 lg:w-56
                              lg:shrink-0 lg:[&>summary]:pointer-events-none" open>
            <summary className="flex cursor-pointer items-center gap-2 text-sm font-semibold text-slate-100">
              <SlidersHorizontal className="h-4 w-4" aria-hidden />{t.cardFilters}
              {activeFilters > 0 && <span className="rounded-full bg-brand-500 px-1.5 text-xs text-dark-950">{activeFilters}</span>}
            </summary>
            <div className="mt-3 space-y-4">
              {facets.map(f => { const labels = facetLabels(t, f.values); return (
                <fieldset key={f.key} className="space-y-1.5">
                  <legend className="text-xs font-semibold uppercase tracking-wide text-slate-400">{f.label}</legend>
                  {f.values.map(v => (
                    <label key={v} className="flex items-center gap-2 text-sm text-slate-300">
                      <input type="checkbox" className="h-4 w-4 accent-sky-500"
                             checked={(active[f.key] ?? []).includes(v)}
                             onChange={e => setPicked(prev => {
                               const cur = new Set(prev[f.key] ?? [])
                               if (e.target.checked) cur.add(v); else cur.delete(v)
                               return { ...prev, [f.key]: [...cur] }
                             })} />
                      <span className="truncate">{labels.get(v) ?? v}</span>
                    </label>
                  ))}
                </fieldset>
              ) })}
              {activeFilters > 0 && (
                <button type="button" onClick={() => setPicked({})} className="text-xs text-brand-300 hover:underline">
                  {t.cardClearFilters}
                </button>
              )}
            </div>
          </details>
        )}

        <div className="min-w-0 flex-1">
          {shown.length === 0 ? (
            <div className="rounded-xl border border-dashed border-white/10 px-4 py-10 text-center text-sm text-slate-400">
              <p>{t.noProducts}</p>
              {activeFilters > 0 && (
                <button type="button" onClick={() => setPicked({})} className="mt-2 text-brand-300 hover:underline">
                  {t.cardClearFilters}
                </button>
              )}
            </div>
          ) : (
            <ul className="grid grid-cols-2 gap-3 sm:grid-cols-3 sm:gap-4 xl:grid-cols-4 2xl:grid-cols-5">
              {shown.map((p, i) => {
                const openIdx = openId ? shown.findIndex(x => x.id === openId) : -1
                const showDrawer = openIdx >= 0 && i === Math.min(Math.ceil((openIdx + 1) / cols) * cols, shown.length) - 1
                return (
                  <Fragment key={p.id}>
                    <ProductCard product={p} open={openId === p.id}
                                 onQuickView={id => setOpenId(cur => (cur === id ? null : id))} />
                    {showDrawer && (
                      <li className="col-span-full">
                        <QuickView key={shown[openIdx].id} product={shown[openIdx]} onClose={closeView} />
                      </li>
                    )}
                  </Fragment>
                )
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
