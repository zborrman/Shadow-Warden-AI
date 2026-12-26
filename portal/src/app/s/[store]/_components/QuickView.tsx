'use client'
import { useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { Check, Package, Plus, X } from 'lucide-react'
import { specText, humanize } from '@/lib/storefront/card'
import { MAX_QTY, useCart } from '@/lib/storefront/cart'
import type { FeedProduct, VariantCard } from '@/lib/storefront/types'
import { AskAgent } from './AskAgent'
import { imageSrc, Price } from './Price'
import { useStorefront } from './StorefrontProvider'

/**
 * The product's options, by name only. Checkout, order requests and stock reservation work on the
 * parent product (CLAUDE.md, Task 19A), so an option is not picked here and shows no price or stock
 * of its own: the cart line is this product at the price shown above it.
 */
export function VariantList({ cards }: { cards: VariantCard[] }) {
  const { t } = useStorefront()
  const names = [...new Set(cards.map(c => c.option_summary.trim()).filter(Boolean))]
  if (names.length === 0) return null
  return (
    <section aria-label={t.cardOptions} className="space-y-1.5">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-400">{t.cardOptions}</h3>
      <ul className="flex flex-wrap gap-1.5">
        {names.map(n => (
          <li key={n} className="max-w-full truncate rounded-md border border-white/10 px-2 py-1 text-xs text-slate-200">{n}</li>
        ))}
      </ul>
      <p className="text-xs text-slate-400">{t.cardOptionsNote}</p>
    </section>
  )
}

export function Highlights({ product }: { product: FeedProduct }) {
  const { t } = useStorefront()
  const items = product.highlights ?? []
  if (items.length === 0) return null
  return (
    <section aria-label={t.cardTopHighlights} className="space-y-1.5">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
        {t.cardTopHighlights}
        <span className="ms-2 font-normal normal-case tracking-normal text-slate-400">· {t.cardConfirmedFromSpecs}</span>
      </h3>
      <ul className="list-disc space-y-1 ps-5 text-sm text-slate-200">
        {items.map(h => <li key={h}>{h}</li>)}
      </ul>
    </section>
  )
}

/** The inline drawer that opens under a grid row: large photo, options, highlights, agent chips, add to cart. */
export function QuickView({ product, onClose }: { product: FeedProduct; onClose: () => void }) {
  const { base, store, nameOf, t } = useStorefront()
  const cart = useCart(store.slug)
  const ref = useRef<HTMLElement>(null)
  const [added, setAdded] = useState(false)
  const name = nameOf(product)
  const img = product.images[0]
  const room = Math.max(0, Math.min(product.available, MAX_QTY) - cart.qtyOf(product.id))

  useEffect(() => {
    ref.current?.focus({ preventScroll: true })
    ref.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  const specs = Object.entries(product.specs ?? {})
    .map(([k, v]) => [humanize(k), specText(v, t)] as const)
    .filter((r): r is readonly [string, string] => r[1] !== null)
    .slice(0, 4)

  return (
    <section ref={ref} tabIndex={-1} role="region" aria-label={`${t.cardQuickView}: ${name}`}
             className="relative grid gap-5 rounded-xl border border-brand-400/30 bg-dark-800 p-4 outline-none
                        sm:grid-cols-[minmax(0,260px)_1fr] sm:p-5">
      <button type="button" onClick={onClose} aria-label={t.cardClosePreview}
              className="absolute end-3 top-3 rounded-md p-1.5 text-slate-400 hover:bg-white/10 hover:text-slate-100
                         focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400">
        <X className="h-4 w-4" aria-hidden />
      </button>
      <div className="aspect-square overflow-hidden rounded-lg bg-dark-700">
        {img ? (
          // eslint-disable-next-line @next/next/no-img-element
          <img src={imageSrc(img.url)} alt={name} width={img.width} height={img.height} className="h-full w-full object-contain" />
        ) : (
          <div className="flex h-full items-center justify-center text-slate-400"><Package className="h-12 w-12" aria-hidden /></div>
        )}
      </div>
      <div className="min-w-0 space-y-4 pe-8">
        <div>
          <h2 className="text-lg font-bold text-slate-100">{name}</h2>
          {product.subtitle && <p className="text-sm text-slate-400">{product.subtitle}</p>}
        </div>
        <Price product={product} size="lg" />
        <VariantList cards={product.variant_cards ?? []} />
        <Highlights product={product} />
        {specs.length > 0 && !(product.highlights?.length) && (
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
            {specs.map(([k, v]) => (<div key={k}><dt className="text-xs text-slate-400">{k}</dt><dd className="text-slate-200">{v}</dd></div>))}
          </dl>
        )}
        <AskAgent product={product} />
        <div className="flex flex-wrap items-center gap-3 border-t border-white/[0.06] pt-3">
          <button type="button" disabled={room <= 0}
                  onClick={() => { cart.add(product.id, 1, product.available); setAdded(true); window.setTimeout(() => setAdded(false), 2000) }}
                  className="flex h-10 items-center gap-2 rounded-lg bg-brand-500 px-5 text-sm font-bold text-dark-950
                             transition-[filter,transform] hover:brightness-110 active:scale-[.97]
                             disabled:cursor-not-allowed disabled:opacity-40">
            {added ? <Check className="h-4 w-4" aria-hidden /> : <Plus className="h-4 w-4" aria-hidden />}
            {added ? t.addedToCart : t.addToCart}
          </button>
          <Link href={`${base}/p/${product.id}/`} className="text-sm text-brand-300 hover:underline">{t.cardOpenFullPage}</Link>
        </div>
      </div>
    </section>
  )
}
