'use client'
import { useRef, useState } from 'react'
import Link from 'next/link'
import { Check, ChevronRight, Package, Plus, Truck } from 'lucide-react'
import { CARD_COPY, humanize, specText } from '@/lib/storefront/card'
import { MAX_QTY, useCart } from '@/lib/storefront/cart'
import { fmt } from '@/lib/storefront/i18n'
import type { FeedProduct, PublicCategory, ShippingQuote } from '@/lib/storefront/types'
import { cn } from '@/lib/utils'
import { AskAgent } from './AskAgent'
import { imageSrc, PUBLIC_API, Price } from './Price'
import { Highlights, VariantPicker } from './QuickView'
import { useStorefront } from './StorefrontProvider'

export function ProductView({ product }: { product: FeedProduct }) {
  const { t, base, store, nameOf, descriptionOf } = useStorefront()
  const cart = useCart(store.slug)
  const [shown, setShown] = useState(0)
  const [qty, setQty] = useState(1)
  const [added, setAdded] = useState(false)
  const name = nameOf(product)
  const inCart = cart.qtyOf(product.id)
  const room = Math.max(0, Math.min(product.available, MAX_QTY) - inCart)
  const img = product.images[shown]
  const trail = categoryTrail(store.categories, product.category_id)
  const [variant, setVariant] = useState(product.variant_cards?.[0]?.id ?? '')

  return (
    <div className="space-y-5">
      <nav aria-label="Breadcrumb">
        <ol className="flex flex-wrap items-center gap-1 text-sm text-slate-400">
          <li><Link href={`${base}/`} className="hover:text-slate-100">{CARD_COPY.breadcrumbHome}</Link></li>
          {trail.map(c => (
            <li key={c.id} className="flex items-center gap-1">
              <ChevronRight className="h-3.5 w-3.5 rtl:rotate-180" aria-hidden />
              <Link href={`${base}/?c=${c.id}`} className="hover:text-slate-100">{c.name}</Link>
            </li>
          ))}
          <li className="flex items-center gap-1 text-slate-200" aria-current="page">
            <ChevronRight className="h-3.5 w-3.5 rtl:rotate-180" aria-hidden /><span className="truncate">{name}</span>
          </li>
        </ol>
      </nav>
      {product.card_template?.compatibility_banner && (
        <p role="note" className="rounded-lg border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-sm text-amber-200">
          {product.card_template.compatibility_banner}
        </p>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-3">
          <div className="aspect-square overflow-hidden rounded-xl border border-white/10 bg-dark-700">
            {img ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={imageSrc(img.url)} alt={fmt(t.photoOf, { name })} width={img.width} height={img.height}
                   className="h-full w-full object-contain" />
            ) : (
              <div className="flex h-full items-center justify-center text-slate-400">
                <Package className="h-16 w-16" aria-hidden />
              </div>
            )}
          </div>
          {product.images.length > 1 && (
            <ul className="flex flex-wrap gap-2">
              {product.images.map((im, i) => (
                <li key={im.id}>
                  <button type="button" onClick={() => setShown(i)} aria-pressed={i === shown}
                          aria-label={fmt(t.photoCount, { i: i + 1, n: product.images.length })}
                          className={cn('h-16 w-16 overflow-hidden rounded-lg border-2 transition-colors',
                            i === shown ? 'border-brand-400' : 'border-transparent opacity-70 hover:opacity-100')}>
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={imageSrc(im.url)} alt="" loading="lazy" className="h-full w-full object-cover" />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <AskAgent product={product} />
        </div>

        <div className="space-y-4">
          <h1 className="text-2xl font-bold text-slate-100">{name}</h1>
          {product.subtitle && <p className="text-sm text-slate-400">{product.subtitle}</p>}
          <Price product={product} size="lg" />
          <p className={product.available > 0 ? 'text-sm text-slate-400' : 'text-sm text-red-400'}>
            {product.available > 0 ? fmt(t.available, { n: product.available }) : t.outOfStock}
          </p>

          <form className="flex flex-wrap items-end gap-3"
                onSubmit={e => {
                  e.preventDefault()
                  if (room <= 0) return
                  cart.add(product.id, Math.min(qty, room), product.available)
                  setQty(1); setAdded(true)
                  window.setTimeout(() => setAdded(false), 2000)
                }}>
            <label className="text-sm text-slate-300">
              <span className="mb-1 block text-xs font-semibold text-slate-400">{t.quantity}</span>
              <input type="number" min={1} max={Math.max(room, 1)} value={qty} disabled={room <= 0}
                     onChange={e => setQty(Math.max(1, Math.min(Number(e.target.value) || 1, Math.max(room, 1))))}
                     className="h-10 w-24 rounded-lg border border-white/10 bg-dark-800 px-3 font-mono text-sm
                                text-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-400" />
            </label>
            <button type="submit" disabled={room <= 0}
                    className="flex h-10 items-center gap-2 rounded-lg bg-brand-500 px-5 text-sm font-bold
                               text-dark-950 transition-[filter,transform] hover:brightness-110
                               active:scale-[.97] disabled:cursor-not-allowed disabled:opacity-40">
              {added ? <Check className="h-4 w-4" aria-hidden /> : <Plus className="h-4 w-4" aria-hidden />}
              {added ? t.addedToCart : t.addToCart}
            </button>
            <span className="text-xs text-brand-300" aria-live="polite">
              {inCart > 0 ? fmt(t.inCart, { n: inCart }) : ''}
            </span>
          </form>

          <VariantPicker cards={product.variant_cards ?? []} selected={variant} onSelect={setVariant} />
          {(product.variant_cards?.length ?? 0) > 0 && (
            <p className="text-xs text-slate-400">Options show their own price; they are ordered through this product.</p>
          )}
          <DeliveryCheck slug={store.slug} product={product} />
          <Highlights product={product} />
          {descriptionOf(product) && (
            <p className="whitespace-pre-line text-sm leading-relaxed text-slate-300">{descriptionOf(product)}</p>
          )}
          <SpecTable specs={product.specs} />
          <ProductSafety g={product.gpsr} t={t} />
        </div>
      </div>
    </div>
  )
}

/** GPSR Art. 19: who made it, who answers for it in the EU, and how to use it safely. */
function ProductSafety({ g, t }: { g?: FeedProduct['gpsr']; t: { productSafety: string; manufacturer: string; euResponsiblePerson: string; safetyInfo: string } }) {
  if (!g || Object.keys(g).length === 0) return null
  const party = (name?: string, address?: string, contact?: string) =>
    [name, address, contact].filter(Boolean).join(' · ')
  const rows: [string, string][] = [
    [t.manufacturer, party(g.manufacturer, g.manufacturer_address, g.manufacturer_contact)],
    [t.euResponsiblePerson, party(g.eu_rp, g.eu_rp_address, g.eu_rp_contact)],
    [t.safetyInfo, g.warnings ?? ''],
  ].filter((r): r is [string, string] => Boolean(r[1]))
  return (
    <details className="rounded-lg border border-white/10 p-3 text-sm">
      <summary className="cursor-pointer font-medium text-slate-200">{t.productSafety}</summary>
      <dl className="mt-2 space-y-2">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs text-slate-400">{k}</dt>
            <dd className="whitespace-pre-line text-slate-200">{v}</dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

function categoryTrail(tree: PublicCategory[], id: string): PublicCategory[] {
  const walk = (nodes: PublicCategory[], path: PublicCategory[]): PublicCategory[] | null => {
    for (const n of nodes) {
      if (n.id === id) return [...path, n]
      const hit = walk(n.children, [...path, n])
      if (hit) return hit
    }
    return null
  }
  return id ? walk(tree, []) ?? [] : []
}

/** Verified specs only: the gateway sends a spec when the seller supplied or confirmed it. */
function SpecTable({ specs }: { specs?: Record<string, unknown> }) {
  const rows = Object.entries(specs ?? {})
    .map(([k, v]) => [humanize(k), specText(v)] as const)
    .filter((r): r is readonly [string, string] => r[1] !== null)
  if (rows.length === 0) return null
  return (
    <section aria-label={CARD_COPY.techSpecs} className="space-y-1.5">
      <h2 className="text-sm font-semibold text-slate-100">{CARD_COPY.techSpecs}</h2>
      <table className="w-full text-sm">
        <tbody>
          {rows.map(([k, v]) => (
            <tr key={k} className="border-t border-white/[0.06]">
              <th scope="row" className="w-2/5 py-1.5 pe-3 text-start font-normal text-slate-400">{k}</th>
              <td className="py-1.5 text-slate-200">{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

/** Real delivery time for one country, from the seller's own shipping zones (the cart's quote route). */
function DeliveryCheck({ slug, product }: { slug: string; product: FeedProduct }) {
  const { priceOf } = useStorefront()
  const [country, setCountry] = useState('')
  const [state, setState] = useState<'idle' | 'loading' | 'none' | 'error' | ShippingQuote>('idle')
  const price = priceOf(product)
  const ok = /^[A-Za-z]{2}$/.test(country.trim())
  const seq = useRef(0)
  if (!price) return null
  async function check() {
    if (!price || !ok) return
    const mine = ++seq.current
    setState('loading')
    const qs = new URLSearchParams({ country: country.trim().toUpperCase(), currency: price.currency, subtotal_minor: String(price.amountMinor) })
    try {
      const res = await fetch(`${PUBLIC_API}/m2m-store/storefront/${slug}/shipping/quote?${qs}`)
      if (mine !== seq.current) return            // the country changed while this was in flight
      if (res.status === 404) return setState('none')
      if (!res.ok) return setState('error')
      const body = await res.json() as ShippingQuote
      if (mine === seq.current) setState(body)
    } catch { if (mine === seq.current) setState('error') }
  }
  return (
    <div className="space-y-2 rounded-lg border border-white/10 p-3 text-sm">
      <p className="flex items-center gap-1.5 font-medium text-slate-200"><Truck className="h-4 w-4" aria-hidden />{CARD_COPY.checkDelivery}</p>
      <form className="flex items-end gap-2" onSubmit={e => { e.preventDefault(); void check() }}>
        <label className="text-xs text-slate-400">
          <span className="mb-1 block">{CARD_COPY.shipTo} (2-letter code)</span>
          <input value={country} onChange={e => { seq.current++; setCountry(e.target.value.slice(0, 2)); setState('idle') }} maxLength={2}
                 className="h-9 w-20 rounded-lg border border-white/10 bg-dark-800 px-2 font-mono text-sm uppercase text-slate-100
                            focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-400" />
        </label>
        <button type="submit" disabled={!ok || state === 'loading'}
                className="h-9 rounded-lg border border-white/15 px-3 text-xs font-semibold text-slate-100 hover:bg-white/10 disabled:opacity-40">
          {CARD_COPY.checkDelivery}
        </button>
      </form>
      <div aria-live="polite" className="text-xs text-slate-300">
        {state === 'none' && 'This store does not ship to that country.'}
        {state === 'error' && 'Could not check delivery. Try again later.'}
        {typeof state === 'object' && `${state.zone}: ${state.min_days}\u2013${state.max_days} days. Duty is an estimate set by customs, not included here.`}
      </div>
    </div>
  )
}
