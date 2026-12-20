'use client'
import { fmt } from '@/lib/storefront/i18n'
import { PUBLIC_API } from '@/lib/storefront/orders'
import type { FeedProduct } from '@/lib/storefront/types'
import { convertUnitPrice } from '@/lib/storefront/units'
import { cn } from '@/lib/utils'
import { useStorefront } from './StorefrontProvider'

export { PUBLIC_API }
export const imageSrc = (url: string) => `${PUBLIC_API}${url}`

/** The seller's price per unit, plus the other unit system marked approximate. */
export function Price({ product, size = 'md', from }: { product: FeedProduct; size?: 'md' | 'lg'; from?: number }) {
  const { t, money, priceOf, units } = useStorefront()
  const base = priceOf(product)
  if (!base) return null
  // "From" keeps every qualifier of the price: the unit, the other unit system and the currency note.
  const price = from === undefined ? base : { ...base, amountMinor: from }
  const other = convertUnitPrice(price.amountMinor, product.unit, units)
  return (
    <div>
      <p className={cn('font-mono font-bold text-slate-100', size === 'lg' ? 'text-2xl' : 'text-base')}>
        {from !== undefined && <span className="me-1 font-sans text-xs font-normal text-slate-400">From</span>}
        {money(price.amountMinor, price.currency)}
        {product.unit && (
          <span className="ms-1 font-sans text-xs font-normal text-slate-400">
            {fmt(t.perUnit, { unit: product.unit })}
          </span>
        )}
      </p>
      {other && (
        <p className="text-xs text-slate-400">
          {t.approx} {money(other.amountMinor, price.currency)} {fmt(t.perUnit, { unit: other.unit })}
        </p>
      )}
      {price.fallback && (
        <p className="text-xs text-amber-400">{fmt(t.pricedOnlyIn, { cur: price.currency })}</p>
      )}
    </div>
  )
}
