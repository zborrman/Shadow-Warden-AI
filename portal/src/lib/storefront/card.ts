/**
 * portal/src/lib/storefront/card.ts
 * Helpers for the product card surface (sales sheet, quick view, product page).
 * The card copy is English on purpose: the public card surface follows the English-only
 * policy of 2026-12-05, and every fact on it comes from the gateway's card payload.
 */
import { useEffect, useState } from 'react'
import type { FeedProduct, VariantCard } from './types'

export const CARD_COPY = {
  quickView: 'Quick view',
  close: 'Close preview',
  openFullPage: 'Open full page',
  topHighlights: 'Top highlights',
  confirmedFromSpecs: 'Confirmed from product specs',
  techSpecs: 'Technical specs',
  askAgent: 'Ask the sales agent',
  askAgentNote: 'Answers come from this store\u2019s own product data.',
  variants: 'Options',
  variantsCount: (n: number) => `${n} options`,
  from: 'From',
  filters: 'Filters',
  clearFilters: 'Clear filters',
  shipTo: 'Ship to',
  checkDelivery: 'Check delivery',
  breadcrumbHome: 'All products',
  requestQuote: 'Request quote',
  addToCart: 'Add to cart',
} as const

/** "voltage_v" -> "Voltage v"; the seller's own key is only made readable, never reworded. */
export function humanize(key: string): string {
  const t = key.replace(/[_-]+/g, ' ').trim()
  return t ? t[0].toUpperCase() + t.slice(1) : key
}

/** One printable string for a spec value, or null when it is not a short fact. */
export function specText(v: unknown): string | null {
  if (typeof v === 'string') return v.trim() ? v.trim() : null
  if (typeof v === 'number' && Number.isFinite(v)) return String(v)
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (Array.isArray(v)) {
    const parts = v.map(specText).filter((x): x is string => x !== null)
    return parts.length ? parts.join(', ') : null
  }
  return null
}

export interface Facet { key: string; label: string; values: string[] }

/** Filters built from values the products really carry: 2-12 distinct short values on at least two products. */
export function buildFacets(products: FeedProduct[]): Facet[] {
  const seen = new Map<string, Map<string, number>>()
  const carriers = new Map<string, Set<string>>()   // products that carry the key at all
  for (const p of products) {
    for (const [k, raw] of Object.entries(p.specs ?? {})) {
      const vals = Array.isArray(raw) ? raw : [raw]
      for (const v of new Set(vals.map(x => (typeof x === 'object' ? null : specText(x))))) {
        if (!v || v.length > 32) continue
        const m = seen.get(k) ?? new Map<string, number>()
        m.set(v, (m.get(v) ?? 0) + 1)
        seen.set(k, m)
        carriers.set(k, (carriers.get(k) ?? new Set<string>()).add(p.id))
      }
    }
  }
  const out: Facet[] = []
  for (const [k, m] of seen) {
    if (m.size >= 2 && m.size <= 12 && (carriers.get(k)?.size ?? 0) >= 2) {
      out.push({ key: k, label: humanize(k), values: [...m.keys()].sort() })
    }
  }
  return out.sort((a, b) => a.label.localeCompare(b.label)).slice(0, 6)
}

export function productFacetValues(p: FeedProduct, key: string): string[] {
  const raw = p.specs?.[key]
  const vals = Array.isArray(raw) ? raw : [raw]
  return vals.map(v => (typeof v === 'object' ? null : specText(v))).filter((x): x is string => x !== null)
}

/**
 * The "From" amount: the lowest price among the product and its options in one currency, but only
 * when they differ. One price everywhere is shown as that price, with no "From".
 */
export function fromPrice(base: number, cards: VariantCard[] | undefined, currency: string): number | null {
  const prices = [base, ...(cards ?? []).filter(c => c.currency === currency).map(c => c.price_minor)]
  return new Set(prices).size > 1 ? Math.min(...prices) : null
}

/** Grid columns at the current width; mirrors the tailwind breakpoints of the grid classes. */
export function useColumns(): number {
  const [cols, setCols] = useState(2)
  useEffect(() => {
    const q = [
      [window.matchMedia('(min-width: 1536px)'), 5],
      [window.matchMedia('(min-width: 1280px)'), 4],
      [window.matchMedia('(min-width: 640px)'), 3],
    ] as const
    const read = () => setCols((q.find(([m]) => m.matches)?.[1]) ?? 2)
    read()
    q.forEach(([m]) => m.addEventListener('change', read))
    return () => q.forEach(([m]) => m.removeEventListener('change', read))
  }, [])
  return cols
}
