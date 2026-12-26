/**
 * portal/src/lib/storefront/card.ts
 * Helpers for the product card surface (sales sheet, quick view, product page).
 * Every fact on it comes from the gateway's card payload. The card's own words live in the
 * storefront catalogs (./i18n), like the rest of the storefront UI.
 */
import { useEffect, useState } from 'react'
import type { Dict } from './i18n'
import type { FeedProduct } from './types'

/**
 * The category templates' quick questions (warden/m2m_store/category_card_templates.py), mapped to
 * their catalog key. The chip shows the buyer's language; the store's agent is still asked the
 * English text, which is what it answers from. A question not in this map is shown as sent.
 */
export const QUICK_PROMPT_KEYS: Record<string, keyof Dict> = {
  'Does this fit my vehicle?': 'qpFitVehicle',
  'What is the part number?': 'qpPartNumber',
  'Is it original or aftermarket?': 'qpOriginal',
  'Which ports does it have?': 'qpPorts',
  'What is in the box?': 'qpInBox',
  'Is it compatible with my device?': 'qpCompatible',
  'What is the coverage?': 'qpCoverage',
  'Is there a safety data sheet?': 'qpSafetySheet',
  'What surfaces is it for?': 'qpSurfaces',
  'What are the ingredients?': 'qpIngredients',
  'Which skin type is it for?': 'qpSkinType',
  'How big is it?': 'qpHowBig',
  'What sizes are in stock?': 'qpSizesInStock',
  'How does it fit?': 'qpHowFit',
  'What is it made of?': 'qpMaterial',
  'What are the dimensions?': 'qpDimensions',
  'Does it need assembling?': 'qpAssembly',
  'Does it contain allergens?': 'qpAllergens',
  'What is the best-before date?': 'qpBestBefore',
}

/** The chip label for a quick question in the buyer's language. */
export function quickPromptLabel(t: Dict, prompt: string): string {
  const key = QUICK_PROMPT_KEYS[prompt]
  const label = key ? t[key] : undefined
  return typeof label === 'string' ? label : prompt
}

const UNIT_WORDS: Record<string, keyof Dict> = {
  unit: 'unitWordUnit', piece: 'unitWordPiece', pack: 'unitWordPack', pair: 'unitWordPair',
  set: 'unitWordSet', box: 'unitWordBox', bottle: 'unitWordBottle',
}

/** A selling unit in the buyer's language: common words are translated, symbols (kg, ml) and the seller's own words stay. */
export function unitLabel(t: Dict, unit: string): string {
  const key = UNIT_WORDS[unit.trim().toLowerCase()]
  const label = key ? t[key] : undefined
  return typeof label === 'string' ? label : unit
}

/**
 * A boolean spec as a filter value. The marks start with a control character; a seller value that
 * starts with one is left out of the filters, so a seller's own "Yes" or "No" always stays the
 * seller's words and is never translated, and no seller text can pose as a boolean.
 */
export const FACET_TRUE = '\u0001true'
export const FACET_FALSE = '\u0001false'

const YES_WORDS = new Set(['yes', 'true'])
const NO_WORDS = new Set(['no', 'false'])

/**
 * One filter value. In a boolean spec (some product stores a real true/false under the key) a
 * seller's "Yes"/"No" is the same answer and joins the boolean option, so the filter never shows
 * two identical-looking choices; in any other spec the seller's text stays the seller's words.
 */
function facetValue(v: unknown, boolean = false): string | null {
  if (typeof v === 'boolean') return v ? FACET_TRUE : FACET_FALSE
  const text = typeof v === 'object' ? null : specText(v)
  if (!text || text.charCodeAt(0) === 1) return null
  if (boolean) {
    const word = text.toLowerCase()
    if (YES_WORDS.has(word)) return FACET_TRUE
    if (NO_WORDS.has(word)) return FACET_FALSE
  }
  return text
}

/** How a filter value reads in the buyer's language: only a boolean becomes the buyer's yes or no. */
export function facetLabel(t: YesNo, value: string): string {
  return value === FACET_TRUE ? t.yes : value === FACET_FALSE ? t.no : value
}

/** How a boolean spec reads: the buyer's words for yes and no. */
export interface YesNo { yes: string; no: string }
const EN_YES_NO: YesNo = { yes: 'Yes', no: 'No' }

/** "voltage_v" -> "Voltage v"; the seller's own key is only made readable, never reworded. */
export function humanize(key: string): string {
  const t = key.replace(/[_-]+/g, ' ').trim()
  return t ? t[0].toUpperCase() + t.slice(1) : key
}

/** One printable string for a spec value, or null when it is not a short fact. */
export function specText(v: unknown, yn: YesNo = EN_YES_NO): string | null {
  if (typeof v === 'string') return v.trim() ? v.trim() : null
  if (typeof v === 'number' && Number.isFinite(v)) return String(v)
  if (typeof v === 'boolean') return v ? yn.yes : yn.no
  if (Array.isArray(v)) {
    const parts = v.map(x => specText(x, yn)).filter((x): x is string => x !== null)
    return parts.length ? parts.join(', ') : null
  }
  return null
}

export interface Facet { key: string; label: string; values: string[]; boolean: boolean }

function specValues(raw: unknown): unknown[] {
  return Array.isArray(raw) ? raw : [raw]
}

/**
 * Filters built from values the products really carry: 2-12 distinct short values on at least two
 * products. A value is the language-neutral spec text (booleans as FACET_TRUE/FALSE), so a picked filter keeps
 * matching after the buyer changes language; facetLabel() gives the words to show.
 */
export function buildFacets(products: FeedProduct[]): Facet[] {
  const booleanKeys = new Set<string>()
  for (const p of products) {
    for (const [k, raw] of Object.entries(p.specs ?? {})) {
      if (specValues(raw).some(v => typeof v === 'boolean')) booleanKeys.add(k)
    }
  }
  const seen = new Map<string, Map<string, number>>()
  const carriers = new Map<string, Set<string>>()   // products that carry the key at all
  for (const p of products) {
    for (const [k, raw] of Object.entries(p.specs ?? {})) {
      const vals = specValues(raw)
      for (const v of new Set(vals.map(x => facetValue(x, booleanKeys.has(k))))) {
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
      out.push({ key: k, label: humanize(k), values: [...m.keys()].sort(), boolean: booleanKeys.has(k) })
    }
  }
  return out.sort((a, b) => a.label.localeCompare(b.label)).slice(0, 6)
}

/** A product's values for one filter; pass the facet's `boolean` so a seller's "Yes" matches the boolean option. */
export function productFacetValues(p: FeedProduct, key: string, boolean = false): string[] {
  return specValues(p.specs?.[key]).map(x => facetValue(x, boolean)).filter((x): x is string => x !== null)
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
