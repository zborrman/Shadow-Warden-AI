// The shipping-zone dry run of the Help Assistant, run again in the browser when the seller ticks or
// unticks rows. It is a copy of `simulate()` and `storefront.select_zone()` in
// warden/m2m_store/help_assistant_bulk.py and storefront.py: same zone choice, same findings. The
// server runs the real check again on Apply, so a difference here can only refuse, never write.
import type { HelpTablePlan, HelpZoneQuote, HelpZoneRow } from './storeApi'

export interface SimZone {
  id: string; name: string; countries: string[]; currency: string; rate_minor: number
  free_over_minor: number | null; duty_estimate_bps: number; min_days: number; max_days: number
}
type Sim = NonNullable<HelpTablePlan['simulation']>
type Finding = Sim['findings'][number]

function asZone(id: string, z: Record<string, unknown>): SimZone {
  return {
    id, name: String(z.name ?? ''), countries: (z.countries as string[]) ?? [], currency: String(z.currency ?? ''),
    rate_minor: Number(z.rate_minor ?? 0), free_over_minor: (z.free_over_minor as number | null) ?? null,
    duty_estimate_bps: Number(z.duty_estimate_bps ?? 0), min_days: Number(z.min_days ?? 1), max_days: Number(z.max_days ?? 7),
  }
}

/** The zone set the selected rows would leave: every current zone not retired, plus each picked new zone. */
export function zonesAfter(rows: HelpZoneRow[], picked: number[]): SimZone[] {
  const kept = new Map<string, SimZone>()
  for (const r of rows) {
    if (r.current && r.zone_id) kept.set(r.zone_id, asZone(r.zone_id, r.current as unknown as Record<string, unknown>))
  }
  const added: SimZone[] = []
  for (const r of rows) {
    if (!r.ok || !picked.includes(r.row)) continue
    if (r.action !== 'CREATE') kept.delete(r.zone_id)
    if (r.action !== 'REMOVE' && r.prepared) added.push(asZone(`draft:${r.row}`, r.prepared))
  }
  return [...kept.values(), ...added]
}

function selectZone(zones: SimZone[], country: string, currency: string): SimZone | null {
  const inCur = zones.filter(z => z.currency === currency)
  const exact = inCur.filter(z => z.countries.includes(country))
  const candidates = exact.length ? exact : inCur.filter(z => z.countries.includes('*'))
  if (!candidates.length) return null
  return candidates.reduce((a, b) =>
    (b.rate_minor < a.rate_minor || (b.rate_minor === a.rate_minor && b.name < a.name)) ? b : a)
}

/** Quotes and findings for a zone set, the way `simulate()` builds them on the server. */
export function simulateZones(base: Sim, zones: SimZone[]): Sim {
  const def = base.default_currency
  const countries = [...new Set(zones.flatMap(z => z.countries).filter(c => c !== '*'))].sort()
  const currencies = [...new Set([def, ...zones.map(z => z.currency)])].sort()
  const quotes: HelpZoneQuote[] = []
  for (const country of [...countries, '*']) {
    for (const currency of currencies) {
      const z = selectZone(zones, country === '*' ? 'ZZ' : country, currency)
      // subtotal 0, as on the server: a zone free from 0 quotes 0
      const free = z !== null && z.free_over_minor !== null && 0 >= z.free_over_minor
      quotes.push(z ? { country, currency, zone: z.name, shipping_minor: free ? 0 : z.rate_minor, duty_bps: z.duty_estimate_bps,
                        min_days: z.min_days, max_days: z.max_days }
                    : { country, currency, zone: null })
    }
  }
  const findings: Finding[] = []
  for (const country of countries) {
    const own = [...new Set(zones.filter(z => z.countries.includes(country)).map(z => z.currency))].sort()
    if (own.length && !own.includes(def)) {
      const fb = quotes.find(q => q.country === country && q.currency === def)
      const how = fb?.zone ? `they get the “${fb.zone}” rate` : 'they get no shipping quote'
      findings.push({ code: 'currency_diverges', level: 'warning',
        message: `${country} has its own zone only in ${own.join(', ')}. Buyers there who pay in ${def} do not use it: ${how}.` })
    }
    for (const currency of currencies) {
      const same = zones.filter(z => z.currency === currency && z.countries.includes(country)).map(z => z.name)
      if (same.length > 1) {
        findings.push({ code: 'duplicate_country', level: 'warning',
          message: `${country} is in ${same.length} zones in ${currency} (${same.join(', ')}): the cheapest rate wins.` })
      }
    }
  }
  if (base.paying_checkout && !quotes.some(q => q.currency === def && q.zone)) {
    findings.push({ code: 'checkout_without_zone', level: 'error',
      message: `Online payment is on, but no zone quotes in ${def}: checkout cannot price delivery.` })
  }
  return { ...base, quotes, findings }
}
