// R8.5e: date arithmetic and fee data for the US Patents screen. Pure functions, no
// network: everything runs in the seller's browser. Sources: docs/us-patent-screen-plan.md.

/** USPTO fee schedule, checked on FEES_CHECKED. [standard, small entity, micro entity] in USD. */
export const FEES_CHECKED = '2026-12-03'
export const FEES_SOURCE = 'https://www.uspto.gov/learning-and-resources/fees-and-payment/uspto-fee-schedule'
export const FEES: { label: string; code: string; usd: [number, number, number] }[] = [
  { label: 'Provisional application filing fee', code: '1005', usd: [325, 130, 65] },
  { label: 'Surcharge for filing the specification other than as DOCX', code: '1054', usd: [430, 172, 86] },
]

/** Parses YYYY-MM-DD as a calendar date (UTC), or null. */
export function parseDay(s: string): Date | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s)
  if (!m) return null
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]))
  return d.getUTCMonth() === +m[2] - 1 ? d : null
}

/** Adds whole months; a day that does not exist in the target month falls to its last day. */
export function addMonths(d: Date, months: number): Date {
  const y = d.getUTCFullYear(), mo = d.getUTCMonth() + months, day = d.getUTCDate()
  const last = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate()
  return new Date(Date.UTC(y, mo, Math.min(day, last)))
}

/** Provisional: the non-provisional is due 12 months on; brief an attorney around month 10. */
export function provisionalDates(filed: Date) {
  return { due: addMonths(filed, 12), brief: addMonths(filed, 10) }
}

/** Design applications filed on or after this day get 15 years from grant; earlier ones 14 (35 U.S.C. 173). */
export const DESIGN_15Y_FROM = Date.UTC(2015, 4, 13)

/** Latest end of term, before adjustments: utility 20 y from filing; design 14 or 15 y from grant.
 *  Only the grant date is known for a design, so one granted before 2015-05-13 (necessarily filed
 *  before it) is counted at 14 years; a later grant is counted at 15 and the screen says when it is 14. */
export function termEnd(kind: 'utility' | 'design', from: Date): Date {
  if (kind === 'utility') return addMonths(from, 240)
  return addMonths(from, from.getTime() < DESIGN_15Y_FROM ? 168 : 180)
}

export const isoDay = (d: Date) => d.toISOString().slice(0, 10)

export type Mark = 'yes' | 'no' | 'unsure'
export type Element = { claim: string; product: string; mark: Mark }

/** CSV of the claim chart, English headers like the other generated files. */
export function chartCsv(patent: string, rows: Element[]): string {
  // A cell starting with = + - @ (or a tab/CR) runs as a formula in a spreadsheet:
  // prefix it with ' so a pasted claim text cannot execute when the file is opened.
  const q = (s: string) => `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`
  const head = ['Patent', 'Element', 'Claim element', 'Your product', 'Present']
  const lines = rows.map((r, i) => [patent, String(i + 1), r.claim, r.product, r.mark].map(q).join(','))
  return [head.map(q).join(','), ...lines].join('\r\n') + '\r\n'
}

/** Google Patents search limited to US documents; the seller's words go to Google, not to us. */
export const googlePatentsUrl = (words: string) =>
  `https://patents.google.com/?q=${encodeURIComponent(words.trim())}&country=US`
export const PPUBS_URL = 'https://ppubs.uspto.gov/pubwebapp/'
