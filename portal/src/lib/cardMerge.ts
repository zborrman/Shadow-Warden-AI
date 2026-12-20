/**
 * portal/src/lib/cardMerge.ts
 * What "Edit with AI" stores for a product that already has card facts. A fact the seller did not
 * touch keeps the evidence label it already had (a re-read of the same text must not relabel
 * a seller-confirmed fact as source-verified); a changed or new fact takes the draft's label;
 * a fact the seller removed is removed, unless the seller then answered it again: an answer is
 * the newer word. Pure, so it can be checked on its own.
 */
export interface Evidence { evidence_status: string; source_excerpt?: string | null }
export interface DraftFact { value: unknown; evidence_status: string; source_excerpt: string | null }

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)

export function mergeCardSpecs(input: {
  existingSpecs?: Record<string, unknown>
  existingEvidence?: Record<string, Evidence>
  drafted: Record<string, DraftFact>
  answers: Record<string, string>
  removed: string[]
}): { structured: Record<string, unknown>; evidence: Record<string, Evidence> } {
  const structured: Record<string, unknown> = { ...(input.existingSpecs ?? {}) }
  const evidence: Record<string, Evidence> = { ...(input.existingEvidence ?? {}) }
  for (const [k, f] of Object.entries(input.drafted)) {
    if (k in structured && same(structured[k], f.value) && evidence[k]) continue
    structured[k] = f.value
    evidence[k] = { evidence_status: f.evidence_status, source_excerpt: f.source_excerpt }
  }
  for (const k of input.removed) { delete structured[k]; delete evidence[k] }
  for (const [k, v] of Object.entries(input.answers)) {
    if (!v.trim()) continue
    structured[k] = v.trim()
    evidence[k] = { evidence_status: 'MERCHANT_CONFIRMED', source_excerpt: null }
  }
  return { structured, evidence }
}

export function mergeHighlights(existing: string[], drafted: string[], removed: string[]): string[] {
  return [...new Set([...existing, ...drafted])].filter(h => !removed.includes(h)).slice(0, 5)
}
