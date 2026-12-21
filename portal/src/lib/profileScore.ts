/**
 * portal/src/lib/profileScore.ts
 * A preview of warden/m2m_store/agentic_profile.py::evaluate() for the profile form, so a seller
 * sees what an edit is worth before saving. The server is the authority. The wording check runs
 * only there, so its points are passed in from the last saved result. Pure, and kept in step with
 * the server by warden/tests/test_portal_profile_score.py.
 */
import type { AgenticProfile } from './storeApi'

export interface ScoreContext {
  productName: string
  photos: number
  /** The store's own return policy, used when the product has no link of its own. */
  storeReturnUrl: string
  /** 10 when the last saved result had no flagged wording, else 0. */
  wordingPoints: number
}

const size = (s: string) => Array.from(s.trim()).length  // code points, as Python's len

export function previewScore(p: AgenticProfile, ctx: ScoreContext): number {
  const photo = ctx.photos >= 1 ? 20 : 0
  const identity = (size(p.brand_name) >= 2 ? 7 : 0)
    + (p.identifier_type !== 'NONE' && size(p.identifier_value) >= 3 ? 8 : 0)

  const n = size(p.plain_description)
  const attrs = new Set(Object.entries(p.technical_attributes)
    .filter(([k, v]) => k.trim() && v.trim()).map(([k]) => k.trim())).size
  const specs = (n >= 150 ? 10 : n >= 60 ? 5 : 0) + (attrs >= 4 ? 15 : attrs >= 2 ? 8 : attrs === 1 ? 4 : 0)

  const filled = (items: string[]) => items.filter(s => s.trim()).length
  const answered = p.faq_pairs.filter(f => size(f.question) >= 5 && size(f.answer) >= 5).length
  const conversational = (filled(p.use_cases) >= 2 ? 5 : 0) + (filled(p.not_suitable_for) >= 1 ? 5 : 0)
    + (answered >= 2 ? 5 : 0)

  const ascii = /^[\x00-\x7F]*$/.test(ctx.productName)
  const english = ascii || (size(p.english_title) >= 2 && size(p.english_summary) >= 40) ? 10 : 0

  const trust = ctx.wordingPoints + (p.return_policy_url.trim() || ctx.storeReturnUrl ? 5 : 0)
  return photo + identity + specs + conversational + english + trust
}
