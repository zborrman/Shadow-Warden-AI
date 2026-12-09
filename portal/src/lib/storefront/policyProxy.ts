/**
 * portal/src/lib/storefront/policyProxy.ts
 * A store's published policy page (Task 14). The portal only forwards: the gateway decides whether
 * the store is visible and the policy published (one indexed check, then its own limits) and signs the
 * ETag. Anything it does not recognise is the same bare 404 here, with no body to read.
 */
import { SLUG_RE } from '../money'

const GATEWAY = process.env.WARDEN_INTERNAL_URL
  || process.env.NEXT_PUBLIC_API_URL
  || 'https://api.shadow-warden-ai.com'

export const POLICY_SLUGS = ['returns', 'shipping', 'terms', 'privacy', 'gpsr-safety'] as const
const PASS = ['content-type', 'etag', 'cache-control', 'retry-after', 'vary', 'x-content-type-options',
  'content-security-policy'] as const

export async function proxyPolicy(req: Request, slug: string, policy: string): Promise<Response> {
  if (!SLUG_RE.test(slug) || !(POLICY_SLUGS as readonly string[]).includes(policy)) {
    return new Response('Not found', { status: 404 })
  }
  const headers: Record<string, string> = {}
  for (const h of ['if-none-match', 'accept'] as const) {
    const v = req.headers.get(h)
    if (v) headers[h] = v
  }
  // The gateway rate-limits per caller; hand it the real address the edge saw.
  const fwd = req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for')
  if (fwd) headers['X-Forwarded-For'] = fwd
  let res: Response
  try {
    res = await fetch(`${GATEWAY}/m2m-store/storefront/${slug}/policies/${policy}`, { headers, cache: 'no-store' })
  } catch {
    return new Response('Unavailable', { status: 502 })
  }
  if (![200, 304, 404, 429].includes(res.status)) return new Response('Unavailable', { status: 502 })
  if (res.status === 404) return new Response('Not found', { status: 404 })
  const out = new Headers()
  for (const h of PASS) {
    const v = res.headers.get(h)
    if (v) out.set(h, v)
  }
  if (res.status === 304) return new Response(null, { status: 304, headers: out })
  if (res.status === 429) return new Response('Too many requests', { status: 429, headers: out })
  return new Response(await res.text(), { status: 200, headers: out })
}
