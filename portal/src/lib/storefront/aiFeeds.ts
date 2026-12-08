/**
 * portal/src/lib/storefront/aiFeeds.ts
 * The public AI discovery feeds of a store (UCP profile and catalog, OpenAI product
 * feed, llms.txt). The portal only forwards: the gateway decides whether the store has
 * feeds on, caches the body, signs the ETag and rate-limits the caller. A 404 from it
 * (store missing, hidden or feeds off) is the same bare 404 here, with no body to read.
 */
import { SLUG_RE } from '../money'

const GATEWAY = process.env.WARDEN_INTERNAL_URL
  || process.env.NEXT_PUBLIC_API_URL
  || 'https://api.shadow-warden-ai.com'

export type FeedKind = 'ucp-profile' | 'ucp-catalog' | 'openai-products' | 'llms-txt'

const PASS = ['content-type', 'etag', 'cache-control', 'retry-after'] as const

export async function proxyFeed(req: Request, slug: string, kind: FeedKind): Promise<Response> {
  if (!SLUG_RE.test(slug)) return new Response('Not found', { status: 404 })
  const headers: Record<string, string> = {}
  const inm = req.headers.get('if-none-match')
  if (inm) headers['If-None-Match'] = inm
  // The gateway rate-limits per caller; hand it the real address the edge saw.
  const fwd = req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for')
  if (fwd) headers['X-Forwarded-For'] = fwd
  let res: Response
  try {
    res = await fetch(`${GATEWAY}/m2m-store/storefront/${slug}/ai/${kind}`, { headers, cache: 'no-store' })
  } catch {
    return new Response('Unavailable', { status: 502 })
  }
  if (![200, 304, 404, 429].includes(res.status)) return new Response('Unavailable', { status: 502 })
  const out = new Headers()
  for (const h of PASS) {
    const v = res.headers.get(h)
    if (v) out.set(h, v)
  }
  if (res.status === 404) return new Response('Not found', { status: 404 })
  if (res.status === 304) return new Response(null, { status: 304, headers: out })
  if (res.status === 429) return new Response('Too many requests', { status: 429, headers: out })
  return new Response(await res.text(), { status: 200, headers: out })
}
