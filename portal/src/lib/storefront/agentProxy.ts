/**
 * portal/src/lib/storefront/agentProxy.ts
 * The public sales agent and MCP endpoint of a store (Task 12). The portal only forwards a POST:
 * the gateway checks that the store is open and has feeds on (404 otherwise, before it reads the
 * body), rate-limits the caller, prices from its own data and answers. Nothing is logged here.
 */
import { SLUG_RE } from '../money'

const GATEWAY = process.env.WARDEN_INTERNAL_URL
  || process.env.NEXT_PUBLIC_API_URL
  || 'https://api.shadow-warden-ai.com'

export type AgentPath = 'agent/chat' | 'agent/checkout-plan' | 'mcp'

const PASS = ['content-type', 'retry-after'] as const
const MAX_BODY = 64 * 1024

export async function proxyAgent(req: Request, slug: string, path: AgentPath): Promise<Response> {
  if (!SLUG_RE.test(slug)) return new Response('Not found', { status: 404 })
  const body = await req.text()
  if (body.length > MAX_BODY) return new Response('Request too large', { status: 413 })
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  // The gateway rate-limits per caller; hand it the real address the edge saw.
  const fwd = req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for')
  if (fwd) headers['X-Forwarded-For'] = fwd
  let res: Response
  try {
    res = await fetch(`${GATEWAY}/m2m-store/storefront/${slug}/${path}`, {
      method: 'POST', headers, body, cache: 'no-store',
    })
  } catch {
    return new Response('Unavailable', { status: 502 })
  }
  if (![200, 202, 404, 413, 422, 429, 503].includes(res.status)) return new Response('Unavailable', { status: 502 })
  if (res.status === 404) return new Response('Not found', { status: 404 })
  const out = new Headers()
  for (const h of PASS) {
    const v = res.headers.get(h)
    if (v) out.set(h, v)
  }
  out.set('Cache-Control', 'no-store')
  if (res.status === 202) return new Response(null, { status: 202, headers: out })
  return new Response(await res.text(), { status: res.status, headers: out })
}
