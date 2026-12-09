import { proxyPolicy } from '@/lib/storefront/policyProxy'

// A published store policy (Task 14). Dynamic: the gateway owns visibility, limits and the ETag.
export const dynamic = 'force-dynamic'

export async function GET(req: Request, props: { params: Promise<{ store: string; policy: string }> }) {
  const params = await props.params
  return proxyPolicy(req, params.store, params.policy)
}
