import { proxyWidget } from '@/lib/storefront/agentProxy'

// The embeddable sales widget (Task 13). The gateway owns the gate and the limits.
export const dynamic = 'force-dynamic'

export async function GET(req: Request, props: { params: Promise<{ store: string }> }) {
  const params = await props.params
  return proxyWidget(req, params.store, 'script')
}
