import { proxyAgent, widgetPreflight } from '@/lib/storefront/agentProxy'

// Public sales agent (Task 12). Dynamic and never cached: the gateway owns the gate and the limits.
export const dynamic = 'force-dynamic'

export async function POST(req: Request, props: { params: Promise<{ store: string }> }) {
  const params = await props.params
  return proxyAgent(req, params.store, 'agent/checkout-plan')
}

// A widget on a client site calls this cross-origin (Task 13); the answer carries CORS only after the gate.
export function OPTIONS(req: Request) {
  return widgetPreflight(req)
}
