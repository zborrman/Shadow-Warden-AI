import { proxyAgent, widgetPreflight } from '@/lib/storefront/agentProxy'

// A client site reports a conversion with the signed sw_handoff token (Task 13).
export const dynamic = 'force-dynamic'

export async function POST(req: Request, props: { params: Promise<{ store: string }> }) {
  const params = await props.params
  return proxyAgent(req, params.store, 'agent/attribution/confirm')
}

export function OPTIONS(req: Request) {
  return widgetPreflight(req)
}
