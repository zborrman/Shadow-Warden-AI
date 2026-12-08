import { proxyWidget, widgetPreflight } from '@/lib/storefront/agentProxy'

// Settings for one connected site's widget (Task 13). 404 unless the source is ACTIVE and the
// browser's Origin is that source's domain.
export const dynamic = 'force-dynamic'

export async function GET(req: Request, props: { params: Promise<{ store: string }> }) {
  const params = await props.params
  return proxyWidget(req, params.store, 'config')
}

export function OPTIONS(req: Request) {
  return widgetPreflight(req)
}
