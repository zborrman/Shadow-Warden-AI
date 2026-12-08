import { proxyFeed } from '@/lib/storefront/aiFeeds'

// Public AI discovery feed (Task 11). Dynamic: the gateway owns the cache and the ETag.
export const dynamic = 'force-dynamic'

export async function GET(req: Request, props: { params: Promise<{ store: string }> }) {
  const params = await props.params
  return proxyFeed(req, params.store, 'openai-products')
}
