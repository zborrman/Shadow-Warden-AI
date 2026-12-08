/**
 * portal/src/lib/storeApi.ts
 * Typed client for the M2M Commerce Store builder (owner routes).
 *
 * Calls go straight to the gateway with the user's portal session token (the
 * shared `api` instance attaches it and refreshes it). They must not go
 * through a server-side proxy holding the gateway key: that key is one tenant,
 * so every portal user would edit the same stores.
 */
import { api, API_URL } from './api'
import type { Price } from './money'
import type { OrderRequestStatus, OrderRequestView } from './storefront/types'

const BASE = `${API_URL}/m2m-store`

// ── Types ─────────────────────────────────────────────────────────────────────

export interface Store {
  id: string
  slug: string
  name: string
  description: string
  default_currency: string
  currencies: string[]
  locales: string[]
  active: boolean
  created_at: string
}

export interface Category {
  id: string
  store_id: string
  parent_id: string
  slug: string
  name: string
  position: number
  children: Category[]
}

export type { Price } from './money'

export interface ProductImage {
  id: string
  url: string
  content_type: string
  bytes: number
  width: number
  height: number
}

export type AgenticTier = 'READY' | 'NEEDS_ENRICHMENT' | 'REVIEW_CLAIMS'
export type AgenticProfile = {
  brand_name: string; identifier_type: 'GTIN' | 'MPN' | 'SKU' | 'NONE'; identifier_value: string
  plain_description: string; technical_attributes: Record<string, string>
  use_cases: string[]; not_suitable_for: string[]; faq_pairs: { question: string; answer: string }[]
  english_title: string; english_summary: string; return_policy_url: string
}
export type AgenticEvaluation = {
  readiness_score: number; tier: AgenticTier; threshold: number
  breakdown: { photo: number; identity: number; specs: number; conversational: number; english: number; trust: number }
  missing_requirements: string[]
  flags: { term: string; category: string; field: string; basis: string; suggestion: string }[]
}

export interface StoreProduct {
  id: string
  store_id: string
  category_id: string
  name: string
  description: string
  currency: string
  price_minor: number
  stock: number
  available: number
  unit: string
  /** GS1 GTIN, digits only; "" when none. */
  gtin: string
  /** Amazon FNSKU, 10 letters and digits; "" when none. Seller-side only. */
  fnsku: string
  /** EU GPSR details; shown to buyers on the storefront. */
  gpsr: Record<string, string>
  active: boolean
  prices: Price[]
  translations: Record<string, { name: string; description: string }>
  images: ProductImage[]
  /** Saved readiness score for AI shopping agents; null until a profile is saved. Seller-side only. */
  agentic?: { score: number; tier: AgenticTier } | null
}

export interface ShippingZone {
  id: string
  store_id: string
  name: string
  countries: string[]
  currency: string
  rate_minor: number
  free_over_minor: number | null
  duty_estimate_bps: number
  min_days: number
  max_days: number
}

// Money, currencies and locales live in ./money so server pages can use them
// without pulling in the session-bearing axios client.
export {
  MINOR_DIGITS, CURRENCIES, SETTLEMENT_CURRENCY, orderCurrencies, LOCALES, SLUG_RE,
  MAX_IMAGE_BYTES, toMinor, fromMinor, formatMoney,
} from './money'

export type { OrderRequestStatus } from './storefront/types'

/** The seller's view of an order request: the buyer's view plus their contact details. */
export interface SellerOrderRequest extends OrderRequestView {
  store_id: string
  note: string
  contact: {
    name: string; email: string; phone: string; address_line1: string; address_line2: string
    city: string; postal_code: string; region: string
  }
}


/** R8.1: one buyer of this store, built from its order requests. */
export interface CustomerSummary {
  id: string
  store_id: string
  name: string
  email: string
  country: string
  orders: number
  /** Agreed sales only (accepted, paid, shipped, completed), per currency, minor units. */
  spent_minor: Record<string, number>
  tags: string[]
  first_seen_at: string
  last_seen_at: string
}

export interface Customer extends CustomerSummary {
  contact: SellerOrderRequest['contact']
  notes: string
  order_requests: {
    id: string; status: OrderRequestStatus; currency: string; total_minor: number; created_at: string
    items: { product_id: string; name: string; qty: number }[]
  }[]
}

/** One line of a customer's timeline: the seller's own entry, or an order status change. */
export type JournalEntry =
  | { id: string; type: 'note' | 'message'; status: 'LOGGED' | 'DRAFT' | 'SENT'
      subject: string; body: string; at: string; updated_at: string }
  | { id: string; type: 'order'; request_id: string; status: OrderRequestStatus; by: string; at: string }

/** Moves the seller may make from each status; mirrors SELLER_MOVES in order_requests.py. */
export const SELLER_MOVES: Partial<Record<OrderRequestStatus, OrderRequestStatus[]>> = {
  PENDING_MERCHANT: ['ACCEPTED', 'REJECTED'],
  ACCEPTED: ['PAID', 'SHIPPED', 'CANCELLED'],
  PAID: ['SHIPPED', 'CANCELLED'],
  SHIPPED: ['COMPLETED'],
}

// ── Errors ────────────────────────────────────────────────────────────────────

/** The gateway's own message (FastAPI `detail`), readable for a toast. */
export function errorMessage(err: unknown): string {
  const e = err as { response?: { status?: number; data?: { detail?: unknown } }; message?: string }
  const detail = e?.response?.data?.detail
  if (typeof detail === 'string') return detail
  const limit = detail as { error?: string; limit?: string; max?: number } | undefined
  if (limit?.error === 'plan_limit') return `Your plan allows ${limit.max} ${limit.limit === 'locales' ? 'storefront languages' : limit.limit}.`
  if (Array.isArray(detail)) {
    return detail.map((d: { loc?: unknown[]; msg?: string }) =>
      `${(d.loc ?? []).slice(1).join('.')}: ${d.msg ?? ''}`.replace(/^: /, '')).join('; ')
  }
  if (e?.response?.status === 503) return 'Photo storage is unavailable. Try again later.'
  return e?.message ?? 'Request failed'
}

// ── Calls ─────────────────────────────────────────────────────────────────────

export type SiteConnector = 'MERCHANT_XML' | 'SHOPIFY_JSON' | 'SCHEMA_JSONLD'
export type SiteVerification = 'WELL_KNOWN_FILE' | 'DNS_TXT'
export type SiteHandoff = 'PRODUCT_LINK' | 'SHOPIFY_CART_PERMALINK' | 'WOOCOMMERCE_QUERY'
export type SiteStatus = 'PENDING_VERIFICATION' | 'ACTIVE' | 'QUARANTINED' | 'PAUSED'
export interface ConnectedSite {
  id: string
  domain: string
  connector_type: SiteConnector
  feed_url: string
  verification_method: SiteVerification
  verification_token: string
  handoff_mode: SiteHandoff
  sync_interval_minutes: number
  status: SiteStatus
  quarantine_reason: string | null
  imported_sku_count: number
  ai_ready_sku_count: number
  last_synced_at: string | null
  verified_at: string | null
  /** Task 13: Shopify feeds carry no currency; prices are read only after the seller names one. */
  default_currency: string
  currency_confirmed: boolean
}
export interface ConnectedSiteInput {
  domain: string
  connector_type: SiteConnector
  feed_url: string
  verification_method: SiteVerification
  handoff_mode: SiteHandoff
  sync_interval_minutes: number
}
export interface ConnectedItem { ext_id: string; title: string; brand: string; gtin: string; url: string; score: number; tier: AgenticTier; publish_eligible: boolean }
export interface Handoff { url: string; quantity: number; expires_at: string; signature: string; note: string }

const get  = <T,>(p: string) => api.get<T>(`${BASE}${p}`).then(r => r.data)
const send = <T,>(method: 'post' | 'put' | 'patch', p: string, body: unknown) =>
  api.request<T>({ method, url: `${BASE}${p}`, data: body }).then(r => r.data)
const del  = (p: string) => api.delete(`${BASE}${p}`).then(() => undefined)

export type TmQuery = { id: string; label: string; query: string }
export type TmQueryPack = { queries: TmQuery[]; warnings: string[]; launcher_url: string; note: string }
export type TmQueryRequest = {
  brand_name: string; nice_classes: number[]; coordinated_classes: number[]
  goods_keywords: string[]; design_codes: string[]; live_only: boolean
}
export type TmCandidateRow = {
  serial: string; status: string; tsdr_url: string
  mark?: string; owner?: string; status_text?: string; classes?: number[]
  is_live?: boolean; exact_name_match?: boolean; substring_overlap?: boolean
  classes_known?: boolean; class_overlap?: number[]
  overlap_level?: 'HIGH' | 'MEDIUM' | 'LOW' | 'DEAD_MARK'
}
export type TmCandidateResult = { results: TmCandidateRow[]; quota_exceeded: boolean; retry_after?: number; note: string }

/** What the seller reads off a trademark notice; never the notice itself. */
export type TrademarkNotice = {
  channel: 'email' | 'letter' | 'phone_call' | 'other'
  sender_domain: string
  payment_link_domain: string
  amounts_usd: number[]
  classes: number
  stated_purpose: string
  serial_number: string
  registration_date: string | null
  document_date: string | null
  applicant_country: string
  evidence_sha256: string
}

export type TrademarkFlag = { code: string; severity: 'critical' | 'warning' | 'info'; message: string; source: string }

export type TsdrEvent = { date: string; code: string; description: string }

export type TrademarkResult = {
  risk: 'likely_scam' | 'suspicious' | 'no_red_flags_found'
  flags: TrademarkFlag[]
  tsdr: { status: 'found' | 'not_found' | 'unavailable' | 'not_configured'; record?: Record<string, string | null | TsdrEvent[]>; detail?: string } | null
  tsdr_link: string | null
  fees_checked: string
  official_fees_usd: Record<string, number>
  note: string
  check_id: string
}

export type TrademarkCheckRow = {
  id: string; risk: TrademarkResult['risk']; flag_codes: string[]; channel: string
  serial_number: string; evidence_sha256: string; created_at: string
}

export type BrandSettings = {
  applicant_country: string; amazon_brand_name: string; us_counsel_required: boolean; updated_at: string
}

export type TrademarkMark = {
  id: string; serial_number: string; tsdr_status: string; mark: string; status_text: string
  registration_date: string; application_date: string; owner: string; checked_at: string; created_at: string
  tsdr_link: string; next_maintenance: { opens: string; closes_with_grace: string } | null
}

export const BRAND_CASE_KINDS = ['enrollment', 'infringement_report', 'verification', 'appeal', 'other'] as const
export const BRAND_CASE_STATUSES = ['open', 'waiting_on_amazon', 'waiting_on_me', 'closed'] as const

export type BrandCase = {
  id: string; case_number: string; kind: typeof BRAND_CASE_KINDS[number]
  status: typeof BRAND_CASE_STATUSES[number]; opened_on: string; trademark_id: string
  created_at: string; updated_at: string
}

export const storeApi = {
  listStores:   () => get<Store[]>('/stores'),
  createStore:  (body: Pick<Store, 'slug' | 'name' | 'description' | 'default_currency' | 'currencies' | 'locales'>) =>
    send<Store>('post', '/stores', body),
  patchStore:   (id: string, body: Partial<Pick<Store, 'name' | 'description' | 'active' | 'locales'>>) =>
    send<Store>('patch', `/stores/${id}`, body),
  deleteStore:  (id: string) => del(`/stores/${id}`),

  categories:     (storeId: string) => get<Category[]>(`/stores/${storeId}/categories`),
  createCategory: (storeId: string, body: { slug: string; name: string; parent_id: string; position?: number }) =>
    send<Category>('post', `/stores/${storeId}/categories`, body),
  deleteCategory: (id: string) => del(`/categories/${id}`),

  products:      (storeId: string) => get<StoreProduct[]>(`/stores/${storeId}/products`),
  saveProduct:   (body: {
    id?: string; store_id: string; category_id: string; name: string; description: string
    price_minor: number; stock: number; unit: string; gtin: string; fnsku: string; gpsr: Record<string, string>; active: boolean
  }) => send<{ id: string; name: string }>('post', '/products', body),
  deleteProduct: (id: string) => del(`/products/${id}`),
  setPrices:     (id: string, prices: Price[]) => send<Price[]>('put', `/products/${id}/prices`, prices),
  setTranslation: (id: string, locale: string, body: { name: string; description: string }) =>
    send('put', `/products/${id}/translations/${locale}`, body),

  uploadImage: (productId: string, file: File) =>
    api.post<ProductImage>(`${BASE}/products/${productId}/images`, file, {
      headers: { 'Content-Type': file.type },
    }).then(r => r.data),
  deleteImage: (id: string) => del(`/images/${id}`),
  /** Image bytes as an object URL: an <img src> cannot send the session token. */
  imageBlobUrl: (image: ProductImage) =>
    api.get<Blob>(`${API_URL}${image.url}`, { responseType: 'blob' })
      .then(r => URL.createObjectURL(r.data)),

  zones:      (storeId: string) => get<ShippingZone[]>(`/stores/${storeId}/shipping-zones`),
  createZone: (storeId: string, body: Omit<ShippingZone, 'id' | 'store_id'>) =>
    send<ShippingZone>('post', `/stores/${storeId}/shipping-zones`, body),
  deleteZone: (id: string) => del(`/shipping-zones/${id}`),

  orderRequests: (storeId: string, status = '') =>
    get<SellerOrderRequest[]>(`/stores/${storeId}/order-requests${status ? `?status=${status}` : ''}`),
  answerOrderRequest: (id: string, body: { status: OrderRequestStatus; note: string }) =>
    send<SellerOrderRequest>('patch', `/order-requests/${id}`, body),
  setPaymentLink: (id: string, url: string) =>
    send<SellerOrderRequest>('put', `/order-requests/${id}/payment-link`, { url }),
  customers: (storeId: string, q = '') =>
    get<CustomerSummary[]>(`/stores/${storeId}/customers${q ? `?q=${encodeURIComponent(q)}` : ''}`),
  customer: (storeId: string, id: string) => get<Customer>(`/stores/${storeId}/customers/${id}`),
  updateCustomer: (storeId: string, id: string, body: { notes?: string; tags?: string[] }) =>
    send<Customer>('patch', `/stores/${storeId}/customers/${id}`, body),
  exportCustomer: (storeId: string, id: string) =>
    get<Record<string, unknown>>(`/stores/${storeId}/customers/${id}/export`),
  eraseCustomer: (storeId: string, id: string) => del(`/stores/${storeId}/customers/${id}`),
  journal: (storeId: string, id: string) =>
    get<JournalEntry[]>(`/stores/${storeId}/customers/${id}/journal`),
  addJournal: (storeId: string, id: string, body: { kind: 'note' | 'message'; subject?: string; body: string }) =>
    send<JournalEntry>('post', `/stores/${storeId}/customers/${id}/journal`, body),
  updateJournal: (storeId: string, id: string, entryId: string,
                  body: { subject?: string; body?: string; sent?: boolean }) =>
    send<JournalEntry>('patch', `/stores/${storeId}/customers/${id}/journal/${entryId}`, body),
  /** Claims in a product's own text that need proof or a registration (EPA, FDA, FTC, EU). */
  lintListing: (body: { name: string; description: string }) =>
    send<{ term: string; category: string; field: string; basis: string; suggestion: string }[]>('post', '/listing-lint', body),
  /** AI draft of a product's translations (every storefront language but English). Returns drafts; saves nothing. */
  agenticProfile: (productId: string) =>
    get<{ profile: AgenticProfile; saved: boolean; evaluation: AgenticEvaluation }>(`/products/${productId}/agentic-profile`),
  saveAgenticProfile: (productId: string, body: AgenticProfile) =>
    send<AgenticEvaluation>('put', `/products/${productId}/agentic-profile`, body),
  agenticDraft: (productId: string, body: { brand_name: string; technical_attributes: Record<string, string> }) =>
    send<{ plain_description: string; faq_pairs: { question: string; answer: string }[] }>('post', `/products/${productId}/agentic-enrich`, body),
  aiFeeds: (storeId: string) => get<AiFeedsStatus>(`/stores/${storeId}/ai-feeds`),
  setAiFeeds: (storeId: string, enabled: boolean) =>
    send<AiFeedsStatus>('put', `/stores/${storeId}/ai-feeds`, { ai_feeds_enabled: enabled }),
  agentSalesSummary: (storeId: string) => get<AgentSalesSummary>(`/stores/${storeId}/agent-sales/summary`),
  agentChat: (slug: string, body: AgentChatInput) =>
    send<AgentChatReply>('post', `/storefront/${slug}/agent/chat`, body),
  connectedSites: (storeId: string) => get<ConnectedSite[]>(`/stores/${storeId}/connected-sites`),
  createConnectedSite: (storeId: string, body: ConnectedSiteInput) =>
    send<ConnectedSite>('post', `/stores/${storeId}/connected-sites`, body),
  verifyConnectedSite: (storeId: string, id: string) =>
    send<ConnectedSite>('post', `/stores/${storeId}/connected-sites/${id}/verify`, {}),
  syncConnectedSite: (storeId: string, id: string) =>
    send<ConnectedSite>('post', `/stores/${storeId}/connected-sites/${id}/sync`, {}),
  setConnectedSiteStatus: (storeId: string, id: string, status: 'ACTIVE' | 'PAUSED') =>
    send<ConnectedSite>('patch', `/stores/${storeId}/connected-sites/${id}`, { status }),
  confirmConnectedSiteCurrency: (storeId: string, id: string, currency: string) =>
    send<ConnectedSite>('patch', `/stores/${storeId}/connected-sites/${id}`,
      { default_currency: currency, currency_confirmed: true }),
  deleteConnectedSite: (storeId: string, id: string) => del(`/stores/${storeId}/connected-sites/${id}`),
  connectedItems: (storeId: string, id: string, limit = 50, offset = 0) =>
    get<{ items: ConnectedItem[]; total: number; source_status: SiteStatus }>(
      `/stores/${storeId}/connected-sites/${id}/items?limit=${limit}&offset=${offset}`),
  connectedHandoff: (storeId: string, id: string, extId: string, quantity: number) =>
    get<Handoff>(`/stores/${storeId}/connected-sites/${id}/handoff?ext_id=${encodeURIComponent(extId)}&quantity=${quantity}`),
  translateDraft: (productId: string, locales: string[]) =>
    send<Record<string, { name: string; description: string }>>('post', `/products/${productId}/translate-draft`, { locales }),
  /** The seller consultant (R8.6b): one reply to the conversation so far. */
  /** The text check for every row of a catalog export, in order (max 2000). */
  lintListings: (items: { name: string; description: string }[]) =>
    send<{ term: string; category: string; field: string; basis: string; suggestion: string }[][]>('post', '/listing-lint/batch', { items }),
  trademarkCheck: (storeId: string, body: TrademarkNotice) =>
    send<TrademarkResult>('post', `/stores/${storeId}/trademark-check`, body),
  trademarkChecks: (storeId: string) => get<TrademarkCheckRow[]>(`/stores/${storeId}/trademark-checks`),
  deleteTrademarkCheck: (id: string) => del(`/trademark-checks/${id}`),
  tmBuildQueries: (storeId: string, body: TmQueryRequest) =>
    send<TmQueryPack>('post', `/stores/${storeId}/trademarks/search/build-queries`, body),
  tmCheckCandidates: (storeId: string, body: { candidate_brand: string; candidate_classes: number[]; identifiers: string[] }) =>
    send<TmCandidateResult>('post', `/stores/${storeId}/trademarks/search/check-candidates`, body),
  trademarks: (storeId: string) => get<TrademarkMark[]>(`/stores/${storeId}/trademarks`),
  addTrademark: (storeId: string, serial_number: string) =>
    send<TrademarkMark>('post', `/stores/${storeId}/trademarks`, { serial_number }),
  refreshTrademark: (id: string) => send<TrademarkMark>('post', `/trademarks/${id}/refresh`, {}),
  deleteTrademark: (id: string) => del(`/trademarks/${id}`),
  brandSettings: (storeId: string) => get<BrandSettings>(`/stores/${storeId}/brand-settings`),
  putBrandSettings: (storeId: string, body: Pick<BrandSettings, 'applicant_country' | 'amazon_brand_name'>) =>
    send<BrandSettings>('put', `/stores/${storeId}/brand-settings`, body),
  brandCases: (storeId: string) => get<BrandCase[]>(`/stores/${storeId}/brand-cases`),
  addBrandCase: (storeId: string, body: Pick<BrandCase, 'case_number' | 'kind' | 'status' | 'opened_on' | 'trademark_id'>) =>
    send<BrandCase>('post', `/stores/${storeId}/brand-cases`, body),
  patchBrandCase: (id: string, body: Partial<Pick<BrandCase, 'status' | 'trademark_id'>>) =>
    send<BrandCase>('patch', `/brand-cases/${id}`, body),
  deleteBrandCase: (id: string) => del(`/brand-cases/${id}`),
  /** Counts labels against the plan's monthly allowance before they are drawn (403 plan_limit when over). */
  useLabels: (count: number) => send<{ used: number; limit: number }>('post', '/labels/usage', { count }),
  deleteJournal: (storeId: string, id: string, entryId: string) =>
    del(`/stores/${storeId}/customers/${id}/journal/${entryId}`),
}

/** Public AI discovery feeds (Task 11): the seller's switch, what is eligible, and the public URLs. */
export interface AiFeedsStatus {
  ai_feeds_enabled: boolean
  store_visible_to_buyers: boolean
  public_live: boolean
  counts: {
    eligible_native: number
    eligible_external: number
    excluded_not_ready: number
    excluded_quarantined_or_paused: number
  }
  urls: { ucp_profile: string; ucp_catalog: string; openai_feed: string; llms_txt: string }
  last_cache_refresh_at: string | null
}

/** Task 12: the public sales agent. Counters only; no buyer text is kept. */
export interface AgentSalesSummary {
  active_sessions_24h: number
  searches_24h: number
  handoffs_generated_24h: number
  native_quotes_24h: number
  mcp_calls_24h: number
  /** Task 13: reported by the client site's confirmation callback, not verified revenue. */
  attributed_orders_24h: number
  attributed_revenue_by_currency: Record<string, string>
  reported_by_client: boolean
}

export interface AgentChatInput { session_id: string; message: string; currency?: string; max_price?: number }

export interface AgentHit {
  product_id: string
  source_type: 'native' | 'connected_site'
  title: string
  price_amount: number | null
  currency: string
  in_stock: boolean
  product_url: string
}

export interface AgentChatReply {
  session_id: string
  reply_text: string
  recommended_items: AgentHit[]
  comparison: { compared_count: number } | null
  checkout_plan: {
    action_type: 'NATIVE_CHECKOUT_RESERVATION' | 'CLIENT_CART_HANDOFF' | 'QUOTE_ONLY'
    currency: string
    subtotal_amount: number | null
    handoff_urls: { product_id: string; seller_domain: string; quantity: number; handoff_url: string }[]
  } | null
}
