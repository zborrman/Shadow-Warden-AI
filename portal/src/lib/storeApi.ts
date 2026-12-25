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

/** Notices a seller can attach to a category. The server keeps this list closed. */
export const DISCLOSURES = [
  ['ALLERGEN_NOTICE', 'Allergen notice'], ['FLAMMABLE_HAZMAT', 'Flammable / hazmat'],
  ['AGE_RESTRICTED', 'Age restricted'], ['CHOKING_HAZARD', 'Choking hazard'],
  ['PROP65_WARNING', 'California Prop 65 warning'], ['FEFO_EXPIRY_REQUIRED', 'Expiry date required (FEFO)'],
] as const
export type Disclosure = (typeof DISCLOSURES)[number][0]
export const DISCLOSURE_LABEL: Record<string, string> = Object.fromEntries(DISCLOSURES)

export type CollectionMode = 'MANUAL' | 'SMART' | 'HYBRID'
export interface SmartRules {
  in_stock_only?: boolean; min_ai_score?: number | null; min_price?: string | null; max_price?: string | null
  brand_equals?: string | null; keyword_contains?: string | null
}
/** A node of the seller's category tree (portal route, with counts and the resolved archetype). */
export interface CategoryNode {
  id: string; parent_id: string; slug: string; name: string; sort_order: number; description: string
  ai_buying_guide: string; standard_taxonomy_path: string; collection_mode: CollectionMode
  is_visible: boolean; card_archetype: string; disclosures: Disclosure[]; smart_rules: SmartRules
  archetype: { archetype: string; source: 'category' | 'ancestor' | 'default'; inherited_from: string | null }
  resolved_disclosures: Disclosure[]
  sku_count: number; avg_ai_score: number | null; ai_ready_pct: number | null
  depth: number; children: CategoryNode[]
}
export interface CategoryEditBody {
  name?: string; slug?: string; parent_id?: string; description?: string; ai_buying_guide?: string
  standard_taxonomy_path?: string; collection_mode?: CollectionMode; smart_rules?: SmartRules
  is_visible?: boolean; card_archetype?: string; disclosures?: Disclosure[]
}
/** What the profile form learns about the product's category (server-resolved). */
export interface ProductCategoryContext {
  id: string; name: string; slug: string; archetype: string; archetype_source: 'category' | 'ancestor' | 'default'
  display_name: string
  fields: { key: string; label: string; required: boolean; unit_hint: string | null; allowed_values: string[] | null }[]
  disclosures: Disclosure[]; taxonomy_path: string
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
  /** The seller's own stock code; "" when none. */
  sku?: string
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
  /** Product card facts (Task 22); the seller's own, with the evidence each came from. */
  structured_specs?: Record<string, unknown>
  highlights?: string[]
  subtitle_en?: string
  spec_evidence?: Record<string, { evidence_status: EvidenceStatus; source_excerpt?: string | null }>
}

export type EvidenceStatus = 'SOURCE_VERIFIED' | 'MERCHANT_CONFIRMED' | 'MISSING_NEEDS_FACT'

export interface CardFieldSpec {
  key: string
  label: string
  widget: string
  required_for_ai_ready: boolean
  show_on_sales_sheet: boolean
  show_in_pdp_highlights: boolean
  allowed_values: string[] | null
  unit_hint: string | null
}

export interface CardTemplate {
  archetype: string
  display_name: string
  variation_axes: string[]
  compatibility_banner: string | null
  requires_safety_or_compliance_block: boolean
  default_dg_hazmat_warning: string | null
  default_fefo_required: boolean
  sales_sheet_badges: string[]
  sales_agent_quick_prompts: string[]
  fields: CardFieldSpec[]
}

export interface CardFact { key: string; value: unknown; evidence_status: EvidenceStatus; source_excerpt: string | null }

export interface CardDraftResult {
  mode: 'ai' | 'template_only'
  note: string
  archetype_source: string
  gtin_entered: string
  draft: {
    archetype: string
    english_title: string
    english_subtitle: string | null
    highlights: string[]
    fields: CardFact[]
    rejected_unverified_claims: string[]
  }
  readiness: {
    required_total: number
    required_confirmed: number
    template_completeness_pct: number
    missing_questions: { key: string; label: string; widget: string; allowed_values: string[] | null; question: string }[]
    unverified_claims_quarantined: number
  }
  three_pl_warnings: { field: string; message: string }[]
  template: CardTemplate
  saved: false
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
  open_quote_minor?: Record<string, number>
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
  // The 3PL routes answer { code, message }: the message is already written for the seller.
  const coded = detail as { message?: unknown } | undefined
  if (coded && typeof coded === 'object' && typeof coded.message === 'string') return coded.message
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

export type SiteConnector = 'MERCHANT_XML' | 'SHOPIFY_JSON' | 'SCHEMA_JSONLD' | 'CSV_FEED' | 'TSV_FEED' | 'JSON_FEED'
/** null = read only when the owner asks (the default); otherwise hourly, every 6 hours or daily. */
export type SyncInterval = 60 | 360 | 1440 | null
export type SyncStatus = 'NEVER' | 'OK' | 'NOT_MODIFIED' | 'PARSE_ERROR' | 'FETCH_ERROR' | 'QUARANTINED'
export type SiteFreshness = 'FRESH' | 'STALE' | 'NEVER_READ' | SiteStatus
export interface FeedError { field: string; reason: string; count: number; first_row: number }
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
  sync_interval_minutes: SyncInterval
  next_sync_at: string | null
  status: SiteStatus
  quarantine_reason: string | null
  imported_sku_count: number
  ai_ready_sku_count: number
  last_synced_at: string | null
  verified_at: string | null
  /** Task 13: Shopify feeds carry no currency; prices are read only after the seller names one. */
  default_currency: string
  currency_confirmed: boolean
  /** Catalog Pro PR-D: the last read, as counts and reason codes. */
  last_sync_status: SyncStatus
  last_checked_at: string | null
  last_confirmed_at: string | null
  last_parsed_count: number
  last_rejected_count: number
  last_errors: FeedError[]
  last_verify_result: string | null
  freshness: SiteFreshness
  stale: boolean
}
export interface ConnectedSiteInput {
  domain: string
  connector_type: SiteConnector
  feed_url: string
  verification_method: SiteVerification
  handoff_mode: SiteHandoff
  sync_interval_minutes: SyncInterval
}
export interface SiteDiagnostics {
  site_id: string; domain: string; connector_type: SiteConnector; status: SiteStatus
  verified: boolean; verified_at: string | null; last_verify_result: string | null; last_verify_at: string | null
  sync_interval_minutes: SyncInterval; next_sync_at: string | null; last_sync_status: SyncStatus
  last_checked_at: string | null; last_synced_at: string | null; last_confirmed_at: string | null
  last_full_read_at: string | null; freshness: SiteFreshness; stale: boolean; stale_after_hours: number
  quarantine_reason: string | null; accepted: number; rejected: number; imported: number; ai_ready: number
  errors: FeedError[]
  conditional: { etag: boolean; last_modified: boolean; full_read_every_hours: number }
  note: string
}
export interface ConnectedItem { ext_id: string; title: string; brand: string; gtin: string; url: string; score: number; tier: AgenticTier; publish_eligible: boolean }
export interface Handoff { url: string; quantity: number; expires_at: string; signature: string; note: string }

const get  = <T,>(p: string) => api.get<T>(`${BASE}${p}`).then(r => r.data)
const send = <T,>(method: 'post' | 'put' | 'patch', p: string, body: unknown) =>
  api.request<T>({ method, url: `${BASE}${p}`, data: body }).then(r => r.data)
const del  = (p: string) => api.delete(`${BASE}${p}`).then(() => undefined)


// ── Settings, hosted policies, evidence digests (Task 14) ─────────────────────
export type AgentMode = 'DETERMINISTIC_ONLY' | 'LLM_ASSISTED'
export interface StoreSettings {
  store_id: string; store_slug: string; store_name: string; store_description: string
  visible_to_buyers: boolean; ai_feeds_enabled: boolean; default_currency: string; storefront_languages: string[]
  legal_business_name: string | null; applicant_domicile_country: string; us_counsel_required: boolean | null
  support_email: string | null; eu_responsible_person: string | null
  agent_mode: AgentMode; daily_llm_budget_usd: number; stock_reservation_ttl_seconds: number
  native_checkout_enabled: boolean
  custom_return_policy_url: string | null; custom_shipping_policy_url: string | null
  effective_return_policy_url: string | null; effective_shipping_policy_url: string | null
}
export type StoreSettingsUpdate = Omit<StoreSettings, 'store_id' | 'store_slug' | 'us_counsel_required'
  | 'effective_return_policy_url' | 'effective_shipping_policy_url'>
export type PolicyType = 'RETURN_POLICY' | 'SHIPPING_POLICY' | 'TERMS_OF_SERVICE' | 'PRIVACY_POLICY' | 'GPSR_SAFETY_STATEMENT'
export interface PolicyDoc { policy_type: PolicyType; policy_slug: string; published: boolean; body_markdown: string; updated_at: string; public_url: string; warnings?: string[] }
export interface PolicyDraftParams {
  return_window_days: number; restocking_fee_percent: number; handling_business_days: number
  transit_business_days_min: number; transit_business_days_max: number
}
export type DocCategory = 'SUPPLIER_INVOICE' | 'TRADEMARK_CERTIFICATE' | 'PATENT_FILING' | 'BUSINESS_REGISTRATION' | 'GPSR_COMPLIANCE_DOC'
export type Freshness = 'VALID' | 'STALE_180D' | 'EXPIRING_SOON' | 'EXPIRED'
export interface PrivateDoc {
  id: string; category: DocCategory; document_label: string; issuer_name: string; file_sha256: string
  issued_at: string; expires_at: string | null; linked_trademark_serial: string | null; linked_product_id: string | null
  created_at: string; freshness_status: Freshness; age_days: number
}
export type PrivateDocIn = Pick<PrivateDoc, 'category' | 'document_label' | 'issuer_name' | 'file_sha256' | 'issued_at'>
  & { expires_at: string | null; linked_trademark_serial: string | null; linked_product_id: string | null }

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

// Store Help Assistant (PR-HA1). The audit is read from the store's own rows; a plan is a
// draft that is never saved; apply writes only the fields the seller ticked.
export type HelpRubric = 'categories' | 'products' | 'connected_sites' | 'ai_feeds' | 'sales_agent'
  | 'payments_checkout' | 'shipping_3pl' | 'documents_settings'
export type HelpDraftRubric = 'categories' | 'product_profile' | 'sales_agent' | 'documents_settings'
export interface HelpGap {
  kind: 'CONFIG_GAP' | 'OPERATIONAL_REVIEW'
  rubric: HelpRubric
  code: string
  message: string
  target_id: string
  draft_rubric: HelpDraftRubric | HelpTableRubric | ''
  link: string
  count: number
  /** A label that starts the draft box (never a value), e.g. "GTIN: ". */
  prefill?: string
  /** Starter lines built from the store's own data that the seller may click in. */
  suggestions?: string[]
}
export interface HelpAudit {
  store_id: string
  checkout_mode: string
  rubrics: { rubric: HelpRubric; completion_pct: number | null; note?: string; config_gaps: number; operational_reviews: number }[]
  gaps: HelpGap[]
  gaps_total: number
  actionable_gaps: number
}
export type HelpProvenance = 'MERCHANT_PROVIDED' | 'STORE_DERIVED' | 'TEMPLATE_STRUCTURE'
export interface HelpPlanItem { field: string; current: unknown; proposed: unknown; provenance: HelpProvenance; selected_default: boolean }
export interface HelpPlan {
  rubric: HelpDraftRubric
  target_id: string
  mode: 'LLM' | 'DETERMINISTIC_FALLBACK'
  fallback_reason: string
  items: HelpPlanItem[]
  /** Fields the seller's text names that already hold that value. */
  already_matching_fields?: string[]
  nothing_reason?: '' | 'needs_facts' | 'already_saved' | 'no_facts_found'
  missing_required_facts: { key: string; question: string }[]
  dry_run_summary: { ok: boolean; errors: string[]; warnings: string[]; score_before?: number; score_after?: number; tier_after?: string }
  expected_revision: string
}
export interface HelpPlanIn { rubric: HelpDraftRubric; target_id: string; merchant_input: string; answers: Record<string, string>; gap_code?: string }
export interface HelpApplyIn {
  rubric: HelpDraftRubric; target_id: string; idempotency_key: string; expected_revision: string
  changes: Record<string, unknown>
}
export interface HelpApplyResult { replayed: boolean; applied_fields?: string[]; warnings?: string[]; score_after?: number }

// Help Assistant step 2a (PR-HA2a): rows drafted from a pasted table, and read-only guidance.
export type HelpTableRubric = 'products_bulk_table' | 'shipping_zones_table'
export interface HelpRowBase {
  row: number; errors: string[]; warnings: string[]; missing_facts: string[]; ok: boolean; selected_default: boolean
}
export interface HelpProductRow extends HelpRowBase {
  action: 'CREATE' | 'UPDATE'; product_id: string; expected_revision: string; base_stock: number | null; reserved: number
  title: string; sku: string; gtin: string; price: string; currency: string; stock_qty: number | null; category_slug: string
  apply_stock_qty: boolean; review_states?: string[]; prepared: Record<string, unknown>
  current: { title: string; sku: string; gtin: string; price_minor: number | null; currency: string; stock_qty: number; category_id: string; category_slug?: string } | null
}
export interface HelpZoneRow extends HelpRowBase {
  action: 'CREATE' | 'REPLACE' | 'REMOVE'; zone_id: string; name: string; countries: string[]; currency: string
  rate?: string; free_over?: string; duty_pct?: string; min_days?: number; max_days?: number
  prepared: Record<string, unknown> | null; current: ShippingZone | null
}
export interface HelpZoneQuote {
  country: string; currency: string; zone: string | null; shipping_minor?: number; duty_bps?: number; min_days?: number; max_days?: number
}
export interface HelpTablePlan {
  rubric: HelpTableRubric; mode: string; fallback_reason: string; rows: (HelpProductRow | HelpZoneRow)[]
  expected_revision?: string; truncated?: boolean
  simulation?: { default_currency: string; minor_digits: Record<string, number>; quotes: HelpZoneQuote[]
    findings: { code: string; level: 'warning' | 'error'; message: string }[]; note: string; paying_checkout?: boolean }
}
export interface HelpTableApplyIn {
  rubric: HelpTableRubric; idempotency_key: string; expected_revision?: string
  product_rows?: Record<string, unknown>[]; zone_rows?: Record<string, unknown>[]
}
export interface HelpTableApplyResult { replayed: boolean; created?: number; updated?: number; retired?: number; warnings?: string[] }
export type HelpContextRubric = 'payments_checkout' | 'shipping_3pl' | 'connected_sites' | 'ai_feeds'
export type HelpContext = Record<string, unknown> & { rubric: HelpContextRubric; read_only: boolean }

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
  /** The seller's category tree with counts (portal route; the session token is attached by `api`). */
  catalogTree: (storeId: string) =>
    api.get<{ tree: CategoryNode[]; max_depth: number }>(`/stores/${storeId}/categories`).then(r => r.data),
  editCategory: (storeId: string, categoryId: string, body: CategoryEditBody) =>
    api.patch(`/stores/${storeId}/categories/${categoryId}`, body).then(r => r.data),
  taxonomySearch: (q: string) =>
    api.get<{ paths: string[] }>('/taxonomy/search', { params: { q } }).then(r => r.data.paths),

  products:      (storeId: string) => get<StoreProduct[]>(`/stores/${storeId}/products`),
  saveProduct:   (body: {
    id?: string; store_id: string; category_id: string; name: string; description: string
    price_minor: number; stock: number; unit: string; gtin: string; fnsku: string; gpsr: Record<string, string>; active: boolean
    structured_specs?: Record<string, unknown>; highlights?: string[]; subtitle_en?: string
    spec_evidence?: Record<string, { evidence_status: EvidenceStatus; source_excerpt?: string | null }>
  }) => send<{ id: string; name: string }>('post', '/products', body),
  cardTemplates: () => get<{ default: string; templates: CardTemplate[] }>('/card-templates'),
  categoryCardTemplate: (storeId: string, categoryId: string) =>
    get<{ archetype: string; source: string }>(`/stores/${storeId}/categories/${categoryId}/card-template`),
  aiCardDraft: (storeId: string, body: {
    raw_text: string; source_hint?: string; gtin?: string; selected_category_id?: string; preferred_archetype?: string
  }) => send<CardDraftResult>('post', `/stores/${storeId}/products/ai-card-draft`, body),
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
    get<{ profile: AgenticProfile; saved: boolean; evaluation: AgenticEvaluation; category: ProductCategoryContext | null }>(`/products/${productId}/agentic-profile`),
  saveAgenticProfile: (productId: string, body: AgenticProfile) =>
    send<AgenticEvaluation>('put', `/products/${productId}/agentic-profile`, body),
  agenticDraft: (productId: string, body: { brand_name: string; technical_attributes: Record<string, string> }) =>
    send<{ plain_description: string; faq_pairs: { question: string; answer: string }[] }>('post', `/products/${productId}/agentic-enrich`, body),
  aiFeeds: (storeId: string) => get<AiFeedsStatus>(`/stores/${storeId}/ai-feeds`),
  setAiFeeds: (storeId: string, enabled: boolean) =>
    send<AiFeedsStatus>('put', `/stores/${storeId}/ai-feeds`, { ai_feeds_enabled: enabled }),
  aiFeedDiagnostics: (storeId: string, page = 1, pageSize = 20) =>
    get<AiFeedDiagnostics>(`/stores/${storeId}/ai-feeds/diagnostics?page=${page}&page_size=${pageSize}`),
  aiFeedPreview: (storeId: string, kind: FeedKind) => get<AiFeedPreview>(`/stores/${storeId}/ai-feeds/preview/${kind}`),
  refreshAiFeeds: (storeId: string) => send<AiFeedRefresh>('post', `/stores/${storeId}/ai-feeds/refresh`, {}),
  agentSalesSummary: (storeId: string) => get<AgentSalesSummary>(`/stores/${storeId}/agent-sales/summary`),
  agentWorkbench: (storeId: string, window: AgentWindow) =>
    get<AgentSalesSummary & { workbench: AgentWorkbench }>(`/stores/${storeId}/agent-sales/summary?window=${window}`),
  helpAudit: (storeId: string) => get<HelpAudit>(`/stores/${storeId}/help-assistant/audit`),
  helpPlan: (storeId: string, body: HelpPlanIn) => send<HelpPlan>('post', `/stores/${storeId}/help-assistant/plan`, body),
  helpApply: (storeId: string, body: HelpApplyIn) =>
    send<HelpApplyResult>('post', `/stores/${storeId}/help-assistant/apply`, body),
  helpTablePlan: (storeId: string, body: { rubric: HelpTableRubric; merchant_input: string; answers: Record<string, string>; target_id?: string }) =>
    send<HelpTablePlan>('post', `/stores/${storeId}/help-assistant/tables/plan`, body),
  helpTableApply: (storeId: string, body: HelpTableApplyIn) =>
    send<HelpTableApplyResult>('post', `/stores/${storeId}/help-assistant/tables/apply`, body),
  helpContext: (storeId: string, rubric: HelpContextRubric, url = '') =>
    get<HelpContext>(`/stores/${storeId}/help-assistant/context/${rubric}${url ? `?url=${encodeURIComponent(url)}` : ''}`),
  salesAgentConfig: (storeId: string) => get<SalesAgentConfig>(`/stores/${storeId}/sales-agent/config`),
  saveSalesAgentConfig: (storeId: string, body: SalesAgentConfig) =>
    send<SalesAgentConfig>('put', `/stores/${storeId}/sales-agent/config`, body),
  salesAgentProbe: (storeId: string) => send<McpProbe>('post', `/stores/${storeId}/sales-agent/mcp-probe`, {}),
  salesAgentDryRun: (storeId: string, body: unknown) =>
    send<AttributionDryRun>('post', `/stores/${storeId}/sales-agent/attribution-dry-run`, body),
  salesAgentSandbox: (storeId: string, body: { message: string; simulated_country: string }) =>
    send<SandboxTurn>('post', `/stores/${storeId}/sales-agent/sandbox-turn`, body),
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
  setConnectedSiteSchedule: (storeId: string, id: string, minutes: SyncInterval) =>
    send<ConnectedSite>('patch', `/stores/${storeId}/connected-sites/${id}/schedule`, { sync_interval_minutes: minutes }),
  connectedSiteDiagnostics: (storeId: string, id: string) =>
    get<SiteDiagnostics>(`/stores/${storeId}/connected-sites/${id}/diagnostics`),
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
  storeSettings: (storeId: string) => get<StoreSettings>(`/stores/${storeId}/settings`),
  putStoreSettings: (storeId: string, body: StoreSettingsUpdate) =>
    send<StoreSettings>('put', `/stores/${storeId}/settings`, body),
  policies: (storeId: string) => get<PolicyDoc[]>(`/stores/${storeId}/documents/policies`),
  policyDraft: (storeId: string, body: PolicyDraftParams & { policy_type: PolicyType }) =>
    send<{ policy_type: PolicyType; body_markdown: string; note: string }>('post', `/stores/${storeId}/documents/policies/generate-draft`, body),
  putPolicy: (storeId: string, type: PolicyType, body: { body_markdown: string; published: boolean }) =>
    send<PolicyDoc>('put', `/stores/${storeId}/documents/policies/${type}`, body),
  privateDocs: (storeId: string) => get<PrivateDoc[]>(`/stores/${storeId}/documents/private`),
  addPrivateDoc: (storeId: string, body: PrivateDocIn) =>
    send<PrivateDoc>('post', `/stores/${storeId}/documents/private`, body),
  deletePrivateDoc: (storeId: string, id: string) => del(`/stores/${storeId}/documents/private/${id}`),
  verifyPrivateDoc: (storeId: string, id: string, candidate_sha256: string) =>
    send<{ matched: boolean; freshness_status: Freshness; age_days: number }>('post', `/stores/${storeId}/documents/private/${id}/verify-hash`, { candidate_sha256 }),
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

export type FeedKind = 'ucp-profile' | 'ucp-catalog' | 'openai-products' | 'llms-txt'
export type CheckStatus = 'pass' | 'warn' | 'fail'
export type FixTab = 'settings' | 'products' | 'categories' | 'documents'

export interface FeedCheck {
  id: string
  protocol: 'openai_acp' | 'google_ucp'
  label: string
  status: CheckStatus
  detail: string
  fix?: { tab: FixTab; label: string }
  count?: number
  examples?: string[]
}

export interface ExcludedSku {
  product_id: string
  title: string
  ai_score: number | null
  stock_qty: number
  missing_reasons: string[]
}

export interface CrawlerRow {
  bot_family: string
  requests: number
  status_2xx: number
  status_4xx: number
  last_seen_at: string | null
}

/** Catalog Pro PR-C: why products are left out, readiness checks, file sizes and crawler counts. */
export interface AiFeedDiagnostics {
  last_refreshed_at: string | null
  public_live: boolean
  counts: AiFeedsStatus['counts']
  feeds: { kind: FeedKind; url: string; bytes: number; items: number }[]
  excluded: { total: number; page: number; page_size: number; pages: number; items: ExcludedSku[] }
  checks: {
    openai_acp: FeedCheck[]
    google_ucp: FeedCheck[]
    summary: Record<'openai_acp' | 'google_ucp', Record<CheckStatus, number>>
  }
  crawlers: { '24h': CrawlerRow[]; '7d': CrawlerRow[]; counting_since: string | null; note: string }
  note: string
}

export interface AiFeedPreview { kind: FeedKind; content_type: string; bytes: number; truncated: boolean; body: string }
export interface AiFeedRefresh {
  rebuilt: boolean
  last_refreshed_at: string | null
  counts: AiFeedsStatus['counts']
  feeds: Record<FeedKind, { bytes: number; items: number }>
}

/** Task 12: the public sales agent. Counters only; no buyer text is kept. */
export interface AgentSalesHour {
  hour_start_unix: number
  search: number
  handoff: number
  native_quote: number
  mcp: number
  conversions: number
}

export interface AgentSalesSummary {
  order_requests_24h: number
  orders_waiting: number
  hourly: AgentSalesHour[]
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

/** Sales Agent 2.0 workbench (mirrors warden/m2m_store/sales_workbench.py). */
export type AgentWindow = '24h' | '7d' | '30d'

export interface AgentReadiness {
  visible_to_buyers: boolean
  public_ai_feeds_enabled: boolean
  is_publicly_live: boolean
  checkout_mode: 'QUOTE_ONLY' | 'NATIVE_CHECKOUT' | 'HYBRID'
  active_mcp_tools: string[]
  ai_ready_skus: number
  total_skus: number
  ready_score: number
  has_shipping_zone: boolean
  has_active_warehouse: boolean
  connected_verified_sites: number
}

export interface DemandSku { product_id: string; sku: string; title: string; hit_count: number; ai_score?: number }

export interface AgentWorkbench {
  window: AgentWindow
  counted_since_unix: number | null
  readiness: AgentReadiness
  funnel: {
    searches: number
    mcp_calls: number
    mcp_error_calls: number
    handoff_links: number
    native_quotes: number
    native_checkout_sessions?: number
    paid_agent_orders?: number
    paid_agent_volume_minor?: Record<string, number>
  }
  attribution: { confirmed_conversions: number; attributed_volume_by_currency: Record<string, string> }
  demand_gaps: { zero_result_searches: number; low_ai_score_skus: DemandSku[]; out_of_stock_skus: DemandSku[] }
}

export interface SalesAgentConfig { agent_display_name: string; welcome_message: string; starter_prompts: string[] }

export interface McpProbe {
  public_endpoint_expected: number
  is_live: boolean
  protocol_version: string
  tools: string[]
  blocking_reasons: string[]
  in_process_latency_ms: number
}

export interface AttributionDryRun { valid: boolean; errors: { field: string; problem: string }[]; signature_checked: boolean }

export interface SandboxTurn {
  reply: string
  checkout_plan: AgentChatReply['checkout_plan']
  recommended_items: AgentHit[]
  trace: {
    simulated_country: string
    checkout_mode: string
    draft_preview: boolean
    tools_invoked: string[]
    products: { product_id: string; title: string; ai_score: number; disposition: string }[]
    delivery: { shipping_zone: boolean; warehouse: Record<string, unknown> | null }
    checkout_action: string
    unlisted_fact_refused: boolean
    latency_ms: number
  }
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
