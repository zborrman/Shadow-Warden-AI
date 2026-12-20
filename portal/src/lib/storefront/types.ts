/**
 * portal/src/lib/storefront/types.ts
 * What the gateway's anonymous storefront routes return (warden/m2m_store).
 */
import type { Price } from '../money'

export interface PublicCategory {
  id: string
  parent_id: string
  slug: string
  name: string
  position: number
  children: PublicCategory[]
}

export interface PublicStore {
  /** The only Slack fact the gateway tells an anonymous visitor. */
  slack_connect_opt_in_available?: boolean
  /** QUOTE_ONLY unless the seller connected a payment account. */
  checkout_mode?: 'QUOTE_ONLY' | 'NATIVE_CHECKOUT' | 'HYBRID'
  id: string
  slug: string
  name: string
  description: string
  default_currency: string
  currencies: string[]
  locales: string[]
  categories: PublicCategory[]
}

export interface PublicImage {
  id: string
  url: string
  width: number
  height: number
}

export interface VariantCard {
  id: string
  option_summary: string
  attributes: Record<string, string>
  price_minor: number
  currency: string
  stock_status: 'IN_STOCK' | 'OUT_OF_STOCK'
}

export interface CardTemplateInfo {
  archetype: string
  display_name: string
  variation_axes: string[]
  compatibility_banner: string | null
  requires_safety_or_compliance_block: boolean
}

export interface FeedProduct {
  id: string
  name: string
  description: string
  category_id: string
  unit: string
  /** GS1 GTIN, digits only; "" or absent when none. */
  gtin?: string
  /** GPSR Art. 19 details (manufacturer, EU responsible person, warnings); only filled keys. */
  gpsr?: Partial<Record<'manufacturer' | 'manufacturer_address' | 'manufacturer_contact' | 'eu_rp' | 'eu_rp_address' | 'eu_rp_contact' | 'warnings', string>>
  available: number
  prices: Price[]
  translations: Record<string, { name: string; description: string }>
  images: PublicImage[]
  /** Card fields; only facts the seller saved and the catalog can show. English, never a rating. */
  category_ids?: string[]
  card_template?: CardTemplateInfo
  subtitle?: string
  highlights?: string[]
  specs?: Record<string, unknown>
  sales_sheet_chips?: string[]
  badges?: string[]
  variant_cards?: VariantCard[]
  quick_prompts?: string[]
}

export interface Feed {
  store: string
  name: string
  default_currency: string
  locales: string[]
  categories: PublicCategory[]
  products: FeedProduct[]
  count: number
}

export interface ShippingQuote {
  zone_id: string
  zone: string
  country: string
  currency: string
  shipping_minor: number
  duty_estimate_minor: number
  duty_is_estimate: boolean
  min_days: number
  max_days: number
}

export type OrderRequestStatus =
  | 'PENDING_MERCHANT' | 'ACCEPTED' | 'PAID' | 'REJECTED' | 'SHIPPED' | 'COMPLETED' | 'CANCELLED'

export interface OrderRequestLine {
  product_id: string
  name: string
  unit: string
  qty: number
  unit_minor: number
  line_minor: number
}

export interface OrderRequestEvent {
  status: OrderRequestStatus
  at: string
  by: 'buyer' | 'seller'
  note?: string
}

/** What the buyer sees. Contact details are never in it: the link alone opens it. */
export interface OrderRequestView {
  id: string
  status: OrderRequestStatus
  currency: string
  subtotal_minor: number
  shipping_minor: number
  /** Separate from the total: the seller's estimate, set by customs. */
  duty_estimate_minor: number
  duty_is_estimate: boolean
  total_minor: number
  country: string
  locale: string
  buyer_tz: string
  items: OrderRequestLine[]
  history: OrderRequestEvent[]
  /** The seller's own payment page. To the buyer it is "" unless the request is ACCEPTED. */
  payment_url: string
  created_at: string
  updated_at: string
}
