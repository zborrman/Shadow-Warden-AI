// 3PL warehouses and shipments (Task 20). Owner routes on the store router, called with the portal
// session. Credentials are write-only: the server returns a hint, never the secret.
import { api, API_URL } from './api'

const BASE = `${API_URL}/m2m-store`

export const REGIONS = ['US', 'EU', 'UK', 'AE_MAINLAND', 'AE_FREEZONE'] as const
export type Region = (typeof REGIONS)[number]
export const PROVIDERS = ['shipbob', 'quiqup', 'custom_3pl'] as const
export type Provider = (typeof PROVIDERS)[number]
export const PROVIDER_LABEL: Record<Provider, string> = {
  shipbob: 'ShipBob', quiqup: 'Quiqup Fulfilment', custom_3pl: 'My own warehouse (HTTPS endpoint)',
}
export const REGION_LABEL: Record<Region, string> = {
  US: 'United States', EU: 'European Union', UK: 'United Kingdom', AE_MAINLAND: 'UAE mainland', AE_FREEZONE: 'UAE free zone',
}

export interface Origin { name: string; address1: string; city: string; country_code: string; phone: string }
export interface Warehouse {
  id: string; name: string; region: Region; provider: Provider; sandbox_mode: boolean
  supports_dg_hazmat: boolean; supports_lot_fefo: boolean; safety_stock_buffer: number; priority: number
  allows_cross_border_fallback: boolean; default_service_level: string; sla_summary: string; is_active: boolean
  provider_location_id: number | null; credentials_hint: string; webhook_url: string; origin: Origin | null
}
export interface Credentials { access_token?: string; channel_id?: string; webhook_secret?: string; endpoint?: string }
export interface WarehouseInput {
  name: string; region: Region; provider: Provider; sandbox_mode: boolean; supports_dg_hazmat: boolean
  supports_lot_fefo: boolean; safety_stock_buffer: number; priority: number; allows_cross_border_fallback: boolean
  default_service_level: string; sla_summary: string; credentials: Credentials
  provider_location_id?: number | null; origin?: Origin | null
}
export type CreatedWarehouse = Warehouse & { webhook_secret_once?: string }

export interface Shipment {
  id: string; checkout_session_id: string; warehouse_id: string; provider: Provider; external_order_id: string | null
  state: string; hold_or_exception_reason: string | null; carrier: string | null; tracking_number: string | null
  tracking_url: string | null; destination_country: string; created_at: string; updated_at: string
  items: { sku?: string; qty?: number }[]
  // The buyer's payment (checkout_sessions.state) and what a refund or dispute did to the order.
  payment_state?: string; aftercare?: string
}

const get = <T,>(p: string) => api.get<T>(`${BASE}${p}`).then(r => r.data)
const post = <T,>(p: string, body?: unknown) => api.post<T>(`${BASE}${p}`, body).then(r => r.data)

export const fulfillmentApi = {
  warehouses: (storeId: string) => get<Warehouse[]>(`/stores/${storeId}/warehouses`),
  createWarehouse: (storeId: string, body: WarehouseInput) => post<CreatedWarehouse>(`/stores/${storeId}/warehouses`, body),
  setActive: (storeId: string, id: string, is_active: boolean) =>
    api.patch<Warehouse>(`${BASE}/stores/${storeId}/warehouses/${id}`, { is_active }).then(r => r.data),
  deleteWarehouse: (storeId: string, id: string) => api.delete(`${BASE}/stores/${storeId}/warehouses/${id}`).then(() => undefined),
  syncCatalog: (storeId: string, id: string) => post<{ pushed: number; skipped: number; error: string | null }>(`/stores/${storeId}/warehouses/${id}/sync-catalog`),
  syncInventory: (storeId: string, id: string) => post<{ updated: number; unknown_skus: number }>(`/stores/${storeId}/warehouses/${id}/sync-inventory`),
  shipments: (storeId: string) => get<Shipment[]>(`/stores/${storeId}/shipments`),
  retry: (storeId: string, id: string, warehouseId = '') =>
    post<Shipment>(`/stores/${storeId}/shipments/${id}/retry-or-reroute`, { warehouse_id: warehouseId }),
  // restock: put the order's units back on sale; off when the seller ships the order another way
  cancel: (storeId: string, id: string, restock = false) =>
    post<Shipment & { restocked: boolean; check_stock?: boolean }>(`/stores/${storeId}/shipments/${id}/cancel`, { restock }),
}
