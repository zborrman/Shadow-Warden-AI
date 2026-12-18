// Shop Productivity calls (Task 21). Straight to the gateway with the portal session: the reports
// carry product costs, so they never go through a server-side proxy holding a shared key.
import { api } from './api'
import { fromMinor } from './money'

export const WINDOWS = [7, 30, 60, 90] as const
export type WindowDays = (typeof WINDOWS)[number]

export const ACTIONS = ['REORDER_URGENT', 'FIX_AI_BLOCKER', 'SCALE_WINNER', 'HOLD_OPTIMIZE', 'CLEAR_DEAD_STOCK'] as const
export type Action = (typeof ACTIONS)[number]
export const ACTION_LABEL: Record<Action, string> = {
  REORDER_URGENT: 'Reorder urgent', FIX_AI_BLOCKER: 'Fix AI blocker', SCALE_WINNER: 'Scale winners',
  HOLD_OPTIMIZE: 'Hold & optimize', CLEAR_DEAD_STOCK: 'Clear dead stock',
}

export interface ScoreBreakdown {
  velocity_pts: number; ai_readiness_pts: number; stock_health_pts: number; quality_pts: number
  total_score: number; returns_tracked: boolean
}
export interface DeadStockRule { window_days: number; min_age_days: number }
export const UNCATEGORIZED = '__uncategorized__'

export interface ProductRow {
  product_id: string; sku: string; title: string; abc_grade: 'A' | 'B' | 'C'
  revenue_minor: number; units_sold: number; quote_demand_units: number
  price_minor: number | null; cogs_minor: number | null; supplier_lead_time_days: number
  current_stock: number; stock_source: string; sell_through_pct: number
  days_of_inventory: number | null; reorder_qty_suggested: number
  gross_margin_minor: number | null; gmroi: number | null
  inventory_retail_value_minor: number | null; inventory_cost_value_minor: number | null
  is_dead_stock: boolean; ai_score: number; productivity_score: number; score_breakdown: ScoreBreakdown
  daily_velocity: number; flag_reorder_urgent: boolean; flag_ai_blocker: boolean
  recommended_action: Action; action_reason: string
}

export interface Totals { revenue_minor: number; units_sold: number; orders: number }
export interface Money extends Totals {
  previous: Totals; gross_margin_minor: number | null
  inventory_retail_value_minor: number | null; inventory_cost_value_minor: number | null
}
export type QueueRow = ProductRow & {
  store_id: string; currency: string; at_risk_minor: number | null
  at_risk_kind: 'revenue_at_stake' | 'inventory_retail_value'
}
export interface Summary {
  money: Record<string, Money>; action_counts: Record<Action, number>; priority_queue: QueueRow[]
  primary_action_counts: Record<Action, number>; dead_stock_rule: DeadStockRule
  risk_flag_counts: { dead_stock_total: number; ai_blocker_total: number; reorder_urgent_total: number; clear_dead_stock_list_total: number }
  urgent_action_count: number; active_skus: number; ai_ready_skus: number; ai_ready_pct: number | null
}

export interface Figures {
  revenue_minor: number; gmv_share_pct: number; active_skus: number; ai_ready_pct: number | null
  avg_sell_through_pct: number | null; stockout_skus: number; dead_stock_value_minor: number | null
  category_gmroi: number | null; recommended_action: Action | null
}
export interface CategoryNode {
  id: string; name: string; depth: number; children: CategoryNode[]; is_uncategorized: boolean
  direct: Figures; subtree: Figures; has_multi_category_overlap: boolean
}

const BASE = '/productivity'
export const PRODUCTIVITY_KEY = 'm2m-productivity'

export const productivityApi = {
  summary: (storeId: string, days: WindowDays) =>
    api.get<Summary>(`${BASE}/summary`, { params: { store_id: storeId, window_days: days } }).then(r => r.data),
  products: (storeId: string, days: WindowDays, categoryId = '') =>
    api.get<{ currency: string; dead_stock_rule: DeadStockRule; products: ProductRow[] }>(`${BASE}/products`, {
      params: { store_id: storeId, window_days: days, category_id: categoryId },
    }).then(r => r.data),
  categories: (storeId: string, days: WindowDays) =>
    api.get<{ currency: string; tree: CategoryNode[]; store_totals: { active_skus: number; revenue_minor: number } }>(`${BASE}/categories`, { params: { store_id: storeId, window_days: days } }).then(r => r.data),
  exportCsv: (storeId: string, days: WindowDays, view: 'products' | 'categories') =>
    api.get<Blob>(`${BASE}/export.csv`, { params: { store_id: storeId, window_days: days, view }, responseType: 'blob' }).then(r => r.data),
  slackDigest: (storeId: string, days: WindowDays) =>
    api.post(`${BASE}/slack-digest`, null, { params: { store_id: storeId, window_days: days } }),
  /** Takes products out of the AI feeds: the catalog's own bulk action, nothing new on the server. */
  excludeFromFeed: (storeId: string, productId: string) =>
    api.post(`/stores/${storeId}/catalog/bulk`, { action: 'set_feed_visibility', product_ids: [productId], feed_visibility: 'EXCLUDED' }),
  saveEconomics: (storeId: string, productId: string, body: { cogs_minor?: number | null; supplier_lead_time_days?: number }) =>
    api.patch(`/stores/${storeId}/products/${productId}/unit-economics`, body),
}

/** Money for display. A figure with no source reads "Unknown", never zero. */
export function money(minor: number | null | undefined, currency: string): string {
  if (minor === null || minor === undefined) return 'Unknown'
  return `${minor < 0 ? '-' : ''}${fromMinor(Math.abs(minor), currency)} ${currency}`
}
