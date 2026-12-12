// Slack Connect calls. Straight to the gateway with the portal session (never a
// server-side proxy): the workspace belongs to the signed-in tenant.
import { api } from './api'

const BASE = '/integrations/slack'

export interface SlackRoute {
  store_id: string | null
  sales_channel_id: string
  sales_channel_name: string
  ops_alerts_channel_id: string
  ops_alerts_channel_name: string
  notify_quote_requests: boolean
  notify_cart_handoffs: boolean
  notify_conversions: boolean
  notify_site_quarantine: boolean
  notify_doc_stale_180d: boolean
  notify_quota_80pct: boolean
  allow_buyer_slack_connect_opt_in: boolean
}

export interface SlackStatus {
  oauth_configured_on_server: boolean
  workspace: {
    team_id: string; team_name: string; status: 'CONNECTED' | 'DISCONNECTED_TOKEN_REVOKED'
    granted_scopes: string[]; connected_at: string
    slack_plan_tier: string; slack_connect_capable: boolean
  } | null
  routes: SlackRoute[]
  invites: { store_id: string; channel_name: string; external_limited: boolean; status: string; created_at: string }[]
}

export interface SlackChannel { id: string; name: string; is_private: boolean; is_member: boolean }

export interface PendingApproval {
  order_request_id: string; store_id: string; store_name: string; created_at: string
  item_count: number; subtotal_minor: number; currency: string
  buyer_email_domain: string; buyer_domain_tier: 'corporate' | 'freemail'
  suggested_channel_name: string; state: 'OPTED_IN_PENDING' | 'INVITE_SENT' | 'PLAN_RESTRICTED'
}

export const SLACK_PENDING_KEY = ['slack-pending']

export const SLACK_STATUS_KEY = ['slack-status']

export const slackApi = {
  status: () => api.get<SlackStatus>(`${BASE}/status`).then(r => r.data),
  start: () => api.post<{ authorize_url: string }>(`${BASE}/oauth/start`).then(r => r.data),
  exchange: (code: string, state: string) => api.post(`${BASE}/oauth/exchange`, { code, state }),
  disconnect: () => api.delete(`${BASE}/disconnect`),
  channels: () => api.get<{ channels: SlackChannel[] }>(`${BASE}/channels`).then(r => r.data.channels),
  saveRouting: (route: SlackRoute) => api.put<SlackRoute>(`${BASE}/routing`, route),
  test: (channel_id: string) => api.post(`${BASE}/test-message`, { channel_id }),
  refreshPlan: () => api.post(`${BASE}/refresh-plan`),
  pending: () => api.get<{ requests: PendingApproval[] }>(`${BASE}/pending-approvals`).then(r => r.data.requests),
  approve: (id: string, channel_name: string) =>
    api.post<{ channel_name: string }>(`${BASE}/order-requests/${id}/approve-connect`, { channel_name }),
  dismiss: (id: string) => api.post(`${BASE}/order-requests/${id}/dismiss-connect`),
  invite: (body: {
    store_id: string; partner_email: string; channel_topic_slug: string
    external_limited: boolean; partner_opt_in_confirmed: boolean
  }) => api.post<{ channel_name: string }>(`${BASE}/connect-deal-room`, body).then(r => r.data),
}

export function slackError(err: unknown): string {
  const e = err as { response?: { data?: { detail?: unknown } }; message?: string }
  const detail = e?.response?.data?.detail
  if (typeof detail === 'string') return detail
  const coded = detail as { message?: string } | undefined
  if (coded?.message) return coded.message
  if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => String(d.msg ?? '').replace(/^Value error, /, '')).join('; ')
  return e?.message ?? 'Request failed'
}
