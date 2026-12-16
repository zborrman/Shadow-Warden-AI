// The seller's daily pulse (Executive Agent). Straight to the gateway with the portal session: the
// figures carry product costs, so they never go through a server-side proxy holding a shared key.
import { api } from './api'
import type { WindowDays } from './productivityApi'

export interface Attention {
  kind: string; severity: 'critical' | 'warning' | 'info'; count: number; store_id: string
  meter?: string; limit?: number
}
export interface Pulse {
  stores: { id: string; name: string }[]; urgent_action_count: number; attention: Attention[]
}

export const ATTENTION_LABEL: Record<string, string> = {
  shipments_exception: 'Shipments with an exception', shipments_on_hold: 'Shipments on hold',
  shipments_unrouted: 'Shipments with no warehouse', sites_quarantined: 'Connected sites in quarantine',
  orders_waiting: 'Order requests waiting for you', documents_expired: 'Expired documents',
  documents_expiring: 'Documents expiring soon', documents_older_180d: 'Documents older than 180 days',
  slack_invites_pending: 'Slack invites waiting', quota: 'Plan limit',
}

export const pulseApi = {
  get: (days: WindowDays) =>
    api.get<Pulse>('/executive/pulse', { params: { window_days: days } }).then(r => r.data),
  explain: (days: WindowDays) =>
    api.post<{ explanation: string }>('/executive/pulse/explain', null, { params: { window_days: days } })
      .then(r => r.data.explanation),
}
