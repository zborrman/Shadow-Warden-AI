/**
 * portal/src/lib/storefront/checkout.ts
 * Hosted checkout on the seller's own payment account (Task 18). The browser
 * sends product ids and quantities only; the gateway prices the order. Coming
 * back from the payment page proves nothing, so the page asks for the status.
 */
import { call } from './orders'

export interface CheckoutSession {
  checkout_session_id: string
  checkout_url: string
  status_token: string
}

export type CheckoutState = 'OPEN' | 'PROCESSING' | 'PAID' | 'EXPIRED' | 'FAILED' | 'REFUNDED' | 'DISPUTED'

export const tokenKey = (id: string) => `sw_checkout:${id}`

export const createCheckoutSession = (slug: string, body: {
  items: { product_id: string; quantity: number }[]
  customer_country: string
  shipping_zone_id?: string
}) =>
  call<CheckoutSession>(`${slug}/checkout/sessions`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  })

export const getCheckoutStatus = (slug: string, id: string, token: string) =>
  call<{ state: CheckoutState }>(`${slug}/checkout/status`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ checkout_session_id: id, status_token: token }),
  })
