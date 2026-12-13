'use client'
import { useEffect, useState } from 'react'
import { CheckCircle2, Info, Loader2 } from 'lucide-react'
import { useCart } from '@/lib/storefront/cart'
import { getCheckoutStatus, tokenKey } from '@/lib/storefront/checkout'
import { useStorefront } from './StorefrontProvider'

const POLL_MS = 2000
const MAX_POLLS = 30

type Notice = 'none' | 'confirming' | 'paid' | 'pending' | 'canceled'

/**
 * What the buyer sees after the payment page. Only the gateway's status, set by
 * the provider's signed webhook, turns this into "paid" — never the URL.
 */
export function CheckoutReturn() {
  const { t, store } = useStorefront()
  const { remove } = useCart(store.slug)
  const [notice, setNotice] = useState<Notice>('none')

  useEffect(() => {
    const q = new URLSearchParams(window.location.search)
    const mode = q.get('checkout')
    if (mode === 'cancel') { setNotice('canceled'); return }
    const id = q.get('cs') || ''
    if (mode !== 'return' || !id) return
    let saved: { token?: string; ids?: string[]; done?: boolean } = {}
    try { saved = JSON.parse(sessionStorage.getItem(tokenKey(id)) || '{}') } catch { /* storage blocked */ }
    if (saved.done) { setNotice('paid'); return }  // handled once: a reopened link leaves the cart alone
    const { token, ids = [] } = saved
    if (!token) { setNotice('pending'); return }

    let stopped = false
    let polls = 0
    let timer: ReturnType<typeof setTimeout>
    setNotice('confirming')
    const poll = async () => {
      let state = 'OPEN'
      try { state = (await getCheckoutStatus(store.slug, id, token)).state } catch { /* ask again */ }
      if (stopped) return
      if (state === 'PAID') {
        setNotice('paid')
        ids.forEach(remove)  // only what was bought
        try { sessionStorage.setItem(tokenKey(id), JSON.stringify({ done: true })) } catch { /* not persisted */ }
        return
      }
      if ((state !== 'OPEN' && state !== 'PROCESSING') || ++polls >= MAX_POLLS) { setNotice('pending'); return }
      timer = setTimeout(poll, POLL_MS)
    }
    poll()
    return () => { stopped = true; clearTimeout(timer) }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- one poll per page load
  }, [store.slug])

  const text = {
    none: '', confirming: t.paymentConfirming, paid: t.paymentConfirmed,
    pending: t.paymentPending, canceled: t.paymentCanceled,
  }[notice]
  return (
    <div role="status" aria-live="polite">
      {notice !== 'none' && (
        <p className="mb-4 flex items-center gap-2 rounded-lg border border-white/10 bg-dark-800 p-3 text-sm
                      text-slate-100">
          {notice === 'confirming' ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
            : notice === 'paid' ? <CheckCircle2 className="h-4 w-4 text-brand-300" aria-hidden />
            : <Info className="h-4 w-4 text-slate-400" aria-hidden />}
          {text}
        </p>
      )}
    </div>
  )
}
