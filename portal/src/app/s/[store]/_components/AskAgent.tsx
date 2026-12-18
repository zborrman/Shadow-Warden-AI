'use client'
import { useRef, useState } from 'react'
import { Loader2, MessageCircle } from 'lucide-react'
import { CARD_COPY } from '@/lib/storefront/card'
import type { FeedProduct } from '@/lib/storefront/types'
import { useStorefront } from './StorefrontProvider'

/** A 32-hex session id; the agent keeps counts per hash, never the text. */
function newSession(): string {
  const b = new Uint8Array(16)
  crypto.getRandomValues(b)
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
}

/**
 * Category-specific questions for one product. Each chip asks the store's own sales agent,
 * which answers only from the store's product rows, so the reply below is shown as plain text.
 */
export function AskAgent({ product }: { product: FeedProduct }) {
  const { store, nameOf } = useStorefront()
  const prompts = (product.quick_prompts ?? []).slice(0, 4)
  const session = useRef<string>('')
  const [asked, setAsked] = useState<string | null>(null)
  const [reply, setReply] = useState('')
  const [busy, setBusy] = useState(false)
  if (prompts.length === 0) return null

  async function ask(q: string) {
    if (busy) return
    session.current ||= newSession()
    setAsked(q); setReply(''); setBusy(true)
    try {
      const res = await fetch(`/s/${store.slug}/agent/chat`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ session_id: session.current, message: `${q} (${nameOf(product)})`.slice(0, 500) }),
      })
      if (res.status === 404) setReply('The sales agent is not available for this store.')
      else if (res.status === 429) setReply('Too many questions right now. Try again in a minute.')
      else if (!res.ok) setReply('The sales agent could not answer. Try again later.')
      else {
        const data = await res.json() as { reply_text?: string }
        setReply(String(data.reply_text ?? '').slice(0, 1200) || 'No answer was returned.')
      }
    } catch {
      setReply('The sales agent could not be reached.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-label={CARD_COPY.askAgent} className="space-y-2">
      <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-slate-400">
        <MessageCircle className="h-3.5 w-3.5" aria-hidden />{CARD_COPY.askAgent}
      </h3>
      <ul className="flex flex-wrap gap-2">
        {prompts.map(q => (
          <li key={q}>
            <button type="button" onClick={() => ask(q)} disabled={busy} aria-pressed={asked === q}
                    className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-200 transition-colors
                               hover:border-brand-400/50 hover:text-slate-100 disabled:opacity-60
                               aria-pressed:border-brand-400 aria-pressed:text-brand-300">
              {q}
            </button>
          </li>
        ))}
      </ul>
      <div aria-live="polite" className="min-h-[1.25rem] text-sm text-slate-300">
        {busy && <Loader2 className="h-4 w-4 animate-spin" aria-label="Loading" />}
        {!busy && reply && <p className="whitespace-pre-line rounded-lg bg-white/[0.04] p-3">{reply}</p>}
      </div>
      <p className="text-[11px] text-slate-400">{CARD_COPY.askAgentNote}</p>
    </section>
  )
}
