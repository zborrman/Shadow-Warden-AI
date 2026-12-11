'use client'
// A dialog over the page. The native <dialog> element brings the focus trap,
// Escape to close and an inert background with it.
import { useEffect, useId, useRef } from 'react'
import { X } from 'lucide-react'
import { useUi } from '@/lib/ui-i18n'

export function Modal({ title, onClose, busy = false, children }: {
  title: string; onClose: () => void; busy?: boolean; children: React.ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const id = useId()
  const { t } = useUi()
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null
    if (ref.current && !ref.current.open) ref.current.showModal()
    // Removing the element does not hand focus back, so do it here.
    return () => { setTimeout(() => { if (opener?.isConnected) opener.focus() }) }
  }, [])
  return (
    <dialog ref={ref} aria-labelledby={id}
            onCancel={e => { if (busy) e.preventDefault() }}
            onClose={() => { if (busy) ref.current?.showModal(); else onClose() }}
            className="m-auto max-h-[90vh] w-[min(32rem,calc(100vw-2rem))] overflow-y-auto rounded-xl p-0 shadow-2xl backdrop:bg-black/60"
            style={{ background: 'var(--sw-surf-1)', color: 'var(--ink-1)', border: '1px solid var(--sw-border-strong)' }}>
      <div className="flex items-center justify-between gap-4 px-5 pt-4">
        <h2 id={id} className="text-base font-semibold text-slate-100">{title}</h2>
        <button type="button" onClick={onClose} disabled={busy} aria-label={t('Dismiss')}
                className="rounded-lg p-1.5 text-slate-400 hover:text-slate-200">
          <X className="h-4 w-4" aria-hidden />
        </button>
      </div>
      <div className="space-y-4 px-5 pb-5 pt-3">{children}</div>
    </dialog>
  )
}
