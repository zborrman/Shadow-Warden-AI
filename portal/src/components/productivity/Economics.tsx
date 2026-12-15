'use client'
import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { errorMessage } from '@/lib/storeApi'
import { fromMinor, toMinor } from '@/lib/money'
import { PRODUCTIVITY_KEY, money, productivityApi, type ProductRow } from '@/lib/productivityApi'
import { control, quiet } from './parts'

/** Inline COGS and supplier lead time. An empty cost clears it; only changed fields are sent. */
export function Economics({ storeId, row, currency }: { storeId: string; row: ProductRow; currency: string }) {
  const [open, setOpen] = useState(false)
  const stored = row.cogs_minor === null ? '' : fromMinor(row.cogs_minor, currency)
  const [cost, setCost] = useState(stored)
  const [lead, setLead] = useState(String(row.supplier_lead_time_days))
  // What the fields showed when the editor opened: a row refreshed meanwhile is not overwritten.
  const [opened, setOpened] = useState({ cost: stored, lead: String(row.supplier_lead_time_days) })
  const client = useQueryClient()
  const save = useMutation({
    mutationFn: async () => {
      const body: { cogs_minor?: number | null; supplier_lead_time_days?: number } = {}
      if (cost.trim() !== opened.cost) {
        const minor = cost.trim() === '' ? null : toMinor(cost, currency)
        if (cost.trim() !== '' && minor === null) throw new Error(`Enter the cost as an amount in ${currency}.`)
        body.cogs_minor = minor
      }
      const days = Number(lead)
      if (!Number.isInteger(days) || days < 1 || days > 365) throw new Error('Lead time is 1 to 365 days.')
      if (lead !== opened.lead) body.supplier_lead_time_days = days
      await productivityApi.saveEconomics(storeId, row.product_id, body)
    },
    onSuccess: () => { setOpen(false); toast.success('Saved'); client.invalidateQueries({ queryKey: [PRODUCTIVITY_KEY] }) },
    onError: e => toast.error(errorMessage(e)),
  })

  if (!open) {
    return (
      <button type="button" className="text-left text-xs text-slate-300 underline decoration-dotted underline-offset-4"
              aria-label={`Edit cost and lead time for ${row.title}`}
              onClick={() => {
                const now = { cost: stored, lead: String(row.supplier_lead_time_days) }
                setOpened(now); setCost(now.cost); setLead(now.lead); setOpen(true)
              }}>
        {row.cogs_minor === null ? 'Set COGS' : money(row.cogs_minor, currency)}
        <span className="block text-slate-400">{row.supplier_lead_time_days} d lead</span>
      </button>
    )
  }
  return (
    <form className="space-y-1.5" onSubmit={e => { e.preventDefault(); save.mutate() }}
          onKeyDown={e => { if (e.key === 'Escape') setOpen(false) }}>
      <label className="block text-xs text-slate-400">COGS ({currency})
        <input autoFocus inputMode="decimal" className={`${control} mt-0.5 block w-28`} value={cost} onChange={e => setCost(e.target.value)} />
      </label>
      <label className="block text-xs text-slate-400">Lead time (days)
        <input inputMode="numeric" className={`${control} mt-0.5 block w-28`} value={lead} onChange={e => setLead(e.target.value)} />
      </label>
      <span className="flex gap-1.5">
        <button type="submit" className={quiet} disabled={save.isPending}>Save</button>
        <button type="button" className={quiet} onClick={() => setOpen(false)}>Cancel</button>
      </span>
    </form>
  )
}
