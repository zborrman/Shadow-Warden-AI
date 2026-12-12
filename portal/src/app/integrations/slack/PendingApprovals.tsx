'use client'
// Buyers who asked, on the storefront order form, to talk in a shared Slack
// Connect channel. Nothing is sent to them until the seller presses Approve.
import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Panel } from '@/components/ui/settings'
import { SLACK_PENDING_KEY, SLACK_STATUS_KEY, slackApi, slackError, type PendingApproval } from '@/lib/slackApi'
import { formatMoney } from '@/lib/money'
import { useUi } from '@/lib/ui-i18n'

export function PendingApprovals({ capable }: { capable: boolean }) {
  const { t } = useUi()
  const list = useQuery({ queryKey: SLACK_PENDING_KEY, queryFn: slackApi.pending, retry: false })
  const [focus, setFocus] = useState('')
  useEffect(() => { setFocus(new URLSearchParams(window.location.search).get('approve_order') ?? '') }, [])
  return (
    <Panel title={t('Pending Storefront Slack Connect Requests')}>
      {list.isError && <p role="alert" className="px-5 py-3 text-sm text-red-300">{slackError(list.error)}</p>}
      {list.data?.length === 0 && <p className="px-5 py-3 text-xs text-slate-400">{t('No requests waiting.')}</p>}
      <ul>
        {list.data?.map(r => (
          <Request key={r.order_request_id} item={r} capable={capable} focused={r.order_request_id === focus} />
        ))}
      </ul>
    </Panel>
  )
}

function Request({ item, capable, focused }: { item: PendingApproval; capable: boolean; focused: boolean }) {
  const { t } = useUi()
  const qc = useQueryClient()
  const [name, setName] = useState(item.suggested_channel_name)
  const ref = useRef<HTMLLIElement>(null)
  useEffect(() => { if (focused) ref.current?.scrollIntoView({ block: 'center' }) }, [focused])
  const settled = () => Promise.all([
    qc.invalidateQueries({ queryKey: SLACK_PENDING_KEY }), qc.invalidateQueries({ queryKey: SLACK_STATUS_KEY }),
  ])
  const approve = useMutation({
    mutationFn: () => slackApi.approve(item.order_request_id, name),
    onSuccess: () => toast.success(t('Invite sent')),
    onError: e => toast.error(slackError(e)),
    onSettled: settled,
  })
  const dismiss = useMutation({
    mutationFn: () => slackApi.dismiss(item.order_request_id),
    onError: e => toast.error(slackError(e)),
    onSettled: settled,
  })
  const busy = approve.isPending || dismiss.isPending
  const corporate = item.buyer_domain_tier === 'corporate'
  const field = `slack-channel-${item.order_request_id}`
  return (
    <li ref={ref} aria-current={focused ? 'true' : undefined}
        className={`space-y-2 border-t border-white/10 px-5 py-3 ${focused ? 'ring-2 ring-inset ring-brand-400' : ''}`}>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className={`rounded-full border px-2 py-0.5 text-xs ${corporate
          ? 'border-emerald-400/40 text-emerald-300' : 'border-amber-400/40 text-amber-300'}`}>
          {t(corporate ? 'Corporate domain' : 'Personal / Freemail — verify before inviting')}
        </span>
        <strong>{item.buyer_email_domain}</strong>
      </div>
      <p className="text-xs text-slate-400">
        {item.store_name} · {item.item_count} {t('items')} · {formatMoney(item.subtotal_minor, item.currency)}
        {' · '}{item.created_at.slice(0, 10)}
      </p>
      {item.state === 'OPTED_IN_PENDING' ? (
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor={field} className="text-xs text-slate-400">{t('Channel name')}</label>
          <input id={field} className="input flex-1" maxLength={80} value={name}
                 onChange={e => setName(e.target.value.toLowerCase())} />
          <button type="button" className="btn-primary" disabled={busy || !capable || name.length < 2}
                  onClick={() => approve.mutate()}>{t('Approve & Send Invite')}</button>
          <button type="button" className="btn-ghost" disabled={busy}
                  onClick={() => dismiss.mutate()}>{t('Dismiss')}</button>
        </div>
      ) : item.state === 'INVITE_SENT' ? (
        <p className="text-xs">{`${t('Invite sent')}: #${item.suggested_channel_name}`}</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-xs">{t('Your Slack plan did not allow the invite.')}</p>
          <button type="button" className="btn-ghost" disabled={busy}
                  onClick={() => dismiss.mutate()}>{t('Dismiss')}</button>
        </div>
      )}
    </li>
  )
}
