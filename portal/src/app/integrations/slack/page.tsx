'use client'
// Slack Connect: connect the seller's own workspace, choose which events go to
// which channel, and invite a consenting B2B buyer into a shared channel.
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { TopBar } from '@/components/layout/TopBar'
import { Panel, PanelActions, Row, Switch } from '@/components/ui/settings'
import { SLACK_PENDING_KEY, SLACK_STATUS_KEY, slackApi, slackError, type SlackChannel, type SlackRoute, type SlackStatus } from '@/lib/slackApi'
import { storeApi, type Store } from '@/lib/storeApi'
import { PendingApprovals } from './PendingApprovals'
import { useUi } from '@/lib/ui-i18n'

const TOGGLES: [keyof SlackRoute, string, string][] = [
  ['notify_quote_requests', 'Quote requests', 'A shopping agent asked for a price on your own products.'],
  ['notify_cart_handoffs', 'Signed cart handoffs', 'An agent was sent to a connected client site.'],
  ['notify_conversions', 'Confirmed conversions', 'The amount is what the client’s page reported.'],
  ['notify_site_quarantine', 'Site quarantine alerts', 'A connected site was taken out of the feeds.'],
  ['notify_doc_stale_180d', '180-day document expiry', 'Sent when you open the Documents tab and a supplier invoice is older.'],
  ['notify_quota_80pct', '80% quota warnings', 'Sent when you open Plan & Usage and a meter is at 80% or more.'],
]

const blank = (storeId: string | null): SlackRoute => ({
  store_id: storeId, sales_channel_id: '', sales_channel_name: '', ops_alerts_channel_id: '',
  ops_alerts_channel_name: '', notify_quote_requests: true, notify_cart_handoffs: true, notify_conversions: true,
  notify_site_quarantine: true, notify_doc_stale_180d: true, notify_quota_80pct: true,
  allow_buyer_slack_connect_opt_in: false,
})

export default function SlackPage() {
  const { t } = useUi()
  const status = useQuery({ queryKey: SLACK_STATUS_KEY, queryFn: slackApi.status })
  return (
    <>
      <TopBar title="Slack Connect" />
      <main className="mx-auto max-w-3xl space-y-5 p-6">
        {status.isLoading && <p role="status" className="text-sm text-slate-400">{t('Loading…')}</p>}
        {status.isError && <p role="alert" className="text-sm text-red-300">{slackError(status.error)}</p>}
        {status.data && <Workspace data={status.data} />}
        {status.data?.workspace?.status === 'CONNECTED' && <Connected data={status.data} />}
      </main>
    </>
  )
}

function Workspace({ data }: { data: SlackStatus }) {
  const { t } = useUi()
  const qc = useQueryClient()
  const ws = data.workspace
  const connect = useMutation({
    mutationFn: slackApi.start,
    onSuccess: d => window.location.assign(d.authorize_url),
    onError: e => toast.error(slackError(e)),
  })
  const disconnect = useMutation({
    mutationFn: slackApi.disconnect,
    onSuccess: () => { qc.invalidateQueries({ queryKey: SLACK_STATUS_KEY }); toast.success(t('Slack disconnected')) },
    onError: e => toast.error(slackError(e)),
  })
  const live = ws?.status === 'CONNECTED'
  return (
    <Panel title={t('Workspace connection')}>
      <Row label={ws ? ws.team_name : t('No workspace connected')}
           help={live ? ws.granted_scopes.join(', ')
             : ws ? t('Slack access was revoked. Connect the workspace again.')
               : t('Store alerts go to your own Slack workspace. Messages carry counts and amounts, never buyer chats or documents.')}>
        <div className="flex flex-wrap gap-2">
          {!live && (
            <button type="button" className="btn-primary" disabled={!data.oauth_configured_on_server || connect.isPending}
                    onClick={() => connect.mutate()}>{t('Connect Slack Workspace')}</button>
          )}
          {ws && (
            <button type="button" className="btn-ghost" disabled={disconnect.isPending}
                    onClick={() => { if (window.confirm(t('Disconnect Slack and delete the channel routing?'))) disconnect.mutate() }}>
              {t('Disconnect')}
            </button>
          )}
        </div>
      </Row>
      {!data.oauth_configured_on_server && (
        <p className="px-5 py-3 text-xs text-slate-400">{t('Slack is not set up on this server yet. An administrator needs to add the Slack app credentials.')}</p>
      )}
    </Panel>
  )
}

function Connected({ data }: { data: SlackStatus }) {
  const { t } = useUi()
  const stores = useQuery({ queryKey: ['m2m-stores'], queryFn: storeApi.listStores })
  const channels = useQuery({ queryKey: ['slack-channels'], queryFn: slackApi.channels, retry: false })
  const [storeId, setStoreId] = useState('')
  useEffect(() => { setStoreId(new URLSearchParams(window.location.search).get('store') ?? '') }, [])
  const saved = data.routes.find(r => (r.store_id ?? '') === storeId)
  const fallback = data.routes.find(r => !r.store_id)
  const list = stores.data ?? []
  return (
    <>
      {channels.isError && <p role="alert" className="text-sm text-red-300">{slackError(channels.error)}</p>}
      <PendingApprovals capable={!!data.workspace?.slack_connect_capable} />
      <Routing key={storeId} stores={list} storeId={storeId} setStoreId={setStoreId}
               initial={saved ?? { ...(fallback ?? blank(null)), store_id: storeId || null }}
               inherited={!!storeId && !saved} channels={channels.data ?? []}
               capable={!!data.workspace?.slack_connect_capable} />
      <DealRooms stores={list} invites={data.invites} />
    </>
  )
}

function Routing({ stores, storeId, setStoreId, initial, inherited, channels, capable }: {
  stores: Store[]; storeId: string; setStoreId: (id: string) => void
  initial: SlackRoute; inherited: boolean; channels: SlackChannel[]; capable: boolean
}) {
  const { t } = useUi()
  const qc = useQueryClient()
  // Until the first edit the form follows the server, so a status refresh is not shadowed.
  const [draft, setDraft] = useState<SlackRoute | null>(null)
  const route = draft ?? initial
  const setRoute = (change: (r: SlackRoute) => SlackRoute) => setDraft(d => change(d ?? initial))
  const save = useMutation({
    mutationFn: (sent: SlackRoute) => slackApi.saveRouting(sent),
    onSuccess: async (_saved, sent) => {
      toast.success(t('Saved'))
      await qc.invalidateQueries({ queryKey: SLACK_STATUS_KEY })
      setDraft(d => (d === sent ? null : d))  // edits made while saving are kept
    },
    onError: e => toast.error(slackError(e)),
  })
  const test = useMutation({
    mutationFn: slackApi.test,
    onSuccess: () => toast.success(t('Test message sent')),
    onError: e => toast.error(slackError(e)),
  })

  const refresh = useMutation({
    mutationFn: slackApi.refreshPlan,
    onSuccess: () => toast.success(t('Slack plan checked')),
    onError: e => toast.error(slackError(e)),
    onSettled: () => Promise.all([
      qc.invalidateQueries({ queryKey: SLACK_STATUS_KEY }), qc.invalidateQueries({ queryKey: SLACK_PENDING_KEY }),
    ]),
  })

  const picker = (kind: 'sales' | 'ops_alerts', label: string) => {
    const id = route[`${kind}_channel_id`]
    return (
      <Row label={t(label)} htmlFor={`slack-${kind}`}>
        <div className="flex gap-2">
          <select id={`slack-${kind}`} className="input flex-1" value={id}
                  onChange={e => {
                    const name = channels.find(c => c.id === e.target.value)?.name ?? ''
                    setRoute(r => ({ ...r, [`${kind}_channel_id`]: e.target.value, [`${kind}_channel_name`]: name }))
                  }}>
            <option value="">{t('Do not send')}</option>
            {id && !channels.some(c => c.id === id) && <option value={id}>#{route[`${kind}_channel_name`] || id}</option>}
            {channels.map(c => <option key={c.id} value={c.id} disabled={!c.is_member && c.id !== id}>#{c.name}{c.is_member ? '' : ` (${t('invite the app first')})`}</option>)}
          </select>
          <button type="button" className="btn-ghost" disabled={!id || test.isPending} onClick={() => test.mutate(id)}>
            {t('Send test ping')}
          </button>
        </div>
      </Row>
    )
  }

  return (
    <form onSubmit={e => { e.preventDefault(); save.mutate(route) }}>
      <Panel title={t('Event & channel routing')}>
        <Row label={t('Applies to')} htmlFor="slack-scope"
             help={inherited ? t('This store uses the organization default until you save its own routing.') : undefined}>
          <select id="slack-scope" className="input" value={storeId} onChange={e => setStoreId(e.target.value)}>
            <option value="">{t('Organization Default')}</option>
            {stores.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </Row>
        {picker('sales', 'Sales & Quote Escalations Channel')}
        {picker('ops_alerts', 'Security & Ops Alerts Channel')}
        {TOGGLES.map(([key, label, help]) => (
          <Row key={key} label={t(label)} help={t(help)}>
            <Switch label={t(label)} checked={route[key] as boolean} onChange={v => setRoute(r => ({ ...r, [key]: v }))} />
          </Row>
        ))}
        <Row label={t('Show B2B Slack Connect opt-in on storefront Order Request form')}
             help={capable ? t('Buyers can ask for a shared channel. Nothing is sent until you approve it.') : undefined}>
          <div className="flex flex-wrap items-center gap-2">
            {!capable && (
              <>
                <span className="rounded-full border border-amber-400/40 px-2 py-0.5 text-xs text-amber-300">
                  {t('Requires Slack Pro, Business+, or Enterprise')}
                </span>
                <button type="button" className="btn-ghost" disabled={refresh.isPending}
                        onClick={() => refresh.mutate()}>{t('Check plan again')}</button>
              </>
            )}
            <Switch label={t('Show B2B Slack Connect opt-in on storefront Order Request form')}
                    disabled={!capable} checked={capable && route.allow_buyer_slack_connect_opt_in}
                    onChange={v => setRoute(r => ({ ...r, allow_buyer_slack_connect_opt_in: v }))} />
          </div>
        </Row>
        <PanelActions>
          <button type="submit" className="btn-primary" disabled={save.isPending}>{t('Save')}</button>
        </PanelActions>
      </Panel>
    </form>
  )
}

function DealRooms({ stores, invites }: { stores: Store[]; invites: SlackStatus['invites'] }) {
  const { t } = useUi()
  const qc = useQueryClient()
  const [storeId, setStoreId] = useState('')
  const [email, setEmail] = useState('')
  const [topic, setTopic] = useState('')
  const [limited, setLimited] = useState(true)
  const [consent, setConsent] = useState(false)
  const store = storeId || stores[0]?.id || ''
  const invite = useMutation({
    mutationFn: (sent: { partner_email: string }) => slackApi.invite({
      store_id: store, partner_email: sent.partner_email, channel_topic_slug: topic,
      external_limited: limited, partner_opt_in_confirmed: consent,
    }),
    onSuccess: (d, sent) => {
      // Only clear what was sent: the next buyer may already be typed in.
      setEmail(now => {
        if (now.trim() !== sent.partner_email) return now
        setConsent(false)
        return ''
      })
      toast.success(`${t('Invite sent')}: #${d.channel_name}`)
    },
    onError: e => toast.error(slackError(e)),
    onSettled: () => qc.invalidateQueries({ queryKey: SLACK_STATUS_KEY }),
  })
  return (
    <form onSubmit={e => { e.preventDefault(); invite.mutate({ partner_email: email.trim() }) }}>
      <Panel title={t('B2B Slack Connect deal rooms')}>
        <p className="px-5 py-3 text-xs text-slate-400">
          {t('Shared external channels need a paid Slack plan (Pro, Business+ or Enterprise+). Slack sends the invitation; we keep only a hash of the address.')}
        </p>
        <Row label={t('Store')} htmlFor="deal-store">
          <select id="deal-store" className="input" value={store} onChange={e => setStoreId(e.target.value)}>
            {stores.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </Row>
        <Row label={t('Buyer email')} htmlFor="deal-email">
          <input id="deal-email" type="email" required maxLength={254} className="input" value={email}
                 onChange={e => { setEmail(e.target.value); setConsent(false) }} />
        </Row>
        <Row label={t('Topic')} htmlFor="deal-topic" help={t('Lowercase letters, digits and dashes.')}>
          <input id="deal-topic" required pattern="[a-z0-9][a-z0-9\-]{1,40}" className="input" value={topic}
                 onChange={e => setTopic(e.target.value.toLowerCase())} />
        </Row>
        <Row label={t('External limited guest permissions')}>
          <Switch label={t('External limited guest permissions')} checked={limited} onChange={setLimited} />
        </Row>
        <label className="flex items-start gap-2 px-5 py-3 text-sm text-slate-200">
          <input type="checkbox" required className="mt-1" checked={consent} onChange={e => setConsent(e.target.checked)} />
          {t('The recipient has requested or consented to join a shared Slack Connect channel')}
        </label>
        <PanelActions>
          <button type="submit" className="btn-primary" disabled={!store || !consent || invite.isPending}>
            {t('Create & Send Slack Connect Invite')}
          </button>
        </PanelActions>
        {invites.length > 0 && (
          <div className="overflow-x-auto px-5 py-3">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400">
                <tr><th className="py-1 font-medium">{t('Channel')}</th><th className="font-medium">{t('Status')}</th>
                  <th className="font-medium">{t('Guest access')}</th><th className="font-medium">{t('Date')}</th></tr>
              </thead>
              <tbody className="text-slate-200">
                {invites.map((i, n) => (
                  <tr key={n}><td className="py-1">#{i.channel_name}</td><td>{t(i.status === 'sent' ? 'Sent' : 'Failed')}</td>
                    <td>{t(i.external_limited ? 'Limited' : 'Full')}</td><td>{i.created_at.slice(0, 10)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </form>
  )
}
