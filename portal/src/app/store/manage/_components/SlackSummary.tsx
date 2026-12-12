'use client'
// Which Slack channels this store's alerts go to, with a link to change them.
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { Panel, Row } from '@/components/ui/settings'
import { SLACK_STATUS_KEY, slackApi } from '@/lib/slackApi'
import { useUi } from '@/lib/ui-i18n'

export function SlackSummary({ storeId }: { storeId: string }) {
  const { t } = useUi()
  const { data } = useQuery({ queryKey: SLACK_STATUS_KEY, queryFn: slackApi.status, retry: false })
  if (!data) return null
  const route = data.routes.find(r => r.store_id === storeId) ?? data.routes.find(r => !r.store_id)
  const connected = data.workspace?.status === 'CONNECTED'
  const channels = [route?.sales_channel_name, route?.ops_alerts_channel_name].filter(Boolean).map(n => `#${n}`)
  return (
    <Panel title={t('Slack Connect routing')}>
      <Row label={connected ? data.workspace!.team_name : t('No workspace connected')}
           help={connected ? (channels.join(', ') || t('No channels chosen yet.')) : undefined}>
        <Link href={`/integrations/slack/?store=${encodeURIComponent(storeId)}`} className="btn-ghost inline-block">
          {t('Manage Slack routing')}
        </Link>
      </Row>
    </Panel>
  )
}
