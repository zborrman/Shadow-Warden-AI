'use client'
// Slack sends the seller back here. The code and state are read once, removed
// from the address bar, and exchanged under the signed-in session.
import { useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { useQueryClient } from '@tanstack/react-query'
import { TopBar } from '@/components/layout/TopBar'
import { SLACK_STATUS_KEY, slackApi, slackError } from '@/lib/slackApi'
import { useUi } from '@/lib/ui-i18n'

export default function SlackCallbackPage() {
  const { t } = useUi()
  const router = useRouter()
  const qc = useQueryClient()
  const sent = useRef(false) // the state is single-use: one exchange, even under StrictMode
  const [error, setError] = useState('')

  useEffect(() => {
    if (sent.current) return
    sent.current = true
    const params = new URLSearchParams(window.location.search)
    const code = params.get('code')
    const state = params.get('state')
    window.history.replaceState(null, '', window.location.pathname)
    if (!code || !state) {
      setError(params.get('error') === 'access_denied' ? 'You cancelled the Slack connection.' : 'Slack did not send a sign-in code.')
      return
    }
    slackApi.exchange(code, state)
      .then(() => { qc.invalidateQueries({ queryKey: SLACK_STATUS_KEY }); router.replace('/integrations/slack/') })
      .catch(e => setError(slackError(e)))
  }, [qc, router])

  return (
    <>
      <TopBar title="Slack Connect" />
      <main className="mx-auto max-w-2xl space-y-4 p-6">
        {error
          ? <p role="alert" className="text-sm text-red-300">{t(error)}</p>
          : <p role="status" className="text-sm text-slate-400">{t('Connecting your Slack workspace…')}</p>}
        <Link href="/integrations/slack/" className="btn-ghost inline-block">{t('Back to Slack Connect')}</Link>
      </main>
    </>
  )
}
