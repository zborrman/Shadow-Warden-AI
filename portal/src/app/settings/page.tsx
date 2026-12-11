'use client'
// Settings: a section list on the left, one panel of labelled rows on the right.
// Every control here is backed by a working endpoint or by this device's own
// storage; nothing is shown that does not do something.
import { useEffect, useState } from 'react'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { CreditCard, Database, ExternalLink, Key, Lock, User } from 'lucide-react'
import { Panel, Row } from '@/components/ui/settings'
import { api } from '@/lib/api'
import { TopBar } from '@/components/layout/TopBar'
import { fmt, useUi } from '@/lib/ui-i18n'
import { DataPrivacy } from './_components/DataPrivacy'
import { Profile } from './_components/Profile'
import { Security } from './_components/Security'

type SectionId = 'profile' | 'security' | 'data-privacy' | 'billing'
type NavItem = { id: SectionId; label: string; icon: React.ElementType } | { href: string; label: string; icon: React.ElementType }

const NAV: { group: string; items: NavItem[] }[] = [
  { group: 'Account', items: [
    { id: 'profile',      label: 'Profile & Preferences', icon: User },
    { id: 'security',     label: 'Security & Sessions',   icon: Lock },
    { id: 'data-privacy', label: 'Data & Privacy',        icon: Database },
  ] },
  { group: 'Organization', items: [
    { id: 'billing',     label: 'Plan & Usage', icon: CreditCard },
    { href: '/api-keys/', label: 'API Keys',    icon: Key },
  ] },
]
const SECTION_IDS: SectionId[] = ['profile', 'security', 'data-privacy', 'billing']
// Addresses people may have saved before the sections were renamed.
const OLD_IDS: Record<string, SectionId> = { details: 'profile', close: 'data-privacy' }

// ── Plan & Usage ─────────────────────────────────────────────────────────────

function PlanUsage() {
  const { t, lang } = useUi()
  const billing = useQuery({
    queryKey: ['billing'],
    queryFn: () => api.get<{ plan?: string; requests_used?: number; requests_quota?: number }>('/billing').then(r => r.data),
  })
  const used = billing.data?.requests_used ?? 0
  const quota = billing.data?.requests_quota ?? 0
  const pct = quota > 0 ? Math.min(100, Math.round((used / quota) * 100)) : 0
  return (
    <Panel title={t('Subscription')}>
      <Row label={t('Plan')}>
        <span className="badge badge-active">{billing.data?.plan ?? '—'}</span>
      </Row>
      <Row label={t('API requests this month')} help={quota > 0 ? fmt(t('{n}% of the monthly allowance'), { n: pct }) : undefined}>
        <div className="space-y-2">
          <p className="text-sm text-slate-100">{used.toLocaleString(lang)}{quota > 0 && ` / ${quota.toLocaleString(lang)}`}</p>
          {quota > 0 && (
            <div className="h-2 overflow-hidden rounded-full bg-white/[0.06]" role="progressbar"
                 aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={t('Monthly allowance used')}>
              <div className={clsx('h-full rounded-full', pct > 80 ? 'bg-amber-500' : 'bg-brand-400')} style={{ width: `${pct}%` }} />
            </div>
          )}
        </div>
      </Row>
      <Row label={t('Plans and prices')}>
        <a href="https://www.shadow-warden-ai.com/price" target="_blank" rel="noreferrer"
           className="inline-flex items-center gap-1.5 text-sm text-brand-400 hover:underline">
          {t('Compare plans')} <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </Row>
    </Panel>
  )
}

// ── Page ─────────────────────────────────────────────────────────────────────

export default function SettingsPage() {
  const [section, setSection] = useState<SectionId>('profile')
  const { t } = useUi()
  useEffect(() => {
    const read = () => {
      const raw = window.location.hash.slice(1)
      const h = OLD_IDS[raw] ?? (raw as SectionId)
      if (SECTION_IDS.includes(h)) setSection(h)
    }
    read()
    window.addEventListener('hashchange', read)
    return () => window.removeEventListener('hashchange', read)
  }, [])
  const title = NAV.flatMap(g => g.items).find(i => 'id' in i && i.id === section)?.label ?? 'Settings'

  return (
    <>
      <TopBar title="Settings" />
      <div className="flex flex-1 flex-col gap-6 p-6 md:flex-row">
        <nav aria-label={t('Settings sections')} className="shrink-0 md:w-52">
          {NAV.map(g => (
            <div key={g.group} className="mb-4">
              <p className="mb-1 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">{t(g.group)}</p>
              <ul className="space-y-0.5">
                {g.items.map(item => {
                  const Icon = item.icon
                  const cls = 'flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors'
                  return (
                    <li key={item.label}>
                      {'id' in item ? (
                        <a href={`#${item.id}`} aria-current={section === item.id ? 'page' : undefined}
                           className={clsx(cls, section === item.id
                             ? 'bg-brand-400/10 font-medium text-slate-100'
                             : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200')}>
                          <Icon className="h-4 w-4" aria-hidden /> {t(item.label)}
                        </a>
                      ) : (
                        <Link href={item.href} className={clsx(cls, 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200')}>
                          <Icon className="h-4 w-4" aria-hidden /> {t(item.label)}
                        </Link>
                      )}
                    </li>
                  )
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="min-w-0 max-w-3xl flex-1 space-y-5">
          <h1 className="text-lg font-semibold text-slate-100">{t(title)}</h1>
          {section === 'profile' && <Profile />}
          {section === 'security' && <Security />}
          {section === 'data-privacy' && <DataPrivacy />}
          {section === 'billing' && <PlanUsage />}
        </div>
      </div>
    </>
  )
}
