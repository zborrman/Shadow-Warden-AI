import { AppShell } from '@/components/layout/AppShell'

export default function SlackLayout({ children }: { children: React.ReactNode }) {
  return <AppShell>{children}</AppShell>
}
