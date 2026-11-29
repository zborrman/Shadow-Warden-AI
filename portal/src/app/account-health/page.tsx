'use client'
import { TopBar } from '@/components/layout/TopBar'
import { AccountHealthTab } from '../store/manage/_components/AccountHealthTab'

// The account-health calculator has its own menu entry: it needs no store, and a
// seller who sells only on Amazon never opens the Store Builder. Same component as
// the Store Builder tab; arithmetic in the browser, nothing sent anywhere.
export default function AccountHealthPage() {
  return (
    <>
      <TopBar title="Account Health" />
      <div className="p-6 max-w-4xl">
        <AccountHealthTab />
      </div>
    </>
  )
}
