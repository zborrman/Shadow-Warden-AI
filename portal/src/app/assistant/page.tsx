'use client'
import { TopBar } from '@/components/layout/TopBar'
import { DailyPulse } from '@/components/productivity/DailyPulse'
import { AssistantTab } from '../store/manage/_components/AssistantTab'

// A menu entry of its own: it needs no store, and a seller who sells only on
// Amazon never opens the Store Builder. The conversation is kept only in the page.
export default function AssistantPage() {
  return (
    <>
      <TopBar title="Ask the Assistant" />
      <div className="p-6 max-w-4xl">
        <DailyPulse />
        <AssistantTab />
      </div>
    </>
  )
}
