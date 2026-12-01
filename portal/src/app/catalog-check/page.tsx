'use client'
import { TopBar } from '@/components/layout/TopBar'
import { CatalogCheckTab } from '../store/manage/_components/CatalogCheckTab'

// A menu entry of its own: it needs no store, and a seller who sells only on
// Amazon never opens the Store Builder. The listings file is parsed in the browser; only titles and descriptions are sent to the text check.
export default function CatalogCheckPage() {
  return (
    <>
      <TopBar title="Catalog Check" />
      <div className="p-6 max-w-4xl">
        <CatalogCheckTab />
      </div>
    </>
  )
}
