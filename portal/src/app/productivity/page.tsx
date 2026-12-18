'use client'
import { useRouter } from 'next/navigation'
import { TopBar } from '@/components/layout/TopBar'
import { ShopProductivityView } from '@/components/productivity/ShopProductivityView'

export default function ProductivityPage() {
  const router = useRouter()
  return (
    <>
      <TopBar title="Shop Productivity" />
      <div className="mx-auto w-full max-w-6xl p-4 sm:p-6">
        <ShopProductivityView onOpenStore={(store, tab, product) => router.push(`/store/manage/?store=${encodeURIComponent(store)}&tab=${tab}${product ? `&product=${encodeURIComponent(product)}` : ''}`)} />
      </div>
    </>
  )
}
