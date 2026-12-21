'use client'
import { useUi } from '@/lib/ui-i18n'
import { useCallback, useState } from 'react'
import { Activity, CreditCard, ArrowLeft, Bot, FileText, FolderTree, Globe, Inbox, Package, Radio, Settings2, TrendingUp, Truck, Users } from 'lucide-react'
import type { Store } from '@/lib/storeApi'
import { SectionNav } from '@/components/ui/settings'
import { ProductsTab } from './ProductsTab'
import { CategoriesTab } from './CategoriesTab'
import { ShippingTab } from './ShippingTab'
import { SettingsTab } from './SettingsTab'
import { DocumentsTab } from './DocumentsTab'
import { OrdersTab } from './OrdersTab'
import { CustomersTab } from './CustomersTab'
import { AiFeedsTab } from './AiFeedsTab'
import { SalesAgentTab } from './SalesAgentTab'
import { LiveTab } from './LiveTab'
import { ConnectedSitesTab } from './ConnectedSitesTab'
import { PaymentsTab } from './PaymentsTab'
import { ShopProductivityView } from '@/components/productivity/ShopProductivityView'

export type TabId = 'productivity' | 'products' | 'sites' | 'feeds' | 'agent' | 'live' | 'categories' | 'orders' | 'customers' | 'payments' | 'shipping' | 'documents' | 'settings'

const GROUPS: { group: string; items: { id: TabId; label: string; icon: React.ElementType }[] }[] = [
  { group: 'Catalog', items: [
    { id: 'products',   label: 'Products',   icon: Package },
    { id: 'categories', label: 'Categories', icon: FolderTree },
    { id: 'sites', label: 'Connected sites', icon: Globe },
    { id: 'feeds', label: 'AI Feeds', icon: Radio },
    { id: 'agent', label: 'Sales Agent', icon: Bot },
  ] },
  { group: 'Sales', items: [
    { id: 'live',      label: 'Live',      icon: Activity },
    { id: 'productivity', label: 'Productivity', icon: TrendingUp },
    { id: 'orders',    label: 'Orders',    icon: Inbox },
    { id: 'customers', label: 'Customers', icon: Users },
    { id: 'payments', label: 'Payments & Checkout', icon: CreditCard },
  ] },
  { group: 'Store', items: [
    { id: 'shipping', label: 'Shipping & 3PL', icon: Truck },
    { id: 'documents', label: 'Documents', icon: FileText },
    { id: 'settings', label: 'Settings', icon: Settings2 },
  ] },
]

export function StoreEditor({ store, onBack, initialTab = 'products', initialProduct = '' }: {
  store: Store; onBack: () => void; initialTab?: TabId; initialProduct?: string
}) {
  const [tab, setTab] = useState<TabId>(initialTab)
  const [openProduct, setOpenProduct] = useState(initialProduct)  // a product a link asked to open, once
  const [openProfile, setOpenProfile] = useState('')               // a product whose AI profile a link asked to open
  const clearOpen = useCallback(() => { setOpenProduct(''); setOpenProfile('') }, [])
  const { t } = useUi()
  const title = GROUPS.flatMap(g => g.items).find(i => i.id === tab)?.label

  return (
    <div className="mx-auto w-full max-w-6xl space-y-5 p-4 sm:p-6">
      <div className="flex flex-wrap items-center gap-3">
        <button
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-sm text-slate-400 transition-colors hover:text-slate-200"
        >
          <ArrowLeft className="h-4 w-4" /> {t('All stores')}
        </button>
        <span className="font-mono text-xs text-slate-500">/s/{store.slug}</span>
        {!store.active && (
          <span className="rounded-md border border-amber-400/30 bg-amber-400/10 px-2 py-0.5 text-xs text-amber-300">
            {t('Hidden from buyers')}
          </span>
        )}
      </div>

      <div className="flex flex-col gap-6 md:flex-row">
        <SectionNav label="Store sections" groups={GROUPS} current={tab} onSelect={setTab} />
        <div className="min-w-0 flex-1 space-y-4">
          <h2 className="text-lg font-semibold text-slate-100">{title && t(title)}</h2>
          {tab === 'products'   && <ProductsTab store={store} openProductId={openProduct} openProfileId={openProfile} onOpened={clearOpen} />}
          {tab === 'productivity' && <ShopProductivityView lockedStoreId={store.id} onOpenStore={(_, target, product) => { setOpenProfile(''); setOpenProduct(product ?? ''); setTab(target) }} />}
          {tab === 'orders'     && <OrdersTab store={store} />}
          {tab === 'customers'  && <CustomersTab store={store} />}
          {tab === 'payments'   && <PaymentsTab store={store} />}
          {tab === 'categories' && <CategoriesTab store={store} />}
          {tab === 'sites'      && <ConnectedSitesTab store={store} />}
          {tab === 'feeds'      && <AiFeedsTab store={store} onOpen={(target, product) => { setOpenProduct(''); setOpenProfile(product ?? ''); setTab(target) }} />}
          {tab === 'agent'      && <SalesAgentTab store={store} onOpenTab={setTab} />}
          {tab === 'live'       && <LiveTab store={store} />}
          {tab === 'shipping'   && <ShippingTab store={store} />}
          {tab === 'documents'  && <DocumentsTab store={store} />}
          {tab === 'settings'   && <SettingsTab store={store} onDeleted={onBack} />}
        </div>
      </div>
    </div>
  )
}
