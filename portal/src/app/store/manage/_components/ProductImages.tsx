'use client'
import { fmt, useUi } from '@/lib/ui-i18n'
import { useEffect, useRef, useState } from 'react'
import type { ChangeEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { ImagePlus, Loader2, Package, X } from 'lucide-react'
import { Button } from '@/components/ui'
import { MAX_IMAGE_BYTES, errorMessage, storeApi, type ProductImage, type Store, type StoreProduct } from '@/lib/storeApi'

const ACCEPT = 'image/jpeg,image/png,image/webp'

/** A product photo, fetched with the session token (an <img src> cannot carry it). */
export function Thumb({ image, size = 40 }: { image?: ProductImage; size?: number }) {
  const [src, setSrc] = useState<string | null>(null)
  useEffect(() => {
    if (!image) return
    let url: string | null = null
    let live = true
    storeApi.imageBlobUrl(image).then(u => { url = u; if (live) setSrc(u) }).catch(() => {})
    return () => { live = false; if (url) URL.revokeObjectURL(url) }
  }, [image])
  return (
    <span className="flex shrink-0 items-center justify-center overflow-hidden rounded-lg bg-dark-700 text-slate-600"
          style={{ width: size, height: size }}>
      {src ? <img src={src} alt="" className="h-full w-full object-cover" /> : <Package className="h-4 w-4" />}
    </span>
  )
}

export function ImagesPanel({ store, product, onChanged }: { store: Store; product: StoreProduct; onChanged?: () => void }) {
  const { t } = useUi()
  const qc = useQueryClient()
  const input = useRef<HTMLInputElement>(null)
  const refresh = () => { qc.invalidateQueries({ queryKey: ['m2m-products', store.id] }); onChanged?.() }

  const upload = useMutation({
    mutationFn: (file: File) => storeApi.uploadImage(product.id, file),
    onSuccess: () => { refresh(); toast.success(t('Photo added')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({
    mutationFn: storeApi.deleteImage,
    onSuccess: () => { refresh(); toast.success(t('Photo removed')) },
    onError: e => toast.error(errorMessage(e)),
  })

  const onPick = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (!ACCEPT.split(',').includes(file.type)) { toast.error(t('A photo is JPEG, PNG or WebP')); return }
    if (file.size > MAX_IMAGE_BYTES) { toast.error(t('A photo is at most 2 MB')); return }
    upload.mutate(file)
  }

  return (
    <section className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6">
      <div className="flex items-center justify-between">
        <h4 className="text-xs font-semibold text-slate-400">{fmt(t('Photos ({n}/8)'), { n: product.images.length })}</h4>
        <input ref={input} type="file" accept={ACCEPT} className="hidden" onChange={onPick} />
        <Button type="button" variant="secondary" size="sm" disabled={upload.isPending || product.images.length >= 8}
                onClick={() => input.current?.click()}>
          {upload.isPending ? <Loader2 className="animate-spin" /> : <ImagePlus />} {t('Add photo')}
        </Button>
      </div>
      <p className="text-xs text-slate-500">{t('JPEG, PNG or WebP, up to 2 MB. Location and camera data are removed on upload.')}</p>
      {product.images.length > 0 && (
        <ul className="flex flex-wrap gap-3">
          {product.images.map(img => (
            <li key={img.id} className="relative">
              <Thumb image={img} size={96} />
              <button
                type="button"
                aria-label={t('Remove photo')}
                disabled={remove.isPending}
                onClick={() => remove.mutate(img.id)}
                className="absolute -right-2 -top-2 flex h-6 w-6 items-center justify-center rounded-full border border-white/10 bg-dark-700 text-slate-300 hover:text-red-400 transition-colors"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
