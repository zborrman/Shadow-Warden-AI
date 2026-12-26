'use client'
// The seller's own text, logo and pictures on one package. Logic: lib/packArt.ts.
import { useId, useRef, useState } from 'react'
import { ArrowUpToLine, Barcode, ChevronDown, Copy, ImagePlus, Shapes, Trash2, Type } from 'lucide-react'
import {
  ART_COUNT, ART_MAX, ART_MIN, FONTS, LINES_MAX, PICTURE_TYPES, TEXT_MAX, dpi, dropped, nextKey, readPicture, sizeFor, touch,
  type Art, type Base, type CodeArt, type Font, type ShapeArt, type TextArt, type Turn,
} from '@/lib/packArt'
import { BAR_MAX, BAR_MIN, CODE_MAX, FULL_MM, barMm, encode, type CodeKind } from '@/lib/packBarcode'
import { isRestricted } from '@/lib/gtin'
import type { Placed } from '@/lib/packMarks'
import { ORNAMENTS, WIDE_MAX, WIDE_MIN, ornament } from '@/lib/packShapes'
import { zoneKey, type Zone } from '@/lib/packStyles'
import { NumField, Pick, Tick, type Units } from './fields'
import { Colour } from './look'

const TURNS: [string, string][] = [['0', 'Upright'], ['90', 'Quarter turn right'], ['180', 'Upside down'], ['270', 'Quarter turn left']]

function Slide({ label, value, onChange, ends }: { label: string; value: number; onChange: (v: number) => void; ends: [string, string] }) {
  const id = useId()
  return (
    <label htmlFor={id} className="block text-xs text-slate-400">{label}
      <input id={id} type="range" min={0} max={100} value={value} onChange={e => onChange(Number(e.target.value))} className="mt-2 block w-full"
             aria-valuetext={value === 50 ? 'middle' : `${value}% from ${ends[0]} to ${ends[1]}`} />
    </label>
  )
}

function CodeFields({ a, onChange, hit }: { a: CodeArt; onChange: (p: Partial<CodeArt>) => void; hit: boolean }) {
  const e = encode(a.code, a.value), bar = barMm(a.mm ?? 0), id = useId()
  return (
    <>
      <Pick label="Kind" value={a.code} onChange={v => onChange({ code: v as CodeKind })} options={[['gtin', 'EAN-13 or UPC-A, for shops'], ['code128', 'Code 128, for an FNSKU or SKU']]} />
      <label className="block text-xs text-slate-400">{a.code === 'gtin' ? 'Number under the barcode' : 'Code'}
        <input className="input mt-1 w-full tabular-nums" inputMode={a.code === 'gtin' ? 'numeric' : undefined} autoComplete="off" maxLength={CODE_MAX} value={a.value}
               aria-invalid={!!a.value && 'error' in e} aria-describedby={id} onChange={x => onChange({ value: x.target.value })} />
      </label>
      <div id={id} className="space-y-1 text-xs" role="status">
        {'error' in e ? <p className={a.value ? 'text-red-400' : 'text-slate-400'}>{e.error}</p> : (
          <>
            <p className="text-slate-400">Thinnest bar {bar.toFixed(2)} mm{a.code === 'gtin' && `, ${Math.round((bar / 0.33) * 100)}% of full size`}. The white field belongs to the barcode.</p>
            {bar < BAR_MIN[a.code] && <p className="text-amber-400">{a.code === 'gtin' ? 'Under 80% of full size, the smallest size GS1 allows in shops.' : 'Bars this thin often fail to scan. Make it larger.'}</p>}
            {a.code === 'gtin' && bar > BAR_MAX + 1e-6 && <p className="text-amber-400">Over 200% of full size, the largest size GS1 allows.</p>}
            {a.code === 'gtin' && isRestricted(e.text) && <p className="text-amber-400">This number is for use inside one shop. Marketplaces do not accept it.</p>}
            {hit && <p className="text-red-400">A mark or another barcode touches this one, so it will not scan. Move one of them.</p>}
          </>
        )}
      </div>
      <p className="text-xs text-slate-400">Only the check digit is tested: use a number that GS1 gave you. Keep the barcode off curves and creases, and scan a printed sample before you order.</p>
    </>
  )
}

const NONE: never[] = []
const NAME: Record<Art['kind'], string> = { text: 'Text', image: 'Picture', barcode: 'Barcode', shape: 'Shape' }

export function ArtFields({ art, onChange, zones, placed, units, side, marks = NONE }: {
  /** Takes a function, because a file is read while the seller goes on editing. */
  art: Art[]; onChange: (f: (a: Art[]) => Art[]) => void; zones: Zone[]; placed: Placed[]; units: Units
  /** New pieces go here. Null is the best side. */
  side: string | null
  /** Marks on the same package, which must not touch a barcode. */
  marks?: Placed[]
}) {
  const file = useRef<HTMLInputElement>(null)
  const [target, setTarget] = useState<number | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  /** The piece whose fields are shown. */
  const [open, setOpen] = useState<number | null>(null)
  const full = art.length >= ART_COUNT

  const add = (make: (base: Base) => Art, key = nextKey()) => { setOpen(key); onChange(list => {
    if (list.length >= ART_COUNT) return list
    const a = make({ key, zone: side, mm: 20, x: 50, y: [50, 92, 8][list.filter(x => x.zone === side).length % 3], turn: 0 })
    // A barcode starts at full size, or as large as its side allows down to 80%.
    return [...list, { ...a, mm: a.kind === 'barcode' ? Math.min(FULL_MM, Math.max(FULL_MM * 0.8, sizeFor(a, zones, 0.95))) : sizeFor(a, zones, 0.5) }]
  }) }
  const patch = (key: number, f: (a: Art) => Art) => onChange(list => list.map(a => (a.key === key ? f(a) : a)))
  const addText = () => add(b => ({ ...b, kind: 'text', text: 'Your brand', font: 'sans', bold: true, italic: false, colour: null }))
  const addCode = () => add(b => ({ ...b, kind: 'barcode', code: 'gtin', value: '' }))
  const addShape = () => add(b => ({ ...b, kind: 'shape', shape: 'star', wide: ornament('star').w, colour: null }))
  const ask = (key: number | null) => { setTarget(key); file.current?.click() }
  async function read(f: File | undefined) {
    if (!f) return
    setError(''); setBusy(true)
    try {
      const picture = await readPicture(f)
      if (target === null) add(b => ({ ...b, kind: 'image', picture }))
      else patch(target, a => (a.kind === 'image' ? { ...a, picture } : a))
    } catch (e) { setError(e instanceof Error ? e.message : 'This file cannot be read.') } finally { setBusy(false) }
  }

  const here = side === null ? art : art.filter(a => { const p = placed.find(x => x.key === a.key); return !p || p.side === side })

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        <button type="button" className="btn-secondary disabled:opacity-50" disabled={full} onClick={addText}><Type width={16} height={16} aria-hidden /> Add text</button>
        <button type="button" className="btn-secondary disabled:opacity-50" disabled={full || busy} onClick={() => ask(null)}><ImagePlus width={16} height={16} aria-hidden /> {busy ? 'Reading the file' : 'Add logo or picture'}</button>
        <button type="button" className="btn-secondary disabled:opacity-50" disabled={full} onClick={addShape}><Shapes width={16} height={16} aria-hidden /> Add shape</button>
        <button type="button" className="btn-secondary disabled:opacity-50" disabled={full} onClick={addCode}><Barcode width={16} height={16} aria-hidden /> Add barcode</button>
        <input ref={file} type="file" className="hidden" aria-label="Logo or picture file" accept={PICTURE_TYPES.join(',')} onChange={e => { void read(e.target.files?.[0]); e.target.value = '' }} />
      </div>
      {error && <p className="text-xs text-red-400" role="alert">{error}</p>}
      {dropped(art, placed) && <p className="text-xs text-red-400" role="status">This package has no side large enough to print on, so nothing here is printed. Make the package larger or remove the print.</p>}

      {here.length < art.length && <p className="text-xs text-slate-400">{here.length} of {art.length} pieces are on this side. Choose “Whole package” to see all of them.</p>}
      {here.length > 0 && (
        <ul className="space-y-2" aria-label="Print on this package">
          {here.map(a => {
            const n = art.indexOf(a), shown = open === a.key
            const spot = placed.find(p => p.key === a.key), name = `${NAME[a.kind]} ${n + 1}`
            const text = (p: Partial<TextArt>) => patch(a.key, x => (x.kind === 'text' ? { ...x, ...p } : x))
            const shape = (p: Partial<ShapeArt>) => patch(a.key, x => (x.kind === 'shape' ? { ...x, ...p } : x))
            const what = a.kind === 'image' ? a.picture.name : a.kind === 'shape' ? ornament(a.shape).name : (a.kind === 'text' ? a.text.replace(/\n/g, ' ') : a.value) || name
            const swatch = a.kind === 'text' || a.kind === 'shape' ? a.colour : null, off = !!spot && !spot.fits
            return (
              <li key={a.key} className="space-y-3 rounded-lg border border-white/[0.06] p-3" role="group" aria-label={name}>
                <div className="flex items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    {/* A data URL made in this tab: next/image has nothing to add. */}
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    {a.kind === 'image' && <img src={a.picture.src} alt="" className="h-10 w-10 shrink-0 rounded bg-slate-300 object-contain" />}
                    {swatch && <span className="h-5 w-5 shrink-0 rounded border border-white/[0.06]" style={{ background: swatch }} aria-hidden />}
                    <button type="button" className="flex min-h-[2.5rem] min-w-0 items-center gap-1 text-left text-sm font-medium text-slate-100" aria-expanded={shown} onClick={() => setOpen(shown ? null : a.key)}>
                      <ChevronDown width={16} height={16} aria-hidden className={`shrink-0 ${shown ? '' : '-rotate-90'}`} />
                      <span className="min-w-0"><span className="block truncate">{what}</span><span className={`block text-xs font-normal ${off ? 'text-red-400' : 'text-slate-400'}`}>{NAME[a.kind]}{spot && `, ${zones[spot.zone].name}`}{off && ', over the edge'}</span></span>
                    </button>
                  </div>
                  <div className="flex shrink-0 gap-1">
                    {shown && <button type="button" className="btn-secondary" aria-label={`Bring ${name} to the front`} title="Bring to the front" onClick={() => onChange(list => [...list.filter(x => x.key !== a.key), ...list.filter(x => x.key === a.key)])}><ArrowUpToLine width={16} height={16} aria-hidden /></button>}
                    <button type="button" className="btn-secondary disabled:opacity-50" disabled={full} aria-label={`Copy ${name}`}
                            onClick={() => { const key = nextKey(); setOpen(key); onChange(list => (list.length >= ART_COUNT ? list : [...list, { ...a, key }])) }}><Copy width={16} height={16} aria-hidden /></button>
                    <button type="button" className="btn-secondary" aria-label={`Remove ${name}`} onClick={() => onChange(list => list.filter(x => x.key !== a.key))}><Trash2 width={16} height={16} aria-hidden /></button>
                  </div>
                </div>
                {shown && <>
                {a.kind === 'barcode' && <CodeFields a={a} onChange={p => patch(a.key, x => (x.kind === 'barcode' ? { ...x, ...p } : x))} hit={!!spot && [...marks, ...placed.filter(p => p.key !== a.key && art.some(o => o.key === p.key && o.kind === 'barcode'))].some(o => touch(spot, o))} />}
                {a.kind === 'shape' && (
                  <>
                    <Pick label="Shape" value={a.shape} options={ORNAMENTS.map(o => [o.id, o.name])} onChange={v => shape({ shape: v, wide: ornament(v).w })} />
                    <Tick label="Own colour" checked={a.colour !== null} onChange={on => shape({ colour: on ? '#b91c1c' : null })} />
                    {a.colour !== null && <Colour label="Shape colour" value={a.colour} onChange={colour => shape({ colour })} />}
                    {ornament(a.shape).stretch && <NumField label="Width" kind="len" units={units} value={a.mm === null ? null : (a.wide * a.mm) / 100}
                      onChange={v => { if (v && a.mm) shape({ wide: (100 * v) / a.mm }) }} min={((a.mm ?? 0) * WIDE_MIN) / 100} max={((a.mm ?? 0) * WIDE_MAX) / 100} />}
                  </>
                )}
                {a.kind === 'text' && (
                  <>
                    <label className="block text-xs text-slate-400">Text, up to {LINES_MAX} lines
                      <textarea className="input mt-1 w-full" rows={2} maxLength={TEXT_MAX} value={a.text}
                                onChange={e => text({ text: e.target.value.split('\n').slice(0, LINES_MAX).join('\n') })} />
                    </label>
                    <Pick label="Typeface" value={a.font} onChange={v => text({ font: v as Font })} options={Object.entries(FONTS).map(([k, f]) => [k, f.name])} />
                    <div className="flex flex-wrap gap-x-5">
                      <Tick label="Bold" checked={a.bold} onChange={bold => text({ bold })} />
                      <Tick label="Italic" checked={a.italic} onChange={italic => text({ italic })} />
                      <Tick label="Own colour" checked={a.colour !== null} onChange={on => text({ colour: on ? '#b91c1c' : null })} />
                    </div>
                    {a.colour !== null && <Colour label="Text colour" value={a.colour} onChange={colour => text({ colour })} />}
                  </>
                )}
                <div className="grid gap-3 sm:grid-cols-2">
                  <Pick label="Side" value={zones.some(z => zoneKey(z) === a.zone) ? a.zone! : ''} onChange={v => patch(a.key, x => ({ ...x, zone: v || null }))}
                        options={[['', 'Best side'], ...zones.map((z): [string, string] => [zoneKey(z), z.name])]} />
                  <NumField label={a.kind === 'text' ? 'Line height' : 'Height'} kind="len" units={units} value={a.mm} onChange={mm => patch(a.key, x => ({ ...x, mm }))} min={ART_MIN} max={ART_MAX} />
                  <Slide label="Left to right" value={a.x} onChange={x => patch(a.key, v => ({ ...v, x }))} ends={['left', 'right']} />
                  <Slide label="Top to bottom" value={a.y} onChange={y => patch(a.key, v => ({ ...v, y }))} ends={['top', 'bottom']} />
                </div>
                <Pick label="Turn" value={String(a.turn)} onChange={v => patch(a.key, x => ({ ...x, turn: Number(v) as Turn }))} options={TURNS} />
                <div className="flex flex-wrap gap-2">
                  {a.kind === 'barcode'
                    ? <button type="button" className="btn-secondary" onClick={() => patch(a.key, x => ({ ...x, mm: FULL_MM }))}>Full size, 100%</button>
                    : <button type="button" className="btn-secondary" onClick={() => patch(a.key, x => ({ ...x, mm: sizeFor(x, zones, 1), x: 50, y: 50 }))}>Fill the side</button>}
                  <button type="button" className="btn-secondary" onClick={() => patch(a.key, x => ({ ...x, x: 50, y: 50 }))}>Centre</button>
                  {a.kind === 'image' && <button type="button" className="btn-secondary disabled:opacity-50" disabled={busy} onClick={() => ask(a.key)}>Replace the file</button>}
                </div>
                {spot && !spot.fits && <p className="text-xs text-red-400" role="status">Runs over an edge or a hole of this side. Make it smaller, move it or pick another side.</p>}
                {a.kind === 'image' && dpi(a) > 0 && dpi(a) < 200 && <p className="text-xs text-amber-400" role="status">About {Math.round(dpi(a))} dots per inch at this size, so it may print blurred. Printers usually ask for 300.</p>}
                </>}
              </li>
            )
          })}
        </ul>
      )}
      <p className="text-xs text-slate-400">PNG, JPG, WebP or SVG up to 10 MB. Files stay in this browser tab and are gone when you close it. Use only logos and pictures you have the right to print, and send the printer the original logo file.</p>
    </div>
  )
}
