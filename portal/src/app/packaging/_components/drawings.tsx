'use client'
// Drawings of the plan, as SVG. Board is kraft-coloured in both themes; lines and text
// around it follow the theme through currentColor.
import { forDrawing, type Container, type Dieline, type Dims, type Pallet, type Rect } from '@/lib/packaging'

const KRAFT = '#d3a574', KRAFT_SIDE = '#b98a58', KRAFT_FRONT = '#c6976a', INK = '#5b3d1e', WOOD = '#9a7b55'

export function DielineView({ d, label }: { d: Dieline; label: (mm: number) => string }) {
  const m = Math.max(d.width, d.height) * 0.07
  const fs = Math.max(d.width, d.height) / 42
  const x = [d.tab]
  for (const p of d.panels) x.push(x[x.length - 1] + p)
  const top = d.height - d.depth - d.major
  const names = ['Length', 'Width', 'Length', 'Width']
  return (
    <svg viewBox={`${-m} ${-m} ${d.width + 2 * m} ${d.height + 2 * m}`} className="h-auto w-full text-slate-400" role="img"
         aria-label={`Flat blank ${label(d.width)} by ${label(d.height)}: four panels, glue flap and closing flaps. Solid lines are cut, dashed lines are creased.`}>
      {d.panels.map((p, i) => {
        const f = i % 2 ? d.minor : d.major
        const a = x[i] + (i ? d.slot / 2 : 0), w = x[i + 1] - (i < 3 ? d.slot / 2 : 0) - a
        return (
          <g key={i} fill={KRAFT}>
            <rect x={x[i]} y={top} width={p} height={d.depth} />
            {top > 0 && <rect x={a} y={top - f} width={w} height={f} />}
            <rect x={a} y={top + d.depth} width={w} height={f} />
          </g>
        )
      })}
      <polygon points={[[d.tab, top], [0, top + Math.min(12, d.depth / 4)], [0, top + d.depth - Math.min(12, d.depth / 4)], [d.tab, top + d.depth]].map(p => p.join()).join(' ')} fill={KRAFT} />
      {d.crease.map((s, i) => <line key={`c${i}`} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} stroke={INK} strokeWidth={1.2} strokeDasharray="6 4" vectorEffect="non-scaling-stroke" />)}
      {d.cut.map((s, i) => <line key={i} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} stroke={INK} strokeWidth={1.6} vectorEffect="non-scaling-stroke" />)}
      <g fontSize={fs} textAnchor="middle" fill={INK}>
        {d.panels.map((p, i) => (
          <text key={i} x={x[i] + p / 2} y={top + d.depth / 2}>
            <tspan x={x[i] + p / 2}>{names[i]}</tspan>
            <tspan x={x[i] + p / 2} dy={fs * 1.3}>{label(p)}</tspan>
          </text>
        ))}
      </g>
      <g fontSize={fs} textAnchor="middle" fill="currentColor">
        <text x={d.width / 2} y={d.height + m * 0.65}>{label(d.width)}</text>
        <text transform={`translate(${-m * 0.4} ${d.height / 2}) rotate(-90)`}>{label(d.height)}</text>
      </g>
    </svg>
  )
}

/** Back-to-front order for a viewer in front of the lower right corner. */
function depthOrder(r: Rect[]): Rect[] {
  const left = [...r], out: Rect[] = []
  const behind = (a: Rect, b: Rect) => a.x + a.w <= b.x + 0.01 || a.y + a.h <= b.y + 0.01
  while (left.length) {
    // The next box to draw has nothing left that must be drawn before it.
    let i = left.findIndex(a => left.every(b => a === b || !(behind(b, a) && !behind(a, b))))
    if (i < 0) i = 0
    out.push(...left.splice(i, 1))
  }
  return out
}

export function PalletView({ layer, alternate, layers, box, pallet, label }: {
  layer: Rect[]; alternate: Rect[] | null; layers: number; box: Dims; pallet: Pallet; label: string
}) {
  const C = Math.cos(Math.PI / 6), S = 0.5
  const pt = (x: number, y: number, z: number) => `${((x - y) * C).toFixed(1)},${((x + y) * S - z).toFixed(1)}`
  const cuboid = (r: Rect, z: number, h: number, c: [string, string, string], key: string) => {
    const { x, y } = r, X = x + r.w, Y = y + r.h, Z = z + h
    return (
      <g key={key} stroke={INK} strokeWidth={0.8} strokeLinejoin="round">
        <polygon points={[pt(x, y, Z), pt(X, y, Z), pt(X, Y, Z), pt(x, Y, Z)].join(' ')} fill={c[0]} vectorEffect="non-scaling-stroke" />
        <polygon points={[pt(x, Y, z), pt(X, Y, z), pt(X, Y, Z), pt(x, Y, Z)].join(' ')} fill={c[1]} vectorEffect="non-scaling-stroke" />
        <polygon points={[pt(X, y, z), pt(X, Y, z), pt(X, Y, Z), pt(X, y, Z)].join(' ')} fill={c[2]} vectorEffect="non-scaling-stroke" />
      </g>
    )
  }
  // Very small boxes: one block per layer, and one block for the whole load above 60 layers.
  const tall = layers > 60
  const max = tall ? 0 : Math.min(400, Math.floor(2000 / Math.max(1, layers)))
  const first = depthOrder(forDrawing(layer, max))
  const rows = tall ? 1 : layers, rowH = tall ? layers * box.h : box.h
  const second = alternate && rows > 1 ? depthOrder(forDrawing(alternate, max)) : first
  const H = pallet.h + layers * box.h, pad = 30
  const wood: [string, string, string] = [WOOD, WOOD, '#84673f']
  const deck = pallet.h * 0.2, foot = pallet.h - deck, bw = pallet.w * 0.12
  const vb = [-pallet.w * C - pad, -H - pad, (pallet.l + pallet.w) * C + 2 * pad, (pallet.l + pallet.w) * S + H + 2 * pad]
  return (
    <svg viewBox={vb.join(' ')} className="mx-auto h-auto max-h-[26rem] w-full" role="img" aria-label={label}>
      {[0, 1, 2].map(i => cuboid({ x: 0, y: i * (pallet.w - bw) / 2, w: pallet.l, h: bw }, 0, foot, wood, `f${i}`))}
      {cuboid({ x: 0, y: 0, w: pallet.l, h: pallet.w }, foot, deck, wood, 'deck')}
      {Array.from({ length: rows }, (_, n) => (n % 2 ? second : first)
        .map((r, i) => cuboid(r, pallet.h + n * rowH, rowH, [KRAFT, KRAFT_FRONT, KRAFT_SIDE], `${n}-${i}`)))}
    </svg>
  )
}

export function FloorView({ rects, l, w, label, kind }: { rects: Rect[]; l: number; w: number; label: string; kind: 'pallet' | 'container' }) {
  const m = l * 0.012
  return (
    <svg viewBox={`${-m} ${-m} ${l + 2 * m} ${w + 2 * m}`} className="h-auto w-full text-slate-400" role="img" aria-label={label}>
      <rect width={l} height={w} fill={kind === 'pallet' ? WOOD : 'none'} stroke="currentColor" strokeWidth={2} vectorEffect="non-scaling-stroke" />
      {forDrawing(rects).map((r, i) => (
        <g key={i}>
          <rect x={r.x} y={r.y} width={r.w} height={r.h} fill={KRAFT} stroke={INK} strokeWidth={1} vectorEffect="non-scaling-stroke" />
          {rects.length <= 60 && (
            <text x={r.x + r.w / 2} y={r.y + r.h / 2} dominantBaseline="central" textAnchor="middle" fill={INK} fontSize={Math.min(r.w, r.h) * 0.32}>{i + 1}</text>
          )}
        </g>
      ))}
    </svg>
  )
}

export const floorLabel = (c: Container, n: number) => `${c.name} container from above, doors on the right: ${n} pallets on the floor`
