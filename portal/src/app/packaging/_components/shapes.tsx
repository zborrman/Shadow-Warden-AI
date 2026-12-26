// One drawing for the screen in two ways: SVG for the blank, canvas for the folded preview.
import { FONTS, fontCss } from '@/lib/packArt'
import type { Shape } from '@/lib/packMarks'
import type { Pt } from '@/lib/packStyles'

export const path = (pts: Pt[], closed: boolean) => pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(2)} ${y.toFixed(2)}`).join('') + (closed ? 'Z' : '')

export function Drawing({ shapes }: { shapes: Shape[] }) {
  return (
    <>
      {shapes.map((s, i) => s.k === 'image' ? <image key={i} href={s.src} width={s.w} height={s.h} preserveAspectRatio="none" />
        : s.k === 'text' ? <text key={i} x={s.x} y={s.y} fontSize={s.size} fontWeight={s.bold === false ? 400 : 600} fontStyle={s.italic ? 'italic' : undefined} style={{ fontFamily: FONTS[s.font ?? 'sans'].css }} textAnchor="middle" fill={s.colour ?? 'currentColor'}>{s.text}</text>
          : s.k === 'fill' ? <path key={i} d={path(s.pts, true)} fill={s.colour ?? 'currentColor'} />
            : <path key={i} d={path(s.pts, !!s.closed)} fill="none" stroke={s.colour ?? 'currentColor'} strokeWidth={s.w} />)}
    </>
  )
}

export function drawShapes(pen: CanvasRenderingContext2D, shapes: Shape[], ink: string) {
  pen.textAlign = 'center'
  for (const s of shapes) {
    pen.fillStyle = pen.strokeStyle = ink
    if (s.k === 'image') { if (s.el) pen.drawImage(s.el, 0, 0, s.w, s.h); continue }
    if (s.k === 'text') { pen.font = fontCss(s); pen.fillStyle = s.colour ?? ink; pen.fillText(s.text, s.x, s.y); continue }
    pen.beginPath()
    s.pts.forEach(([a, b], i) => (i ? pen.lineTo(a, b) : pen.moveTo(a, b)))
    if (s.k === 'fill') { pen.fillStyle = s.colour ?? ink; pen.fill() }
    else { if (s.closed) pen.closePath(); pen.strokeStyle = s.colour ?? ink; pen.lineWidth = s.w; pen.stroke() }
  }
}
