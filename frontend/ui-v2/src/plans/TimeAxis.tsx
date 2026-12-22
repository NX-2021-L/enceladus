/**
 * ENC-TSK-S98-0B (ENC-PLN-108 W3.2): the plan's time axis and the layer behind its rows (grid lines, folded gaps, now).
 * Markup follows the approved canvas (Main.dc.html): `.pl-over` is the decorative layer, `.pl-axis` the header row.
 *
 * ENC-TSK-T53 (DOC-EF1B4457188F P-1): the axis row is sticky at the top of its card. As in the original artifact the
 * labels sit on two lines, days and folded-gap durations on the top line and the clock ticks below, and a label that
 * would overlap the one before it on its line is hidden (`data-thin`) after layout, so the axis never prints "3h2000".
 */
import { useLayoutEffect, useRef, type CSSProperties } from 'react'
import type { AxisView } from './planView'

export const pct = (n: number): string => `${n.toFixed(2)}%`

/** The clearance the original keeps between two labels on one line. */
const LABEL_GAP_PX = 6

/** Hide each label that starts within LABEL_GAP_PX of the previous visible one on its line; the earlier one wins. */
export function thinAxisLabels(track: HTMLElement): void {
  for (const line of ['top', 'clock']) {
    const spans = [...track.querySelectorAll<HTMLElement>(`[data-line="${line}"]`)]
    for (const s of spans) s.removeAttribute('data-thin')
    const placed = spans.map((s) => ({ s, r: s.getBoundingClientRect() })).filter((x) => x.r.width > 0)
    placed.sort((a, b) => a.r.left - b.r.left)
    let right = -Infinity
    for (const { s, r } of placed) {
      if (r.left < right + LABEL_GAP_PX) s.setAttribute('data-thin', 'true')
      else right = r.right
    }
  }
}

export function TimeAxis({ axis }: { axis: AxisView }) {
  const track = useRef<HTMLDivElement | null>(null)

  useLayoutEffect(() => {
    const el = track.current
    if (!el) return
    thinAxisLabels(el)
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => thinAxisLabels(el))
    ro.observe(el)
    return () => ro.disconnect()
  }, [axis])

  return (
    <>
      <div className="pl-over" aria-hidden="true">
        {axis.gridsPct.map((x, i) => (
          <span key={`g${i}`} className="pl-grid" style={{ left: pct(x) }} />
        ))}
        {axis.gaps.map((g, i) => (
          <span key={`f${i}`} className="pl-gap" style={{ left: pct(g.leftPct), width: pct(g.widthPct) }} />
        ))}
        {axis.hasNow ? <span className="pl-now" /> : null}
      </div>
      <div className="pl-row pl-axis">
        <div className="pl-lab">Wave / task</div>
        <div className="pl-track" aria-hidden="true" ref={track}>
          {axis.days.map((d, i) => (
            <span key={`d${i}`} className="pl-day" data-line="top" style={d.leftPct === null ? { right: 0 } : { left: pct(d.leftPct) }}>
              {d.label}
            </span>
          ))}
          {axis.ticks.map((t, i) => {
            const style: CSSProperties = t.fold ? { left: pct(t.leftPct), color: 'var(--text-dim-raised)' } : { left: pct(t.leftPct) }
            return (
              <span key={`t${i}`} className="pl-tick" data-fold={t.fold ? 'true' : undefined} data-line={t.fold ? 'top' : 'clock'} style={style}>
                {t.label}
              </span>
            )
          })}
        </div>
        <div className="pl-dur">
          <span>wait</span>
          <span>work</span>
        </div>
      </div>
    </>
  )
}
