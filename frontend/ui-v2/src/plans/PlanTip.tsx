/**
 * ENC-TSK-T53 (DOC-EF1B4457188F P-8): the Plans page tooltip, the hosted equivalent of the original artifact's `.pw-tip`.
 *
 * One positioned popover per page. A task row opens it on hover, on focus (its record link) and on tap; a wave row on
 * hover and focus only, because a tap on a wave toggles it. It closes when the pointer leaves, when focus leaves,
 * on Escape, on a tap outside the row and the tip, and on scroll (it is placed in viewport coordinates, so a scroll would
 * leave it behind).
 *
 * Task fields: ID, status, title, created, first checkout, closed, last update (ENC-TSK-T60), wait, work, checkouts and
 * arc, every stamp in Pacific (ruling D-19). Last update, checkouts and arc are drawn only when the row carries them;
 * last update sits after Closed on a closed task and after First checkout on an open one.
 */
import { createContext, useContext, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { StatusPill } from '../components/StatusPill'
import type { TaskView, WaveView } from './planView'

export type TipContent = { kind: 'task'; task: TaskView } | { kind: 'wave'; wave: WaveView }

/** How the tip was opened: a tap pins it until an outside tap, Escape or scroll. */
export type TipVia = 'hover' | 'focus' | 'tap'

export interface PlanTipApi {
  show: (key: string, content: TipContent, anchor: HTMLElement, via: TipVia, clientX?: number | null) => void
  hide: (key: string, via: TipVia) => void
  /** The key of the row the tip is open for, so that row can point aria-describedby at it. */
  openKey: string | null
  tipId: string
}

const NOOP: PlanTipApi = { show: () => {}, hide: () => {}, openKey: null, tipId: '' }

const PlanTipContext = createContext<PlanTipApi>(NOOP)

export const usePlanTip = (): PlanTipApi => useContext(PlanTipContext)

interface TipState {
  key: string
  content: TipContent
  anchor: HTMLElement
  via: TipVia
  clientX: number | null
}

/** The gap between the row and the tip, and the margin the tip keeps from the viewport edges (the original's 4 and 6). */
const GAP = 4
const EDGE = 6
const POINTER_OFFSET = 14

function Line({ label, value }: { label: string; value: string }) {
  return (
    <div className="pl-tip__line">
      <span>{label}</span>
      <span>{value}</span>
    </div>
  )
}

function TaskTipBody({ task }: { task: TaskView }) {
  const t = task.tipData
  return (
    <>
      <div className="pl-tip__head">
        <span className="pl-tip__id">{task.id}</span>
        <StatusPill status={task.status ?? 'unknown'} kind="task" />
      </div>
      {task.title && task.title !== task.id ? <div className="pl-tip__title">{task.title}</div> : null}
      <Line label="Created" value={t.created || 'unknown'} />
      <Line label="First checkout" value={t.firstCheckout || 'not yet'} />
      {/* ENC-TSK-T60: Last update follows First checkout on an open task and Closed or Superseded on a finished one. */}
      {t.lastUpdate && !t.closed && !task.superseded ? <Line label="Last update" value={t.lastUpdate} /> : null}
      {task.superseded ? <Line label="Superseded" value={t.superseded || 'time not recorded'} /> : <Line label="Closed" value={t.closed || 'not yet'} />}
      {t.lastUpdate && (t.closed || task.superseded) ? <Line label="Last update" value={t.lastUpdate} /> : null}
      {t.wait ? <Line label="Wait" value={t.wait} /> : null}
      {t.work ? <Line label="Work" value={t.work} /> : null}
      {t.checkouts ? <Line label="Checkouts" value={t.checkouts} /> : null}
      {t.arc ? <Line label="Arc" value={t.arc} /> : null}
    </>
  )
}

function WaveTipBody({ wave }: { wave: WaveView }) {
  return (
    <>
      <div className="pl-tip__head">
        <span className="pl-tip__tag">{wave.tag}</span>
        {wave.parentId ? <span className="pl-tip__id">{wave.parentId}</span> : null}
      </div>
      {wave.title ? <div className="pl-tip__title">{wave.title}</div> : null}
      <Line label="Tasks closed" value={wave.tally} />
      {wave.superseded > 0 ? <Line label="Tasks superseded" value={String(wave.superseded)} /> : null}
      {wave.windowText ? <Line label="Wave window" value={wave.windowText} /> : null}
    </>
  )
}

export function PlanTipProvider({ children }: { children: ReactNode }) {
  const [tip, setTip] = useState<TipState | null>(null)
  const box = useRef<HTMLDivElement | null>(null)
  const tipId = `pl-tip-${useId().replace(/[^A-Za-z0-9_-]/g, '')}`

  const api: PlanTipApi = {
    show: (key, content, anchor, via, clientX = null) =>
      setTip((cur) => {
        // A hover or focus never downgrades a tap on the same row: the pin holds until it is dismissed.
        if (cur && cur.key === key && cur.via === 'tap' && via !== 'tap') return cur
        return { key, content, anchor, via, clientX }
      }),
    hide: (key, via) =>
      setTip((cur) => {
        if (!cur || cur.key !== key) return cur
        if (cur.via === 'tap' && via !== 'tap') return cur
        return null
      }),
    openKey: tip?.key ?? null,
    tipId,
  }

  // Place it against the row in viewport coordinates: below the row, or above it when there is no room below; at the
  // pointer when it came from one, otherwise at the start of the track.
  useLayoutEffect(() => {
    const el = box.current
    if (!tip || !el) return
    const row = tip.anchor.getBoundingClientRect()
    const track = tip.anchor.querySelector('.pl-track')?.getBoundingClientRect() ?? row
    const vw = document.documentElement.clientWidth || window.innerWidth
    const vh = window.innerHeight
    const tw = el.offsetWidth || 240
    const th = el.offsetHeight || 0
    const want = tip.clientX !== null ? tip.clientX + POINTER_OFFSET : track.left
    const left = Math.max(EDGE, Math.min(want, vw - tw - EDGE))
    const below = row.bottom + GAP
    const top = below + th > vh - EDGE ? Math.max(EDGE, row.top - th - GAP) : below
    el.style.left = `${Math.round(left)}px`
    el.style.top = `${Math.round(top)}px`
  }, [tip])

  // Dismissal: Escape, a tap outside the row and the tip, and any scroll.
  useEffect(() => {
    if (!tip) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setTip(null)
    }
    const onDown = (e: Event) => {
      const target = e.target as Node | null
      if (target && (tip.anchor.contains(target) || box.current?.contains(target))) return
      setTip(null)
    }
    const onScroll = () => setTip(null)
    document.addEventListener('keydown', onKey)
    document.addEventListener('pointerdown', onDown, true)
    window.addEventListener('scroll', onScroll, true)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('pointerdown', onDown, true)
      window.removeEventListener('scroll', onScroll, true)
    }
  }, [tip])

  return (
    <PlanTipContext.Provider value={api}>
      {children}
      {tip ? (
        <div ref={box} className="pl-tip" id={tipId} role="tooltip" data-via={tip.via}>
          {tip.content.kind === 'task' ? <TaskTipBody task={tip.content.task} /> : <WaveTipBody wave={tip.content.wave} />}
        </div>
      ) : null}
    </PlanTipContext.Provider>
  )
}
