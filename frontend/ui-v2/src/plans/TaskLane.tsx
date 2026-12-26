/**
 * ENC-TSK-S98-0B (ENC-PLN-108 W3.2): one task lane. Marks, in this order as the canvas draws them: wait line, work bar,
 * creation ring, close dot (Main.dc.html, States.dc.html).
 *
 * ENC-TSK-T53 (DOC-EF1B4457188F P-3, P-5, P-8): a 26 px row with no border and no padding; hover and focus are its only
 * highlight. ENC-TSK-T55 (io) brings the status colours back to the work bar only: active blue, pr amber, coding-updates
 * caution, closed green; anything else is the muted foreground. The row itself stays unfilled. The native title attribute is replaced by the page tooltip (PlanTip), which opens on
 * hover, on focus of the record link, and on tap.
 */
import type { PointerEvent as ReactPointerEvent, MouseEvent as ReactMouseEvent, FocusEvent as ReactFocusEvent } from 'react'
import { RecordLink } from '../components/RecordLink'
import { StatusPill } from '../components/StatusPill'
import { usePlanTip } from './PlanTip'
import { pct } from './TimeAxis'
import type { TaskView } from './planView'

export function TaskLane({ task }: { task: TaskView }) {
  const tip = usePlanTip()
  const key = `task:${task.id}`
  const content = { kind: 'task' as const, task }
  const onEnter = (e: ReactPointerEvent<HTMLDivElement>) => tip.show(key, content, e.currentTarget, 'hover', e.clientX || null)
  // A touch lifts with a pointerleave right after the tap that opened the tip; only a mouse or pen leaving closes it.
  const onLeave = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'touch') tip.hide(key, 'hover')
  }
  const onFocus = (e: ReactFocusEvent<HTMLDivElement>) => tip.show(key, content, e.currentTarget, 'focus')
  const onBlur = (e: ReactFocusEvent<HTMLDivElement>) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) tip.hide(key, 'focus')
  }
  // A tap on the row, but not on its record link, pins the tip (phones have no hover).
  const onClick = (e: ReactMouseEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest('a, button')) return
    tip.show(key, content, e.currentTarget, 'tap', e.clientX || null)
  }
  return (
    <div
      className="pl-row pl-task"
      data-flip-key={task.id}
      aria-describedby={tip.openKey === key ? tip.tipId : undefined}
      onPointerEnter={onEnter}
      onPointerLeave={onLeave}
      onFocus={onFocus}
      onBlur={onBlur}
      onClick={onClick}
    >
      <div className="pl-lab">
        <RecordLink id={task.id} recordType="task" className="enc-id" />
        <span className="pl-ttl">{task.superseded ? `Superseded: ${task.title}` : task.title}</span>
        {task.showStatusPill && task.status ? <StatusPill status={task.status} kind="task" /> : null}
      </div>
      <div className="pl-track">
        {task.wait ? <span className="pl-wait" data-open={task.wait.open ? 'true' : undefined} style={{ left: pct(task.wait.leftPct), width: pct(task.wait.widthPct) }} /> : null}
        {task.work ? (
          <span className="pl-work" data-role={task.work.role} data-open={task.work.open ? 'true' : undefined} style={{ left: pct(task.work.leftPct), width: pct(task.work.widthPct) }} />
        ) : null}
        {task.createdPct !== null ? <span className="pl-c" style={{ left: pct(task.createdPct) }} /> : null}
        {task.closedPct !== null ? <span className="pl-z" data-superseded={task.superseded ? 'true' : undefined} style={{ left: pct(task.closedPct) }} /> : null}
      </div>
      <div className="pl-dur">
        <span>{task.waitText}</span>
        <span>{task.workText}</span>
      </div>
    </div>
  )
}
