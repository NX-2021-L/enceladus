/**
 * ENC-TSK-S98-0B (ENC-PLN-108 W3.2): one wave header row (Main.dc.html, States.dc.html).
 *
 * The toggle is a real <button> with aria-expanded. Its `::after` (plans.css) is stretched over the whole row at z-index 1,
 * and the wave parent's record link sits at z-index 2 (`.pl a.enc-id`), so the row toggles from anywhere EXCEPT the link:
 * following the parent never opens or closes the wave. The link is a sibling of the button, never inside it.
 *
 * ENC-TSK-T53 (DOC-EF1B4457188F P-2, P-5): the wave is a 30 px band (44 px under a coarse pointer), not a box: no border
 * and no status fill, a faint neutral plan tint and a 3 px inset rail. State shows on the window band and in the tally,
 * which is mono text ("5/5", in the done colour once every task is finished): in the right column from 880 px of card
 * width, in the label below that. The tooltip opens on hover and focus; a tap toggles the wave instead.
 *
 * ENC-TSK-V12 (io): a small pie between the tag and the tally shows finished / total (closed or superseded, ENC-TSK-V19). It is hidden from screen readers: the
 * toggle's name already says "5 of 11 closed". It is outside the button, but the button's overlay covers it, so it toggles.
 */
import type { FocusEvent as ReactFocusEvent, PointerEvent as ReactPointerEvent } from 'react'
import { CopyIdButton } from '../components/CopyIdButton'
import { RecordLink } from '../components/RecordLink'
import { usePlanTip } from './PlanTip'
import { pct } from './TimeAxis'
import type { WaveView } from './planView'

/** Share of finished tasks as a pie. The wedge is a circle stroked to its centre, so one dash of a 100-unit path is one percent. A full
 * pie has no dash: the dash would leave a hairline where it starts and ends. */
function WavePie({ finished, total }: { finished: number; total: number }) {
  const share = total > 0 ? (finished / total) * 100 : 0
  return (
    <svg className="pl-pie" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor" data-complete={total > 0 && finished === total ? 'true' : undefined}>
      <circle className="pl-pie__ring" cx="8" cy="8" r="7.25" strokeWidth="1.5" />
      {share > 0 ? <circle className="pl-pie__wedge" cx="8" cy="8" r="3.75" strokeWidth="7.5" pathLength="100" strokeDasharray={share < 100 ? `${share} 100` : undefined} transform="rotate(-90 8 8)" /> : null}
    </svg>
  )
}

export function WaveHeader({ wave, open, bodyId, onToggle }: { wave: WaveView; open: boolean; bodyId: string; onToggle: () => void }) {
  const tip = usePlanTip()
  const key = `wave:${wave.key}`
  const content = { kind: 'wave' as const, wave }
  // An unlabelled wave carries its own task's ID as the tag: that ID gets its copy button and is not written a second time.
  const tagIsId = wave.tag === wave.parentId
  const complete = wave.total > 0 && wave.finished === wave.total ? 'true' : undefined
  const onEnter = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'touch') tip.show(key, content, e.currentTarget, 'hover', e.clientX || null)
  }
  const onLeave = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'touch') tip.hide(key, 'hover')
  }
  const onFocus = (e: ReactFocusEvent<HTMLDivElement>) => tip.show(key, content, e.currentTarget, 'focus')
  const onBlur = (e: ReactFocusEvent<HTMLDivElement>) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node | null)) tip.hide(key, 'focus')
  }
  return (
    <div
      className="pl-row pl-wave"
      data-state={wave.state}
      data-tag-id={tagIsId ? 'true' : undefined}
      aria-describedby={tip.openKey === key ? tip.tipId : undefined}
      onPointerEnter={onEnter}
      onPointerLeave={onLeave}
      onFocus={onFocus}
      onBlur={onBlur}
    >
      <div className="pl-lab">
        <button type="button" className="pl-toggle" aria-expanded={open} aria-controls={bodyId} aria-label={wave.ariaLabel(open)} onClick={onToggle}>
          <svg className="pl-chev" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="m9 18 6-6-6-6" />
          </svg>
          <span className="pl-wtag"><bdi>{wave.tag}</bdi></span>
        </button>
        <WavePie finished={wave.finished} total={wave.total} />
        <span className="pl-tally pl-tally--lab" data-complete={complete}>
          {wave.tallyShort}
        </span>
        {tagIsId ? <CopyIdButton id={wave.tag} /> : wave.parentId ? <RecordLink id={wave.parentId} recordType="task" className="enc-id" /> : null}
        <span className="pl-ttl">{wave.title}</span>
      </div>
      <div className="pl-track">
        {wave.band ? <span className="pl-band" data-open={wave.band.open ? 'true' : undefined} style={{ left: pct(wave.band.leftPct), width: pct(wave.band.widthPct) }} /> : null}
      </div>
      <div className="pl-dur">
        <span className="pl-tally" data-complete={complete}>
          {wave.tallyShort}
        </span>
        <span>{wave.windowText}</span>
      </div>
    </div>
  )
}
