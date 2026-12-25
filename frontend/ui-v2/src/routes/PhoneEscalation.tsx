/**
 * ENC-TSK-U94: one escalation on a phone, as drawn on board E6. Deny and Approve are in the bubble (BubbleDecision);
 * the exact call, the diff and the evidence open below what the board shows.
 */
import { useState, type ReactNode } from 'react'
import { Alert } from '../design-system'
import { PhoneFacts, PhoneHead, PhoneMore, PhoneSection } from '../components/PhonePage'
import { UrgencyBadge } from '../components/Pill'
import { StatusPill } from '../components/StatusPill'
import { TextWithIds } from '../components/TextWithIds'
import { phoneTime } from '../utils/phoneTime'
import { EscalationTarget } from './EscalationTarget'
import { askedOf, effectsOf, payloadOf } from './escalationPlain'
import type { EscalationRow } from './escalationRows'

export function PhoneEscalation({ row, candidateId, onCandidate, disabled, children }: {
  row: EscalationRow
  candidateId: string | undefined
  onCandidate: (id: string) => void
  disabled: boolean
  /** The card's full data. */
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const { card } = row
  const reason = card.justification ?? card.why?.summary
  const effects = effectsOf(card)
  const payload = payloadOf(card)
  return (
    <div className="ev2-pp" data-testid="escalation-focus">
      <PhoneHead kind="Escalation" id={row.id} title={row.title}>
        {row.bucket === 'pending' ? <StatusPill status="pending" kind="gate" /> : <StatusPill status={row.status} kind="escalation" />}
        <UrgencyBadge value={row.risk} title="Gate risk" />
      </PhoneHead>
      {row.filedAgainst?.changed && (
        <Alert type="info" header="The record changed after this was filed">You can still approve or deny.</Alert>
      )}
      <PhoneSection title="What is asked"><p className="ev2-pp__text"><TextWithIds text={askedOf(card)} /></p></PhoneSection>
      {effects.length > 0 && (
        <PhoneSection title="What will happen" boxed>
          <ol className="ev2-pp__steps">
            {effects.map((line, i) => <li key={i}><span><TextWithIds text={line} /></span></li>)}
          </ol>
        </PhoneSection>
      )}
      {card.candidates && row.bucket === 'pending' && (
        <PhoneSection title="Choose one">
          <fieldset className="ev2-esc__choices" disabled={disabled}>
            {card.candidates.map((c) => (
              <label key={c.id} className="ev2-esc__candidate">
                <input type="radio" name={`phone-candidate-${row.key}`} value={c.id} checked={candidateId === c.id} onChange={() => onCandidate(c.id)} />{' '}
                {c.label}{c.rule ? ` (${c.rule})` : ''}
              </label>
            ))}
          </fieldset>
        </PhoneSection>
      )}
      {reason && <PhoneSection title="Reason"><p className="ev2-pp__text"><TextWithIds text={reason} /></p></PhoneSection>}
      {card.decision?.note && <PhoneSection title="Your note"><p className="ev2-pp__text"><TextWithIds text={card.decision.note} /></p></PhoneSection>}
      <PhoneFacts
        facts={[
          { label: 'Asked by', value: <TextWithIds text={row.requestedBy} links /> },
          { label: 'About', value: <EscalationTarget row={row} /> },
          { label: 'Project', value: row.projectId },
          row.bucket === 'pending'
            ? { label: 'Runs out', value: phoneTime(row.expiresAt) || 'Never' }
            : { label: 'Decided', value: phoneTime(card.decision?.decidedAt) || row.status },
        ]}
      />
      <div className="ev2-pp__mores">
        <PhoneMore id="request" title="Exact request" open={open} onToggle={() => setOpen(!open)}>
          {Object.keys(payload).length > 0 && <pre className="ev2-esc__payload"><TextWithIds text={JSON.stringify(payload, null, 2)} /></pre>}
          {children}
        </PhoneMore>
      </div>
    </div>
  )
}
