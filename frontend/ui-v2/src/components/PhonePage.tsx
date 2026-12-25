/**
 * ENC-TSK-U94: the parts of a phone page about one thing (a record, an escalation), as drawn on the approved boards E5
 * and E6: one column, a head, a small box of facts, then plain sections. What the boards leave out sits below them in
 * rows that open on a tap. Phones only: the pages choose it with usePhoneShell(), and wide screens never load it into view.
 */
import type { ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'
import { RecordId } from './RecordId'
import { TextWithIds } from './TextWithIds'
import './phonePage.css'

export interface PhoneFact {
  label: string
  value: ReactNode
}

export function PhoneHead({ kind, id, title, children }: { kind: string; id: string; title: string; children?: ReactNode }) {
  return (
    <header className="ev2-pp__head">
      <span className="ev2-pp__idline">
        <span className="ev2-pp__kind">{kind}</span>
        <RecordId id={id} />
      </span>
      <h1 className="ev2-pp__title"><TextWithIds text={title} /></h1>
      <span className="ev2-pp__pills">{children}</span>
    </header>
  )
}

export function PhoneFacts({ facts, boxed = false }: { facts: PhoneFact[]; boxed?: boolean }) {
  if (facts.length === 0) return null
  return (
    <dl className={`ev2-pp__facts${boxed ? ' ev2-pp__box' : ''}`}>
      {facts.map((f) => (
        <div key={f.label}>
          <dt>{f.label}</dt>
          <dd>{f.value}</dd>
        </div>
      ))}
    </dl>
  )
}

export function PhoneSection({ title, boxed = false, children }: { title: string; boxed?: boolean; children: ReactNode }) {
  return (
    <section className={`ev2-pp__section${boxed ? ' ev2-pp__box' : ''}`}>
      <h2 className="ev2-pp__h">{title}</h2>
      {children}
    </section>
  )
}

/** One row of what the boards leave out. Its content exists only while it is open. */
export function PhoneMore({ id, title, open, onToggle, children }: {
  id: string
  title: string
  open: boolean
  onToggle: () => void
  children: ReactNode
}) {
  return (
    <section className="ev2-pp__more" id={`ev2-pp-${id}`}>
      <h2 className="ev2-pp__h">
        <button type="button" className="ev2-pp__morebtn" aria-expanded={open} onClick={onToggle}>
          {title}
          <ChevronDown aria-hidden="true" />
        </button>
      </h2>
      {open ? <div className="ev2-pp__morebody">{children}</div> : null}
    </section>
  )
}
