import type { ReactNode } from 'react'
import { RecordId } from './RecordId'
import { StatusPill } from './StatusPill'
import { MarkdownContent } from './MarkdownContent'
import { usePhoneShell } from '../shell/phoneShell'

/**
 * Shared card chrome for every primitive renderer. Void-emergent surface,
 * teal-alpha border, 8px radius (var(--radius-lg)), design-system type. Primitive
 * components fill `header` accessory, `title`, and `children` body.
 */
export function PrimitiveCard({
  recordId,
  kindLabel,
  title,
  status,
  recordType,
  children,
}: {
  recordId: string
  kindLabel: string
  title: string
  status?: string
  priority?: string
  recordType?: string
  children: ReactNode
}) {
  return (
    <article
      style={{
        background: 'var(--surface)',
        borderWidth: 1,
        borderStyle: 'solid',
        borderColor: 'var(--border)',
        borderRadius: 'var(--radius-lg)',
        padding: 'var(--space-8)',
        boxShadow: 'var(--shadow-md)',
        maxWidth: '68ch',
      }}
    >
      <header
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-3)',
          marginBottom: 'var(--space-4)',
          flexWrap: 'wrap',
        }}
      >
        <span
          style={{
            fontFamily: 'var(--font-heading)',
            fontSize: 'var(--text-xs)',
            fontWeight: 'var(--fw-bold)',
            textTransform: 'uppercase',
            letterSpacing: '0.09em',
            color: 'var(--accent)',
          }}
        >
          {kindLabel}
        </span>
        <RecordId id={recordId} />
        {status ? <StatusPill status={status} kind={recordType} /> : null}
      </header>

      <h3
        style={{
          fontFamily: 'var(--font-heading)',
          fontWeight: 'var(--fw-medium)',
          fontSize: 'var(--text-2xl)',
          lineHeight: 'var(--lh-snug)',
          color: 'var(--text-display)',
          margin: '0 0 var(--space-5)',
        }}
      >
        {title}
      </h3>

      {children}
    </article>
  )
}

/** Label/value metadata row using dust labels + starlight values. */
export function MetaRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: '10rem 1fr',
        gap: 'var(--space-4)',
        padding: 'var(--space-2) 0',
        borderTopWidth: 1,
        borderTopStyle: 'solid',
        borderTopColor: 'var(--divider)',
      }}
    >
      <span
        style={{
          fontFamily: 'var(--font-body)',
          fontSize: 'var(--text-xs)',
          fontWeight: 'var(--fw-medium)',
          textTransform: 'uppercase',
          letterSpacing: 'var(--tracking-label)',
          color: 'var(--text-dim)',
        }}
      >
        {label}
      </span>
      <span style={{ color: 'var(--text)', fontSize: 'var(--text-sm)' }}>{children}</span>
    </div>
  )
}

/** Labeled body-section heading (ENC-TSK-M33 / DOC-B6B52E3BB9BB §7 -- USER
 *  STORY / DESCRIPTION / EVIDENCE are distinct labeled sections in v3, not
 *  unlabeled prose). Dust, uppercase, mono-spaced label above the block. */
export function SectionHeading({ children }: { children: ReactNode }) {
  // Board E5: on phones a section starts with a plain heading, drawn by phonePage.css.
  const phone = usePhoneShell()
  if (phone) return <h2 className="ev2-pp__h">{children}</h2>
  return (
    <h4
      style={{
        fontFamily: 'var(--font-heading)',
        fontSize: 'var(--text-xs)',
        fontWeight: 'var(--fw-bold)',
        textTransform: 'uppercase',
        letterSpacing: 'var(--tracking-label)',
        color: 'var(--text-dim)',
        margin: '0 0 var(--space-2)',
      }}
    >
      {children}
    </h4>
  )
}

/** Body prose -- record description/observation text, rendered through the
 *  shared MarkdownContent component (ENC-TSK-M32) rather than a raw <p>, so
 *  descriptions get real markdown, inline ENC-*\/DOC-* ID auto-linking, and
 *  long-token wrapping. `projectId` resolves bare tracker-ID mentions found
 *  inline to a same-project detail route. */
export function Prose({ children, projectId }: { children: ReactNode; projectId?: string }) {
  const text = typeof children === 'string' ? children : ''
  return <MarkdownContent text={text} projectId={projectId} />
}

/** A record's description under its heading. On phones a record without one shows no empty heading (ENC-TSK-U97). */
export function DescriptionSection({ text, projectId }: { text?: string | null; projectId?: string }) {
  const phone = usePhoneShell()
  if (phone && !text?.trim()) return null
  return (
    <>
      <SectionHeading>Description</SectionHeading>
      <Prose projectId={projectId}>{text}</Prose>
    </>
  )
}

/** Mono metric value — tabular numerics, teal (Law 2 — fracture as detail). */
export function Metric({ children }: { children: ReactNode }) {
  return (
    <span
      style={{
        fontFamily: 'var(--font-mono)',
        fontVariantNumeric: 'tabular-nums',
        color: 'var(--accent)',
      }}
    >
      {children}
    </span>
  )
}
