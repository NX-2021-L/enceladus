import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Check, Copy, Ellipsis } from 'lucide-react'
import { RecordId } from './RecordId'
import { StatusPill } from './StatusPill'
import { statusRole } from '../status/statusRole'
import { Button, Modal } from '../design-system'
import { Tabs } from './StripTabs'
import { RecordMetadataPanel } from './RecordMetadataPanel'
import type {
  AcceptanceCriterion,
  HistoryEntry,
  IssueEvidence,
  RecordType,
  TypedRelationshipEdge,
} from '../types/records'
import { TypedRelationshipSection } from './TypedRelationshipSection'
import { RecordLink } from './RecordLink'
import { TextWithIds } from './TextWithIds'
import { getEnceladusCorpusStore } from '../search/corpusSource'
import { MarkdownContent } from './MarkdownContent'
import { useRecordMutation } from '../hooks/useRecordMutation'
import { computePrimaryActions, type TransitionAction } from '../utils/transitionArcs'
import { usePhoneShell, usePhoneShellStore, type DetailSlots } from '../shell/phoneShell'
import { PhoneFacts, PhoneHead, PhoneMore, PhoneSection, type PhoneFact } from './PhonePage'
import { entryTime, phoneTime } from '../utils/phoneTime'
import './recordDetailHub.css'

/**
 * ENC-TSK-P59 — lets Overview content (e.g. PlanPrimitive's OBJECTIVES /
 * ATTACHED DOCS counters) jump the enclosing hub to another tab instead of
 * rendering link-styled-but-inert numbers. Null outside a hub.
 */
const RecordHubTabJumpContext = createContext<((tabId: string) => void) | null>(null)

export function useRecordHubTabJump(): ((tabId: string) => void) | null {
  return useContext(RecordHubTabJumpContext)
}

export interface HubVital {
  label: string
  value: ReactNode
}

/**
 * Drives the state-aware primary action + Note button (ENC-TSK-M33 AC-2/3).
 * Every field here comes straight off the tracker record -- callers (the
 * Task/Issue/Feature/Plan primitives) supply it alongside their own
 * type-specific `vitals`/`overview`/tab content; RecordDetailHub owns the
 * actual mutation wiring so it lives in exactly one place.
 */
export interface RecordMutationContext {
  projectId: string
  recordType: 'task' | 'issue' | 'feature' | 'plan'
  recordId: string
  status: string
  transitionType?: string | null
  checkedOut: boolean
  syncVersion?: number
  /** ENC-TSK-R82-0E -- raw record; when present an "Edit metadata" tab (schema_form) is offered. */
  metadata?: Record<string, unknown>
}

export interface HubAction {
  label: string
  href?: string
  onClick?: () => void
}

/**
 * RecordDetailHub -- the mobile-first Record Details organism (ENC-TSK-M23 /
 * FND-03, cutover-blocking). Mobile base: a focused head (kind + ID + title
 * + StatusPill + a key-value vitals grid) above the fold, a sticky bottom
 * action bar in the thumb zone, and Overview/Neighbors/Worklog/Evidence
 * behind a segmented `Tabs` control (design-system-2) so non-Overview
 * content is only constructed once its tab is opened. Desktop (>= 60rem, 960px)
 * projects the same segments into a two-column hub: head+actions become a
 * sticky sidebar, tab content sits alongside it.
 *
 * ENC-TSK-M33 (v3 action parity, HARD cutover gate) lifted the read-only
 * restriction noted in the prior revision of this comment
 * (DOC-6EFD5DB32CD8): Copy ID remains built in, and this component now also
 * owns the state-aware primary transition button (Check In / advance /
 * revert / Submit + Close) and the Note button, both executing through the
 * SAME governed `useRecordMutation` write path the rest of the PWA uses
 * (tracker PATCH -> ENC-ISS-092 user_initiated bypass for forward task
 * writes, transition_evidence.revert_reason for backward writes on any
 * type) -- never a new write surface. Callers still pass `actions` for
 * simple link-only controls (GitHub link) and `chips` for the DOC-B6B52E3BB9BB
 * §7 chip row.
 */
export function RecordDetailHub({
  recordId,
  kindLabel,
  title,
  status,
  recordType,
  chips,
  tags,
  vitals = [],
  overview,
  details,
  timeline,
  content,
  history,
  neighbors,
  worklog,
  evidence,
  actions = [],
  mutation,
  initialTabId,
}: {
  recordId: string
  kindLabel: string
  title: string
  status?: string
  priority?: string
  recordType?: string
  /** Extra chips (severity/category/active-session/checkout/component)
   *  rendered after the built-in StatusPill -- see components/ChipRow.tsx. */
  chips?: ReactNode
  /** Component tags: after the chips on wide screens, under Details on phones. */
  tags?: ReactNode
  vitals?: HubVital[]
  overview: ReactNode
  /** The rest of the Overview tab; on phones it opens as Details (ENC-TSK-U94, board E5). */
  details?: ReactNode
  /** A plan's waves over time. Phones only: wide screens have them on the Plans page. */
  timeline?: ReactNode
  /** Optional "Content" tab (Docs.dc.html) — full document body, rendered
   *  between Overview and Neighbors. ENC-TSK-M34. */
  content?: ReactNode
  /** Optional "History" tab (ENC-TSK-P81) — document event history / rewind
   *  / diff, rendered between Content and Neighbors. DocumentPrimitive-only. */
  history?: ReactNode
  neighbors?: ReactNode
  worklog?: ReactNode
  evidence?: ReactNode
  actions?: HubAction[]
  /** ENC-TSK-M33 -- when present, renders the state-aware primary
   *  transition button(s) + the Note button, wired to real governed writes. */
  mutation?: RecordMutationContext
  /** ENC-TSK-P92 -- which tab is active on first render (default 'overview').
   *  DocumentPrimitive passes 'content' when the URL carries a section deep
   *  link (a `#block_id`/slug hash), so the Content tab -- and the anchored
   *  section inside it -- is already in the DOM for the browser's/our own
   *  scroll-to-hash to find. */
  initialTabId?: string
}) {
  const [copied, setCopied] = useState(false)
  const phoneSlots = usePhoneShellStore((s) => s.detailSlots)
  const inBubble = usePhoneShellStore((s) => s.actionsInBubble)
  const phone = usePhoneShell()
  const [openMore, setOpenMore] = useState<ReadonlySet<string>>(new Set())
  const [activeTabId, setActiveTabId] = useState(initialTabId ?? 'overview')
  const [noteOpen, setNoteOpen] = useState(false)
  const [noteText, setNoteText] = useState('')
  const [transition, setTransition] = useState<TransitionAction | null>(null)
  const [transitionNote, setTransitionNote] = useState('')
  const [actionError, setActionError] = useState<string | null>(null)
  const [actionSuccess, setActionSuccess] = useState<string | null>(null)

  const recordMutation = useRecordMutation()

  const copyId = () => {
    navigator.clipboard
      ?.writeText(recordId)
      .then(() => {
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      })
      .catch(() => {
        // Clipboard API unavailable/denied -- the ID is always visible in
        // the head for manual copy, so this is a silent no-op.
      })
  }

  const primaryActions = mutation
    ? computePrimaryActions({
        recordType: mutation.recordType,
        status: mutation.status,
        transitionType: mutation.transitionType,
        checkedOut: mutation.checkedOut,
      })
    : []

  function flashSuccess(message: string) {
    setActionSuccess(message)
    setTimeout(() => setActionSuccess(null), 3000)
  }

  function runCheckIn() {
    if (!mutation) return
    setActionError(null)
    recordMutation.mutate(
      {
        projectId: mutation.projectId,
        recordType: mutation.recordType,
        recordId: mutation.recordId,
        action: 'release',
      },
      {
        onSuccess: () => flashSuccess('Checked in.'),
        onError: (err) => setActionError(err.message || 'Check-in failed.'),
      },
    )
  }

  function openTransition(action: TransitionAction) {
    setTransitionNote('')
    setActionError(null)
    setTransition(action)
  }

  function submitTransition(closeImmediately: boolean) {
    if (!mutation || !transition?.targetStatus) return
    if (!transitionNote.trim()) return
    const targetStatus = closeImmediately ? 'closed' : transition.targetStatus
    const transitionEvidence =
      transition.kind === 'revert'
        ? { revert_reason: transitionNote }
        : { user_initiated: true, user_note: transitionNote }

    // Two-step submit (mirrors the legacy PWA's LifecycleActions.tsx): first
    // land the note as an immediate worklog entry, then apply the status
    // write with the evidence stamped for audit.
    recordMutation.mutate(
      {
        projectId: mutation.projectId,
        recordType: mutation.recordType,
        recordId: mutation.recordId,
        action: 'worklog',
        note: transitionNote,
        syncVersion: mutation.syncVersion,
      },
      {
        onSuccess: () => {
          recordMutation.mutate(
            {
              projectId: mutation.projectId,
              recordType: mutation.recordType,
              recordId: mutation.recordId,
              action: 'set_field',
              field: 'status',
              value: targetStatus,
              transitionEvidence,
              syncVersion: mutation.syncVersion,
            },
            {
              onSuccess: () => {
                setTransition(null)
                setTransitionNote('')
                flashSuccess(`Status changed to ${targetStatus}.`)
              },
              onError: (err) => setActionError(err.message || 'Status change failed.'),
            },
          )
        },
        onError: (err) => setActionError(err.message || 'Note submission failed.'),
      },
    )
  }

  function submitNoteOnly() {
    if (!mutation || !noteText.trim()) return
    setActionError(null)
    recordMutation.mutate(
      {
        projectId: mutation.projectId,
        recordType: mutation.recordType,
        recordId: mutation.recordId,
        action: 'worklog',
        note: noteText,
        syncVersion: mutation.syncVersion,
      },
      {
        onSuccess: () => {
          setNoteOpen(false)
          setNoteText('')
          flashSuccess('Note added to worklog.')
        },
        onError: (err) => setActionError(err.message || 'Note failed.'),
      },
    )
  }

  const tabs = [
    { id: 'overview', label: 'Overview', content: <>{overview}{details}</> },
    ...(content !== undefined ? [{ id: 'content', label: 'Content', content }] : []),
    ...(history ? [{ id: 'history', label: 'History', content: history }] : []),
    ...(neighbors ? [{ id: 'neighbors', label: 'Neighbors', content: neighbors }] : []),
    ...(worklog ? [{ id: 'worklog', label: 'Worklog', content: worklog }] : []),
    ...(evidence ? [{ id: 'evidence', label: 'Evidence', content: evidence }] : []),
    ...(mutation?.metadata
      ? [
          {
            id: 'metadata',
            label: 'Edit metadata',
            content: (
              <RecordMetadataPanel
                projectId={mutation.projectId}
                recordType={mutation.recordType}
                recordId={mutation.recordId}
                record={mutation.metadata}
                syncVersion={mutation.syncVersion}
              />
            ),
          },
        ]
      : []),
  ]

  function renderActionButtons() {
    return (
      <ActionButtons
        copied={copied}
        onCopy={copyId}
        actions={actions}
        primaryActions={primaryActions}
        mutating={recordMutation.isPending}
        onCheckIn={runCheckIn}
        onTransitionClick={openTransition}
        onNoteClick={() => {
          setNoteText('')
          setActionError(null)
          setNoteOpen(true)
        }}
      />
    )
  }

  // The phone bubble shows one action by name: giving the checkout back, else the step forward.
  const next = primaryActions.find((a) => a.kind === 'check-in') ?? primaryActions.find((a) => a.kind === 'advance' && !a.disabled)
  const mainAction = next
    ? {
        // As the board writes it; the wide screen's button keeps its own spelling.
        label: next.kind === 'check-in' ? 'Check in' : next.label,
        disabled: recordMutation.isPending,
        run: () => (next.kind === 'check-in' ? runCheckIn() : openTransition(next)),
      }
    : null

  const toggleMore = (id: string) => {
    const next = new Set(openMore)
    if (!next.delete(id)) next.add(id)
    setOpenMore(next)
  }
  // On phones a counter that jumps to a tab opens that tab's row instead.
  const jump = phone
    ? (id: string) => {
        setOpenMore(new Set([...openMore, id]))
        requestAnimationFrame(() => document.getElementById(`ev2-pp-${id}`)?.scrollIntoView({ block: 'start' }))
      }
    : setActiveTabId

  // Boards E5: the page in the order it is drawn, then a row for each thing the board leaves out.
  const phoneBody = phone && (
    <div className="ev2-pp">
      <PhoneHead kind={kindLabel} id={recordId} title={title}>
        {status ? <StatusPill status={status} kind={recordType} /> : null}
        {chips}
      </PhoneHead>
      {actionSuccess || actionError ? (
        <p className={`ev2-rdh__action-feedback${actionError ? ' is-error' : ''}`}>{actionError ?? actionSuccess}</p>
      ) : null}
      <PhoneFacts boxed facts={mutation ? recordFacts(mutation) : vitals} />
      <div className="ev2-pp__prose">{overview}</div>
      {content !== undefined ? <PhoneSection title="Content">{content}</PhoneSection> : null}
      {evidence}
      {timeline}
      {worklog}
      <div className="ev2-pp__mores">
        {[
          { id: 'neighbors', title: 'Linked records', body: neighbors },
          { id: 'history', title: 'History', body: history },
          {
            id: 'details',
            title: 'Details',
            body: details || tags || mutation ? (
              <>
                {tags}
                {mutation ? <PhoneFacts facts={vitals.filter((v) => !ON_BOARD.has(v.label))} /> : null}
                {details}
              </>
            ) : null,
          },
          { id: 'metadata', title: 'Edit metadata', body: tabs.find((t) => t.id === 'metadata')?.content },
        ].map((m) =>
          m.body ? (
            <PhoneMore key={m.id} id={m.id} title={m.title} open={openMore.has(m.id)} onToggle={() => toggleMore(m.id)}>
              {m.body}
            </PhoneMore>
          ) : null,
        )}
      </div>
    </div>
  )

  return (
    <RecordHubTabJumpContext.Provider value={jump}>
    <div className="ev2-rdh">
      {phoneBody || (
      <div className="ev2-rdh__main">
        <header className="ev2-rdh__head">
          <div className="ev2-rdh__kicker">
            <span className="ev2-rdh__kind">{kindLabel}</span>
            {/* ENC-TSK-P63 (obs 3): the header id is a real anchor to the
                record's own page — in the Feed preview pane this is the
                affordance to open the full record. */}
            <RecordLink id={recordId}>
              <RecordId id={recordId} noCopy="the link around it has the button" />
            </RecordLink>
            {status ? (
              <StatusPill status={status} kind={recordType} />
            ) : null}
            {chips}
            {tags}
          </div>
          <h1 className="ev2-rdh__title">{title}</h1>
          {vitals.length ? (
            <dl className="ev2-rdh__vitals">
              {vitals.map((v) => (
                <div className="ev2-rdh__vital" key={v.label}>
                  <dt className="ev2-rdh__vital-label">{v.label}</dt>
                  <dd className="ev2-rdh__vital-value">{v.value}</dd>
                </div>
              ))}
            </dl>
          ) : null}
          {actionSuccess || actionError ? (
            <p className={`ev2-rdh__action-feedback${actionError ? ' is-error' : ''}`}>
              {actionError ?? actionSuccess}
            </p>
          ) : null}
          <div className="ev2-rdh__actionbar ev2-rdh__actionbar--inline">
            {renderActionButtons()}
          </div>
        </header>

        <section className="ev2-rdh__body">
          <Tabs
            tabs={tabs}
            activeTabId={activeTabId}
            onChange={(event: { detail: { activeTabId: string } }) =>
              setActiveTabId(event.detail.activeTabId)
            }
          />
        </section>
      </div>
      )}

      {/* ENC-TSK-U41: with the phone bubble on screen the actions live in it; a second bar is never stacked on it. */}
      {phoneSlots ? (
        <BubbleActions slots={phoneSlots} copied={copied} onCopy={copyId} main={mainAction}>
          {renderActionButtons()}
        </BubbleActions>
      ) : inBubble ? null : (
        <div
          className="ev2-rdh__actionbar ev2-rdh__actionbar--sticky"
          role="toolbar"
          aria-label="Record actions"
        >
          {renderActionButtons()}
        </div>
      )}

      {/* Note bottom sheet (ENC-TSK-M33 AC-3) -- appends an immediate,
          visible worklog entry through the governed write path. */}
      <Modal
        visible={noteOpen}
        header="Add Note"
        recordId={recordId}
        onDismiss={() => {
          setNoteOpen(false)
          setNoteText('')
        }}
        footer={
          <>
            <button
              type="button"
              className="ev2-rdh__action ev2-rdh__modal-cancel"
              onClick={() => {
                setNoteOpen(false)
                setNoteText('')
              }}
            >
              Cancel
            </button>
            <button
              type="button"
              className="ev2-rdh__action ev2-rdh__modal-submit"
              disabled={!noteText.trim() || recordMutation.isPending}
              onClick={submitNoteOnly}
            >
              {recordMutation.isPending ? 'Saving…' : 'Submit'}
            </button>
          </>
        }
      >
        <textarea
          className="ev2-rdh__note-textarea"
          rows={5}
          maxLength={2000}
          value={noteText}
          onChange={(e) => setNoteText(e.target.value)}
          placeholder="Describe what changed, what's needed, or any context…"
          autoFocus
        />
        {actionError ? <p className="ev2-rdh__action-feedback is-error">{actionError}</p> : null}
      </Modal>

      {/* Transition bottom sheet (ENC-TSK-M33 AC-2) -- advance/revert require
          a note (ENC-ISS-092 user_note / transition_evidence.revert_reason),
          matching the legacy PWA's LifecycleActions modal. Tasks only get the
          extra "Submit + Close" terminal shortcut. */}
      <Modal
        visible={transition !== null}
        header={transition?.kind === 'revert' ? 'Revert status' : 'Advance status'}
        recordId={recordId}
        onDismiss={() => {
          setTransition(null)
          setTransitionNote('')
        }}
        footer={
          <>
            <button
              type="button"
              className="ev2-rdh__action ev2-rdh__modal-cancel"
              onClick={() => {
                setTransition(null)
                setTransitionNote('')
              }}
            >
              Cancel
            </button>
            {transition?.allowSubmitClose ? (
              <button
                type="button"
                className="ev2-rdh__action ev2-rdh__modal-submit ev2-rdh__modal-submit--danger"
                disabled={!transitionNote.trim() || recordMutation.isPending}
                title="Skip all remaining stages and close this task immediately"
                onClick={() => submitTransition(true)}
              >
                {recordMutation.isPending ? 'Saving…' : 'Submit + Close'}
              </button>
            ) : null}
            <button
              type="button"
              className="ev2-rdh__action ev2-rdh__modal-submit"
              disabled={!transitionNote.trim() || recordMutation.isPending}
              onClick={() => submitTransition(false)}
            >
              {recordMutation.isPending ? 'Saving…' : 'Submit'}
            </button>
          </>
        }
      >
        <p className="ev2-rdh__modal-hint">
          {transition?.kind === 'revert'
            ? 'Add a note explaining why this is being reverted.'
            : 'Add a note explaining why this is advancing.'}
        </p>
        <textarea
          className="ev2-rdh__note-textarea"
          rows={5}
          maxLength={2000}
          value={transitionNote}
          onChange={(e) => setTransitionNote(e.target.value)}
          placeholder={
            transition?.kind === 'revert' ? 'Why is this being reverted?' : 'Why is this moving forward?'
          }
          autoFocus
        />
        {actionError ? <p className="ev2-rdh__action-feedback is-error">{actionError}</p> : null}
      </Modal>
    </div>
    </RecordHubTabJumpContext.Provider>
  )
}

/** What the head and the box of facts already show on a phone; every other vital goes under Details. */
const ON_BOARD: ReadonlySet<string> = new Set(['Priority', 'Severity', 'Category', 'Project', 'Checkout'])

/** Board E5's box: project, updated, who has it, and what it is part of. A fact the record does not carry is left out. */
function recordFacts({ projectId, checkedOut, metadata = {} }: RecordMutationContext): PhoneFact[] {
  const text = (key: string) => (typeof metadata[key] === 'string' ? (metadata[key] as string).trim() : '')
  const holder = text('checked_out_by')
  const parent = text('parent')
  const updated = phoneTime(text('updated_at'))
  return [
    { label: 'Project', value: projectId },
    ...(updated ? [{ label: 'Updated', value: updated }] : []),
    ...(holder ? [{ label: checkedOut ? 'Checked out by' : 'Last checked out by', value: <TextWithIds text={holder} links /> }] : []),
    ...(parent ? [{ label: 'Part of', value: <TextWithIds text={parent} links /> }] : []),
  ]
}

function ActionButtons({
  copied,
  onCopy,
  actions,
  primaryActions,
  mutating,
  onCheckIn,
  onTransitionClick,
  onNoteClick,
}: {
  copied: boolean
  onCopy: () => void
  actions: HubAction[]
  primaryActions: TransitionAction[]
  mutating: boolean
  onCheckIn: () => void
  onTransitionClick: (action: TransitionAction) => void
  onNoteClick: () => void
}) {
  return (
    <>
      <button type="button" className="ev2-rdh__action ev2-rdh__action--copy" onClick={onCopy}>
        {copied ? 'Copied' : 'Copy ID'}
      </button>
      {primaryActions.map((pa) => {
        if (pa.kind === 'check-in') {
          return (
            <button
              key="check-in"
              type="button"
              className="ev2-rdh__action ev2-rdh__action--checkin"
              disabled={mutating}
              onClick={onCheckIn}
            >
              {pa.label}
            </button>
          )
        }
        if (pa.disabled) {
          return (
            <button
              key={`${pa.kind}-disabled`}
              type="button"
              className="ev2-rdh__action"
              disabled
              title={pa.disabledReason}
              aria-label={`${pa.label} -- ${pa.disabledReason ?? 'unavailable'}`}
            >
              {pa.label}
            </button>
          )
        }
        return (
          <button
            key={`${pa.kind}-${pa.targetStatus}`}
            type="button"
            className="ev2-rdh__action"
            disabled={mutating}
            onClick={() => onTransitionClick(pa)}
          >
            {pa.label}
          </button>
        )
      })}
      <button type="button" className="ev2-rdh__action ev2-rdh__action--note" onClick={onNoteClick}>
        ✏ Note
      </button>
      {actions.map((a) =>
        a.href ? (
          <a key={a.label} className="ev2-rdh__action" href={a.href} target="_blank" rel="noreferrer">
            {a.label}
          </a>
        ) : (
          <button key={a.label} type="button" className="ev2-rdh__action" onClick={a.onClick}>
            {a.label}
          </button>
        ),
      )}
    </>
  )
}

/** The record's actions inside the phone bubble: copy id and the main action at once, all of them in a panel above it. */
function BubbleActions({
  slots,
  copied,
  onCopy,
  main,
  children,
}: {
  slots: DetailSlots
  copied: boolean
  onCopy: () => void
  main: { label: string; disabled: boolean; run: () => void } | null
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const panelRef = useRef<HTMLDivElement>(null)
  const buttonRef = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (!open) return
    const onPointer = (event: PointerEvent) => {
      const target = event.target as Node
      if (!panelRef.current?.contains(target) && !buttonRef.current?.contains(target)) setOpen(false)
    }
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false)
    }
    document.addEventListener('pointerdown', onPointer)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('pointerdown', onPointer)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])
  return (
    <>
      {createPortal(
        <>
          <button type="button" className="ev2-bubble__btn" onClick={onCopy} aria-label="Copy record id">
            {copied ? <Check className="ev2-bubble__small" aria-hidden="true" /> : <Copy className="ev2-bubble__small" aria-hidden="true" />}
          </button>
          <span className="ev2-bubble__space" />
          <button
            ref={buttonRef}
            type="button"
            className="ev2-bubble__btn"
            aria-label="Actions"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
          >
            <Ellipsis aria-hidden="true" />
          </button>
          {main ? (
            <button type="button" className="ev2-bubble__btn ev2-bubble__pill ev2-bubble__pill--main" disabled={main.disabled} onClick={main.run}>
              <span className="ev2-bubble__pilltext">{main.label}</span>
            </button>
          ) : null}
        </>,
        slots.bar,
      )}
      {open
        ? createPortal(
            <div
              ref={panelRef}
              className="ev2-dock__panel ev2-glass ev2-rdh__bubble-actions"
              role="toolbar"
              aria-label="Record actions"
              onClick={(event) => {
                if ((event.target as Element).closest('button, a')) setOpen(false)
              }}
            >
              {children}
            </div>,
            slots.panel,
          )
        : null}
    </>
  )
}

function inferNeighborType(id: string): RecordType {
  if (id.startsWith('DOC-')) return 'document'
  if (id.includes('-PLN-')) return 'plan'
  if (id.includes('-ISS-')) return 'issue'
  if (id.includes('-FTR-')) return 'feature'
  if (id.includes('-LSN-')) return 'lesson'
  return 'task'
}

/** One labeled group of plain (untyped) related-record IDs, rendered as
 *  navigable rows -- clicking a neighbor goes to THAT record's own details
 *  page (graph navigable), never a modal or inline expansion. */
/** The Checkout vital: the owning session id is a copyable RecordLink (ENC-TSK-R81-0C); a non-id
 *  owner label (e.g. an SDK name) stays plain text. */
export function CheckoutVitalValue({ by, state }: { by: string; state?: string | null }) {
  return (
    <>
      <TextWithIds text={by} links /> ({state ?? 'checked_out'})
    </>
  )
}

export function NeighborGroup({
  label,
  ids,
  type,
}: {
  label: string
  ids: string[] | undefined
  projectId: string
  type?: RecordType
}) {
  if (!ids?.length) return null
  // ENC-TSK-P63 (ENC-ISS-722): hydrate rows with the title the warm search
  // cache already holds, so neighbors read as records rather than bare ids.
  const titleFor = (id: string): string | null => {
    try {
      const row = getEnceladusCorpusStore().rows().find((r) => r.id === id)
      return row?.title && row.title !== id ? row.title : null
    } catch {
      return null
    }
  }
  return (
    <div className="ev2-rdh__neighbor-group">
      <div className="ev2-rdh__neighbor-label">
        {label} <span className="ev2-rdh__neighbor-count">{ids.length}</span>
      </div>
      <ul className="ev2-rdh__neighbor-list">
        {ids.map((id) => {
          const t = type ?? inferNeighborType(id)
          const title = titleFor(id)
          return (
            <li key={id} className="ev2-rdh__neighbor-row">
              {/* ENC-TSK-R81-0C / ENC-FTR-151 AC-3/4: the id is a RecordLink with its copy
                  button to the right; the title is a sibling so the button stays beside the id. */}
              <RecordLink id={id} recordType={t} className="ev2-rdh__neighbor-link">
                <RecordId id={id} noCopy="the link around it has the button" />
              </RecordLink>
              {title ? <span className="ev2-rdh__neighbor-title">{title}</span> : null}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

/** Neighbors tab body: plain related-id groups plus the existing typed-edge
 *  graph section (TypedRelationshipSection), when either is present. */
export function NeighborsTab({
  projectId,
  groups,
  typedEdges,
}: {
  projectId: string
  groups: { label: string; ids: string[] | undefined; type?: RecordType }[]
  typedEdges?: TypedRelationshipEdge[]
}) {
  // ENC-TSK-P63 (ENC-ISS-722): a record with nothing linked used to render a
  // bare empty div — an explicit empty state instead.
  const hasAny = groups.some((g) => g.ids?.length) || Boolean(typedEdges?.length)
  if (!hasAny) {
    return (
      <div className="ev2-rdh__neighbors">
        <p className="ev2-rdh__neighbors-empty">
          No linked records yet — related ids and typed edges appear here as they are created.
        </p>
      </div>
    )
  }
  return (
    <div className="ev2-rdh__neighbors">
      {groups.map((g) => (
        <NeighborGroup key={g.label} label={g.label} ids={g.ids} projectId={projectId} type={g.type} />
      ))}
      {typedEdges?.length ? (
        <TypedRelationshipSection projectId={projectId} edges={typedEdges} />
      ) : null}
    </div>
  )
}

/** Newest entries a phone shows before "Show all", so what follows the worklog stays within reach. */
const PHONE_WORKLOG = 5

/** Worklog tab body: the record's history[], most recent first. Entries
 *  render through MarkdownContent (ENC-TSK-M32) -- worklog descriptions
 *  routinely carry inline record IDs (PR merges, backport notes) that
 *  should link like anywhere else. */
export function WorklogTab({
  history,
  projectId,
  kind,
}: {
  history: HistoryEntry[] | undefined
  projectId?: string
  /** Record kind, so an entry that records a lifecycle status reads that kind's map (spec 4.2). */
  kind?: string
}) {
  const phone = usePhoneShell()
  const [all, setAll] = useState(false)
  if (!history?.length) return null
  if (phone) {
    const newest = [...history].reverse()
    return (
      <PhoneSection title="Worklog">
        <ul className="ev2-pp__log">
          {(all ? newest : newest.slice(0, PHONE_WORKLOG)).map((h, i) => (
            <li key={`${h.timestamp}-${i}`}>
              <span className="ev2-pp__logtop">
                {statusRole(kind, h.status) !== 'unknown' ? (
                  <StatusPill status={h.status} kind={kind} />
                ) : (
                  <span className="ev2-pp__logkind">{h.status}</span>
                )}
                <time dateTime={h.timestamp}>{entryTime(h.timestamp) || h.timestamp}</time>
              </span>
              <MarkdownContent text={h.description} projectId={projectId} />
            </li>
          ))}
        </ul>
        {!all && newest.length > PHONE_WORKLOG ? (
          <Button variant="normal" onClick={() => setAll(true)}>Show all {newest.length} entries</Button>
        ) : null}
      </PhoneSection>
    )
  }
  return (
    <ul className="ev2-rdh__worklog-list">
      {[...history].reverse().map((h, i) => (
        <li className="ev2-rdh__worklog-item" key={`${h.timestamp}-${i}`}>
          <div className="ev2-rdh__worklog-meta">
            <span className="ev2-rdh__worklog-ts">{h.timestamp}</span>
            {/* Entries record either a lifecycle status (pill) or an entry kind such as
                "created" or "worklog" (plain label, not a status). */}
            {statusRole(kind, h.status) !== 'unknown' ? (
              <StatusPill status={h.status} kind={kind} />
            ) : (
              <span className="ev2-rdh__worklog-kind">{h.status}</span>
            )}
          </div>
          <MarkdownContent text={h.description} projectId={projectId} className="ev2-rdh__worklog-desc" />
        </li>
      ))}
    </ul>
  )
}

/** Evidence tab body: ACCEPTANCE CRITERIA checklist (task/feature, DOC-
 *  B6B52E3BB9BB §7) -- a ●/○ accept-state circle per AC (● = accepted, ○ =
 *  evidence not yet accepted, matching the v3 direct visual capture verbatim
 *  rather than a text "Accepted"/"Pending" badge), rendered through
 *  MarkdownContent (ENC-TSK-M32) so evidence text -- which often embeds
 *  record IDs, hashes, or run URLs -- wraps instead of overflowing and links
 *  inline IDs like everywhere else. */
export function EvidenceTab({
  criteria,
  projectId,
}: {
  criteria: AcceptanceCriterion[] | undefined
  projectId?: string
}) {
  const phone = usePhoneShell()
  if (!criteria?.length) return null
  if (phone) {
    return (
      <PhoneSection title="Acceptance criteria">
        <ul className="ev2-pp__checks">
          {criteria.map((c, i) => {
            const line = (
              <>
                <span
                  className={`ev2-pp__circle${c.evidence_acceptance ? ' is-accepted' : ''}`}
                  role="img"
                  aria-label={c.evidence_acceptance ? 'Accepted' : 'Pending'}
                >
                  {c.evidence_acceptance ? <Check size={12} strokeWidth={3} aria-hidden="true" /> : null}
                </span>
                <MarkdownContent text={c.description} projectId={projectId} />
              </>
            )
            return (
              <li key={i}>
                {c.evidence ? (
                  <details>
                    <summary>{line}</summary>
                    <div className="ev2-pp__proof"><MarkdownContent text={c.evidence} projectId={projectId} /></div>
                  </details>
                ) : (
                  <div className="ev2-pp__check">{line}</div>
                )}
              </li>
            )
          })}
        </ul>
      </PhoneSection>
    )
  }
  return (
    <ul className="ev2-rdh__evidence-list">
      {criteria.map((c, i) => (
        <li className="ev2-rdh__evidence-item" key={i}>
          <span
            className={`ev2-rdh__evidence-badge${c.evidence_acceptance ? ' is-accepted' : ''}`}
            role="img"
            aria-label={c.evidence_acceptance ? 'Accepted' : 'Pending'}
            title={c.evidence_acceptance ? 'Accepted' : 'Pending'}
          >
            {c.evidence_acceptance ? '●' : '○'}
          </span>
          <div className="ev2-rdh__evidence-body">
            <MarkdownContent text={c.description} projectId={projectId} className="ev2-rdh__evidence-desc" />
            {c.evidence ? (
              <MarkdownContent text={c.evidence} projectId={projectId} className="ev2-rdh__evidence-proof" />
            ) : null}
          </div>
        </li>
      ))}
    </ul>
  )
}

/** EVIDENCE tab body for issues (DOC-B6B52E3BB9BB §7): each entry is a
 *  description plus its `steps_to_duplicate` repro list -- a different
 *  shape than the AC evidence stamps above (no evidence_acceptance state),
 *  so it gets its own renderer rather than overloading EvidenceTab. */
export function IssueEvidenceTab({
  entries,
  projectId,
}: {
  entries: IssueEvidence[] | undefined
  projectId?: string
}) {
  const phone = usePhoneShell()
  if (!entries?.length) return null
  const list = (
    <ul className="ev2-rdh__evidence-list">
      {entries.map((e, i) => (
        <li className="ev2-rdh__evidence-item" key={i}>
          <div className="ev2-rdh__evidence-body">
            <MarkdownContent text={e.description} projectId={projectId} className="ev2-rdh__evidence-desc" />
            {e.steps_to_duplicate?.length ? (
              <ol className="ev2-rdh__evidence-steps">
                {e.steps_to_duplicate.map((step, j) => (
                  <li key={j}>{step}</li>
                ))}
              </ol>
            ) : null}
          </div>
        </li>
      ))}
    </ul>
  )
  return phone ? <PhoneSection title="Evidence">{list}</PhoneSection> : list
}
