/**
 * Escalations cockpit (DVP-TSK-A20, io request 2026-10-12): the pre-970 look and feel
 * (PageHeader, pending/terminal tabs, StackedTable rows, modal decide flow) rendered on the
 * consolidated hub data. One all-projects feed, every gate kind; verdicts go through the
 * @io-kit/gates decide path (escalationCockpit.ts). Compact mode is the home requires-io slot.
 * State ownership: records live in TanStack Query; useState holds only view state (the open
 * row key, bucket, draft note, chosen candidate).
 */
import { lazy, Suspense, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Check, Copy, X } from 'lucide-react'
import { Link } from '@tanstack/react-router'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { allowedVerdicts, approve, cardFromConflict, deny, type DecideReceipt, type Verdict } from '@io-kit/gates'
import { DiffView, ProposedCallPreview } from '@io-kit/gates/react'
import { decideEach, type DecisionResult } from '@io-kit/approvals'
import { Alert, Button, Container, Flashbar, FormField, Header, KeyValuePairs, Modal } from '../design-system'
import { Table } from '../components/StackedTable'
import { Tabs } from '../components/StripTabs'
import { Tag, UrgencyBadge } from '../components/Pill'
import { StatusPill } from '../components/StatusPill'
import { useCanExecute } from '../auth/useCan'
import { useEscalationRealtimeNonce } from './GateInboxPanel'
import {
  batchOrder, bulkEligible, decideCard, describeError, describeReceipt, EscalationDecisionError, escalationAdapter,
  ESCALATION_FEED_KEY, fetchCockpitFeed, hubVerdict, normalizeCard, replaceCard, reviewOrder,
  type BulkVerdict, type CockpitFeed, type CockpitNotice,
} from './escalationCockpit'
import { EscalationTarget } from './EscalationTarget'
import { PhoneEscalation } from './PhoneEscalation'
import { SkeletonCard } from '../components/SkeletonCard'
import { countByBucket, filterRows, toEscalationRows, type EscalationBucket, type EscalationRow } from './escalationRows'
import type { DeliveryLeasePanel as LeasePanelType } from './DeliveryLeasePanel'
import { EscalationPushNudge } from '../notifications/EscalationPushNudge'
import { notifyApi } from '../notifications/notifyApi'
import { loadOrFallback, usePhoneShell, usePhoneShellStore, type DetailSlots } from '../shell/phoneShell'
import { PhoneSheet } from '../shell/PhoneSheet'
import { copyText } from '../utils/copyText'
import './escalations.css'
import { CopyIdButton } from '../components/CopyIdButton'
import { RecordId } from '../components/RecordId'
import { TextWithIds } from '../components/TextWithIds'

// Only a delivery_lease card needs it, so the first load does not carry it (ENC-TSK-U79).
const DeliveryLeasePanel = lazy(() =>
  loadOrFallback<typeof LeasePanelType>(() => import('./DeliveryLeasePanel').then((m) => m.DeliveryLeasePanel), LeasePanelMissing))

function LeasePanelMissing() {
  return <p className="ev2-esc__prose">The delivery permission did not load. Reload the page to see it.</p>
}

const POLL_INTERVAL_MS = 30_000
/** An id in a table cell never breaks at its hyphens; the table scrolls sideways instead. */
const ONE_LINE = { whiteSpace: 'nowrap' } as const
const COMPACT_LIMIT = 8
const FEED_KEY = ESCALATION_FEED_KEY

export function EscalationsCockpit({ compact = false, onPendingCount, focusId, phonePage = false }: {
  compact?: boolean
  onPendingCount?: (n: number) => void
  focusId?: string
  /** A phone shows the one escalation of focusId as a page of its own. */
  phonePage?: boolean
}) {
  const queryClient = useQueryClient()
  const [bucket, setBucket] = useState<EscalationBucket>(() =>
    !compact && new URLSearchParams(window.location.search).get('tab') === 'deploys' ? 'deploys' : 'pending')
  const [openKey, setOpenKey] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [candidateId, setCandidateId] = useState<string | undefined>(undefined)
  const [deciding, setDeciding] = useState(false)
  const [notice, setNotice] = useState<CockpitNotice | null>(null)
  const canDecide = useCanExecute('escalation.request')
  // Bulk decide (ENC-TSK-T44): view state only. The rows stay in TanStack Query (D-08); the selection is keys.
  const [selectedKeys, setSelectedKeys] = useState<ReadonlySet<string>>(new Set())
  const [dropped, setDropped] = useState(0)
  const [bulkVerdict, setBulkVerdict] = useState<BulkVerdict | null>(null)
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null)
  const [bulkFlash, setBulkFlash] = useState<BulkFlashItem[]>([])
  const bulkRunning = bulkProgress !== null
  const bulkRunningRef = useRef(false)

  const feedQuery = useQuery({
    queryKey: [FEED_KEY, compact],
    queryFn: () => fetchCockpitFeed(compact),
    // A running batch pauses the poll (§6); one invalidate at its end catches up.
    refetchInterval: bulkRunning ? false : POLL_INTERVAL_MS,
  })
  const realtimeNonce = useEscalationRealtimeNonce()
  useEffect(() => {
    if (realtimeNonce > 0 && !bulkRunningRef.current) void queryClient.invalidateQueries({ queryKey: [FEED_KEY] })
  }, [realtimeNonce, queryClient])

  const rows = toEscalationRows(feedQuery.data?.cards ?? [])
  const counts = countByBucket(rows)
  const pendingCount = counts.pending
  // Nothing is reported before the first answer: a list that is still loading is not a list of 0.
  const loaded = feedQuery.data !== undefined
  useEffect(() => { if (loaded) onPendingCount?.(pendingCount) }, [loaded, pendingCount, onPendingCount])
  const visibleRows = compact ? filterRows(rows, 'pending').slice(0, COMPACT_LIMIT) : filterRows(rows, bucket)
  const notShown = compact ? pendingCount - visibleRows.length : 0
  const focusRow = focusId ? (rows.find((r) => r.id === focusId) ?? null) : null
  const openRow = openKey ? (rows.find((r) => r.key === openKey) ?? null) : null
  const bulkOn = bucket === 'pending' && !phonePage
  const selectable = bulkOn ? visibleRows.filter((r) => bulkEligible(r, canDecide)) : []
  const selectedRows = rows.filter((r) => selectedKeys.has(r.key) && bulkEligible(r, canDecide))
  const approveRows = selectedRows.filter((r) => bulkEligible(r, canDecide, 'approve'))
  const denyRows = selectedRows.filter((r) => bulkEligible(r, canDecide, 'reject'))
  const bulkRows = bulkVerdict === 'approve' ? approveRows : bulkVerdict === 'reject' ? denyRows : []
  const allSelected = selectable.length > 0 && selectable.every((r) => selectedKeys.has(r.key))
  const phone = usePhoneShell()
  const selecting = phone && bulkOn && (selectedRows.length > 0 || bulkRunning)
  const setSelecting = usePhoneShellStore((s) => s.setSelecting)
  useEffect(() => {
    setSelecting(selecting)
    return () => setSelecting(false)
  }, [selecting, setSelecting])
  const resultsRef = useRef<HTMLDivElement>(null)
  const notesComplete = denyRows.length > 0 && denyRows.every((r) => (notes[r.key] ?? '').trim() !== '')

  function onSelectionChange(picked: EscalationRow[]) {
    const eligible = picked.filter((r) => bulkEligible(r, canDecide))
    // ds2 Table's select-all toggles on "every row selected", which ineligible rows never are: a second
    // select-all over an already complete eligible selection clears it instead of re-selecting.
    const toggleAll = picked.length === visibleRows.length && visibleRows.length > 0
    const clear = toggleAll && allSelected
    setSelectedKeys(clear ? new Set() : new Set(eligible.map((r) => r.key)))
    setDropped(clear ? 0 : picked.length - eligible.length)
  }

  function clearSelection() {
    setSelectedKeys(new Set())
    setDropped(0)
  }

  function openBulk(v: BulkVerdict) {
    if (v === 'reject') setNotes((cur) => Object.fromEntries(denyRows.map((r) => [r.key, cur[r.key] ?? ''])))
    setBulkVerdict(v)
  }

  /** One decide per escalation, sequential, createdAt order (D-06); a failure never stops the rest. */
  async function runBulk(v: BulkVerdict) {
    const batch = batchOrder(v === 'approve' ? approveRows : denyRows)
    const noteFor = (r: EscalationRow) => (notes[r.key] ?? '').trim()
    setBulkVerdict(null)
    setBulkFlash([])
    setBulkProgress({ done: 0, total: batch.length })
    bulkRunningRef.current = true
    const notices = new Map<string, CockpitNotice>()
    const adapter = {
      key: escalationAdapter.key,
      decide: async (row: EscalationRow, verdict: BulkVerdict, note: string) => {
        try {
          return await escalationAdapter.decide(row, verdict, note)
        } catch (e) {
          if (e instanceof EscalationDecisionError) notices.set(row.key, e.notice)
          throw e
        }
      },
    }
    let done = 0
    try {
      await decideEach(batch, adapter, v, (r) => (v === 'reject' ? noteFor(r) : ''), (result, refreshed, row) => {
        done += 1
        if (result.state === 'ok') {
          setSelectedKeys((s) => { const n = new Set(s); n.delete(row.key); return n })
        } else if (refreshed !== undefined) {
          // ENC-TSK-R50 AC5: the re-rendered card replaces the row; it stays for a second look.
          queryClient.setQueryData<CockpitFeed>([FEED_KEY, compact], (feed) => replaceCard(feed, refreshed.card))
        }
        // the flash copy needs only the verdict type; never build a deny here (it throws on an empty note)
        const item = bulkFlashFor(result, row, v === 'approve' ? hubVerdict(v, '') : ({ type: 'deny', reason: noteFor(row) } as Verdict), notices.get(row.key))
        setBulkFlash((cur) => [...cur, item])
        setBulkProgress({ done, total: batch.length })
      })
    } finally {
      bulkRunningRef.current = false
      setBulkProgress(null)
      setDropped(0)
      resultsRef.current?.scrollIntoView?.({ block: 'nearest' })
      void queryClient.invalidateQueries({ queryKey: [FEED_KEY] })
    }
  }

  function closeModal() {
    setOpenKey(null)
    setNote('')
    setCandidateId(undefined)
  }

  async function submit(row: EscalationRow, verdict: Verdict) {
    setDeciding(true)
    try {
      const receipt = await decideCard(row.card, verdict)
      setNotice(describeReceipt(row.card, verdict, receipt))
      closeModal()
    } catch (e) {
      // ENC-TSK-R50 AC5: a 412 carries the re-rendered card; decide against it from the open modal.
      const conflict = cardFromConflict(e)
      const fresh = conflict === undefined ? undefined : normalizeCard(conflict)
      if (fresh !== undefined) {
        queryClient.setQueryData<CockpitFeed>([FEED_KEY, compact], (feed) => replaceCard(feed, fresh))
      }
      setNotice(describeError(e, fresh, row.card))
    } finally {
      setDeciding(false)
      // A 412/409 or a success both mean the queue moved: refresh so no stale control is offered.
      void queryClient.invalidateQueries({ queryKey: [FEED_KEY] })
    }
  }

  const columnDefinitions = [
    {
      id: 'id', header: 'Escalation', sortingField: 'id',
      cell: (row: EscalationRow) => (
        <span className="enc-record-link-copyable" style={ONE_LINE}>
          <button className="ev2-esc__idlink" onClick={() => setOpenKey(row.key)}>{row.id}</button>
          <CopyIdButton id={row.id} />
        </span>
      ),
    },
    { id: 'project', header: 'Project', cell: (row: EscalationRow) => <Tag code>{row.projectId}</Tag> },
    { id: 'kind', header: 'Kind', cell: (row: EscalationRow) => <Tag>{row.kind.replace('_', ' ')}</Tag> },
    { id: 'status', header: 'Status', cell: (row: EscalationRow) => <StatusPill status={row.status} kind="escalation" /> },
    {
      id: 'target', header: 'Target record',
      cell: (row: EscalationRow) => (
        <span className="ev2-esc__mono">
          <span style={ONE_LINE}><EscalationTarget row={row} /></span>
          {row.filedAgainst?.changed && <span className="ev2-esc__drift" title="The record changed after this was filed; review the computed diff">changed since filed</span>}
        </span>
      ),
    },
    { id: 'mutation', header: 'Requested mutation', cell: (row: EscalationRow) => <span className="ev2-esc__mono ev2-esc__names ev2-esc__asked"><TextWithIds text={row.title} /></span> },
    { id: 'session', header: 'Requested by', cell: (row: EscalationRow) => <span className="ev2-esc__mono ev2-esc__names"><TextWithIds text={row.requestedBy} /></span> },
    { id: 'expires', header: 'Expires', cell: (row: EscalationRow) => <span className="ev2-esc__expiry">{row.expiresLabel}</span> },
    { id: 'age', header: 'Age', sortingField: 'createdAt', cell: (row: EscalationRow) => row.ageLabel },
  ]

  // An empty table is only a fact when its read worked: after a failed one the page must not claim that nothing waits.
  const recentMissing = Boolean(feedQuery.data?.terminalError)
  const emptyText = feedQuery.isPending ? 'Loading escalations…'
    : feedQuery.isError ? 'The escalations did not load.'
    : bucket === 'deploys' ? 'No deploy waits for your approval.'
    : compact || bucket === 'pending' ? 'Nothing awaiting your decision.'
    : recentMissing ? 'The recent decisions did not load.'
    : 'No escalations in this bucket.'

  const table = (items: EscalationRow[]) => (
    <div className="ev2-esc__list"><Table
      columnDefinitions={columnDefinitions}
      items={feedQuery.isPending ? [] : items}
      trackBy="key"
      empty={emptyText}
      {...(bulkOn ? {
        selectionType: 'multi' as const,
        selectedItems: selectedRows,
        onSelectionChange: ({ detail }: { detail: { selectedItems: EscalationRow[] } }) => onSelectionChange(detail.selectedItems),
      } : {})}
    /></div>
  )

  // On phones the selected rows' actions are in the bubble; a phone whose bubble did not load keeps them here.
  const phoneSlots = usePhoneShellStore((s) => s.detailSlots)
  const showActions = !phone || (selecting && !phoneSlots)
  const bulkBar = bulkOn && (selectable.length > 0 || (!compact && !phone) || dropped > 0) && (
    <div className="ev2-esc__bulkbar" data-testid="bulk-bar">
      {phone && selectable.length > 0 && (
        <Button variant="normal" disabled={bulkRunning} onClick={() => (allSelected ? clearSelection() : onSelectionChange(visibleRows))}>
          {allSelected ? 'Select none' : `Select all (${selectable.length})`}
        </Button>
      )}
      {showActions && (
        <>
          <Button variant="primary" disabled={!canDecide || bulkRunning || approveRows.length === 0} onClick={() => openBulk('approve')}>
            Approve{approveRows.length > 0 ? ` (${approveRows.length})` : ''}
          </Button>
          <Button variant="normal" disabled={!canDecide || bulkRunning || denyRows.length === 0} onClick={() => openBulk('reject')}>
            Deny{denyRows.length > 0 ? ` (${denyRows.length})` : ''}
          </Button>
          {bulkProgress && <span>Deciding {bulkProgress.done} of {bulkProgress.total}…</span>}
        </>
      )}
      {dropped > 0 && (
        <span className="ev2-esc__bulknote" data-testid="bulk-dropped">
          {dropped} {dropped === 1 ? 'row needs' : 'rows need'} the single-card flow (candidates, acknowledge-only, derived, destructive or step-up)
        </span>
      )}
      {!canDecide && <span className="ev2-esc__bulknote">Deciding needs execute permission.</span>}
    </div>
  )
  const bubbleSelection = selecting && phoneSlots && createPortal(
    <>
      <button type="button" className="ev2-bubble__btn" aria-label="Clear the selection" disabled={bulkRunning} onClick={clearSelection}>
        <X className="ev2-bubble__small" aria-hidden="true" />
      </button>
      <span className="ev2-bubble__said" role="status">
        {bulkProgress ? `Deciding ${bulkProgress.done} of ${bulkProgress.total}…` : `${selectedRows.length} selected`}
      </span>
      <span className="ev2-bubble__space" />
      {!bulkRunning && (
        <>
          <button type="button" className="ev2-bubble__btn ev2-bubble__pill" aria-haspopup="dialog" disabled={denyRows.length === 0} onClick={() => openBulk('reject')}>Deny</button>
          <button type="button" className="ev2-bubble__btn ev2-bubble__pill ev2-bubble__pill--main" aria-haspopup="dialog" disabled={approveRows.length === 0} onClick={() => openBulk('approve')}>Approve</button>
        </>
      )}
    </>,
    phoneSlots.bar,
  )

  const tabs = (
    [
      { id: 'pending', label: 'Pending', count: counts.pending },
      { id: 'deploys', label: 'Deploys', count: counts.deploys },
      { id: 'approved', label: 'Approved', count: counts.approved },
      { id: 'denied', label: 'Denied', count: counts.denied },
      { id: 'all', label: 'All', count: counts.all },
    ] as const
  ).map((tab) => ({
    ...tab,
    content: (
      <>
        {tab.id === 'pending' && bulkBar}
        {table(visibleRows)}
      </>
    ),
  }))

  const verdicts = openRow ? allowedVerdicts(openRow.card) : []
  const canAct = Boolean(openRow?.decidable && canDecide)
  const needsCandidate = Boolean(openRow?.card.candidates) && candidateId === undefined

  const focusVerdicts = focusRow ? allowedVerdicts(focusRow.card) : []
  const focusCanAct = Boolean(focusRow?.decidable && canDecide)
  // ENC-TSK-U41: on phones the decision sits in the bottom bubble; false and null everywhere else.
  const inBubble = usePhoneShellStore((s) => s.actionsInBubble)

  const noticeAlert = notice && (
    <div className="ev2-esc__notice">
      <Alert type={notice.type} header={notice.header} dismissible onDismiss={() => setNotice(null)}>
        <div>{notice.detail}</div>
        {notice.receipt && <pre className="ev2-esc__payload ev2-esc__receipt" data-testid="decide-receipt">{notice.receipt}</pre>}
      </Alert>
    </div>
  )

  // The decision in the page itself, while the bubble does not hold it.
  // Only the phone page shows the choices beside its decision; elsewhere they are in the Details window.
  const mustChoose = Boolean(focusRow?.card.candidates) && (!phonePage || candidateId === undefined)
  const pageNote = !inBubble && focusRow?.card.family === 'decision' && (
    <textarea
      className="ev2-esc__textarea" rows={1} value={note} disabled={deciding}
      placeholder="Guidance note (required to deny)" aria-label="Guidance note"
      onChange={(event) => setNote(event.target.value)}
    />
  )
  const pageButtons = !inBubble && focusRow && (
    <>
      {focusVerdicts.includes('deny') && (
        <Button variant="normal" disabled={deciding || note.trim() === ''} onClick={() => void submit(focusRow, deny(note))}>Deny</Button>
      )}
      {focusVerdicts.includes('approve') && (
        <Button variant="primary" disabled={deciding || mustChoose} onClick={() => void submit(focusRow, approve(candidateId))}>Approve</Button>
      )}
      {!focusVerdicts.includes('approve') && focusVerdicts.includes('ack') && (
        <Button variant="primary" disabled={deciding} onClick={() => void submit(focusRow, { type: 'ack' })}>Acknowledge</Button>
      )}
    </>
  )
  const bubbleDecision = phoneSlots && focusRow && (
    <BubbleDecision
      slots={phoneSlots} id={focusRow.id} note={note} onNote={setNote} deciding={deciding}
      onDeny={focusCanAct && focusVerdicts.includes('deny') ? () => submit(focusRow, deny(note)) : undefined}
      main={
        !focusCanAct ? undefined
          : focusVerdicts.includes('approve') ? { label: 'Approve', disabled: mustChoose, run: () => void submit(focusRow, approve(candidateId)) }
          : focusVerdicts.includes('ack') ? { label: 'Acknowledge', disabled: false, run: () => void submit(focusRow, { type: 'ack' }) }
          : undefined
      }
    />
  )
  const leasePanel = focusRow?.card.mutation_type === 'delivery_lease' && (
    <Suspense fallback={null}><DeliveryLeasePanel card={focusRow.card} /></Suspense>
  )
  const readError = feedQuery.isError && (
    <div className="ev2-esc__notice">
      <Alert type="error" header="Could not load the escalation queue">
        {feedQuery.error instanceof Error ? feedQuery.error.message : 'Unknown error'}
      </Alert>
    </div>
  )
  const notFound = focusId && !feedQuery.isPending && !feedQuery.isError && !recentMissing && !focusRow && (
    <div className="ev2-esc__notice">
      <Alert type="warning" header={<TextWithIds text={`${focusId} was not found`} />}>It is not in the pending queue or the recent decisions; it may have expired or belong to a project you cannot see.</Alert>
    </div>
  )

  // ENC-TSK-U94, board E6: on phones an escalation is a page of its own, with its decision in the bubble. Without the
  // bubble (its download failed) the buttons stand at the end of the page.
  if (phonePage) {
    return (
      <>
        {noticeAlert}
        {notFound}
        {readError}
        {feedQuery.isPending && <SkeletonCard label="Loading escalation" />}
        {recentMissing && !focusRow && (
          <div className="ev2-esc__notice">
            <Alert type="warning" header="Recent decisions did not load"><TextWithIds text={`${focusId} is not among the pending ones.`} /></Alert>
          </div>
        )}
        {focusRow && (
          <PhoneEscalation row={focusRow} candidateId={candidateId} onCandidate={setCandidateId} disabled={deciding || !focusCanAct}>
            <EscalationDetail row={focusRow} candidateId={candidateId} onCandidate={setCandidateId} disabled />
          </PhoneEscalation>
        )}
        {leasePanel}
        {focusCanAct && <div className="ev2-esc__actions">{pageNote}{pageButtons}</div>}
        {bubbleDecision}
      </>
    )
  }

  return (
    <>
      {!compact && <EscalationPushNudge api={notifyApi} className="ev2-esc__notice" />}
      {notFound}
      {focusRow && (
        <div className="ev2-esc__focus" data-testid="escalation-focus">
          <div className="ev2-esc__focus-head">
            <RecordId id={focusRow.id} className="ev2-esc__mono" /> <Tag code>{focusRow.projectId}</Tag> <Tag>{focusRow.kind.replace('_', ' ')}</Tag> <UrgencyBadge value={focusRow.risk} title="Gate risk" /> <StatusPill status={focusRow.status} kind="escalation" />
          </div>
          <div className="ev2-esc__prose"><TextWithIds text={focusRow.title} /></div>
          {focusCanAct ? (
            <>
              {pageNote}
              <div className="ev2-esc__actions">
                {pageButtons}
                <Button variant="link" onClick={() => setOpenKey(focusRow.key)}>Details</Button>
              </div>
            </>
          ) : (
            <div className="ev2-esc__actions ev2-esc__actions--closed">This escalation is {focusRow.status}: decisions are only available while it is pending. <Button variant="link" onClick={() => setOpenKey(focusRow.key)}>Details</Button></div>
          )}
          {/* ENC-TSK-T66-0G: an approved delivery_lease card shows its lease and io's one way to end it. */}
          {leasePanel}
        </div>
      )}
      {bubbleDecision}
      {/* With a card open the notice renders inside the modal (a 412 keeps it open), else here. */}
      {openRow === null && noticeAlert}
      {bubbleSelection}
      {bulkFlash.length > 0 && (
        <div ref={resultsRef} className="ev2-esc__notice" data-testid="bulk-results">
          <Flashbar items={bulkFlash} />
        </div>
      )}

      {readError}

      {feedQuery.data?.terminalError && (
        <div className="ev2-esc__notice">
          <Alert type="warning" header="Recent decisions did not load">
            {feedQuery.data.terminalError}. The pending queue below is still current.
          </Alert>
        </div>
      )}

      {compact ? (
        <>
          {bulkBar}
          {table(visibleRows)}
          {(notShown > 0 || counts.deploys > 0) && (
            <div className="ev2-esc__more">
              {notShown > 0 && <Link to="/escalations">{notShown} more to decide</Link>}
              {counts.deploys > 0 && (
                <Link to="/escalations" search={{ tab: 'deploys' }}>
                  {counts.deploys === 1 ? '1 deploy waits' : `${counts.deploys} deploys wait`} for your approval in GitHub
                </Link>
              )}
            </div>
          )}
        </>
      ) : (
        <Tabs
          tabs={tabs}
          activeTabId={bucket}
          onChange={(event: { detail: { activeTabId: string } }) => setBucket(event.detail.activeTabId as EscalationBucket)}
        />
      )}

      <Modal
        visible={openRow !== null}
        header="Escalation"
        recordId={openRow?.id}
        size="large"
        onDismiss={closeModal}
        footer={
          openRow && canAct ? (
            <div className="ev2-esc__actions">
              {verdicts.includes('deny') && (
                <Button variant="normal" disabled={deciding || note.trim() === ''} onClick={() => void submit(openRow, deny(note))}>
                  {note.trim() ? 'Deny with guidance' : 'Deny'}
                </Button>
              )}
              {verdicts.includes('approve') && (
                <Button variant="primary" disabled={deciding || needsCandidate} onClick={() => void submit(openRow, approve(candidateId))}>
                  Approve &amp; apply
                </Button>
              )}
              {!verdicts.includes('approve') && verdicts.includes('ack') && (
                <Button variant="primary" disabled={deciding} onClick={() => void submit(openRow, { type: 'ack' })}>Acknowledge</Button>
              )}
            </div>
          ) : (
            <div className="ev2-esc__actions ev2-esc__actions--closed">
              This escalation is {openRow?.status ?? 'terminal'}: decisions are only available while it is pending.
            </div>
          )
        }
      >
        {openRow && noticeAlert}
        {openRow && <EscalationDetail row={openRow} candidateId={candidateId} onCandidate={setCandidateId} disabled={deciding} />}
        {openRow && canAct && openRow.card.family === 'decision' && (
          <div className="ev2-esc__deny">
            <FormField label="Guidance note" description="Required to deny. It is recorded on the receipt and returned to the requesting session so it can correct course.">
              <textarea
                className="ev2-esc__textarea" rows={3} value={note} disabled={deciding}
                placeholder="Why this is denied, and what to do instead…" aria-label="Guidance note"
                onChange={(event) => setNote(event.target.value)}
              />
            </FormField>
          </div>
        )}
      </Modal>

      <Modal
        visible={bulkVerdict !== null}
        header={`${bulkVerdict === 'approve' ? 'Approve' : 'Deny'} ${bulkRows.length} escalation${bulkRows.length === 1 ? '' : 's'}`}
        size="large"
        onDismiss={() => setBulkVerdict(null)}
        footer={(
          <div className="ev2-esc__actions">
            <Button variant="normal" onClick={() => setBulkVerdict(null)}>Cancel</Button>
            {bulkVerdict === 'approve' ? (
              <Button variant="primary" disabled={bulkRows.length === 0} onClick={() => void runBulk('approve')}>Approve &amp; apply each</Button>
            ) : (
              <Button variant="primary" disabled={!notesComplete} onClick={() => void runBulk('reject')}>Deny each</Button>
            )}
          </div>
        )}
      >
        <p className="ev2-esc__prose">Each escalation is decided on its own, with its own request.</p>
        {bulkVerdict === 'reject' && <p className="ev2-esc__prose">Each needs a guidance note. It is recorded on the receipt and returned to the requesting session.</p>}
        <div data-testid="bulk-review">
          {reviewOrder(bulkRows).map((row) => (
            <BulkReviewItem
              key={row.key}
              row={row}
              note={bulkVerdict === 'reject' ? (notes[row.key] ?? '') : undefined}
              onNote={(v) => setNotes((cur) => ({ ...cur, [row.key]: v }))}
              onCopyToAll={() => setNotes((cur) => Object.fromEntries(bulkRows.map((r) => [r.key, cur[row.key] ?? ''])))}
            />
          ))}
        </div>
      </Modal>
    </>
  )
}

/** ENC-TSK-U41: one escalation's decision inside the phone bubble. Deny asks for its note in a sheet of its own. */
function BubbleDecision({ slots, id, note, onNote, deciding, onDeny, main }: {
  slots: DetailSlots
  id: string
  note: string
  onNote: (v: string) => void
  deciding: boolean
  onDeny: (() => Promise<void>) | undefined
  main: { label: string; disabled: boolean; run: () => void } | undefined
}) {
  const [asking, setAsking] = useState(false)
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    if (!(await copyText(id))) return
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }
  const sendDeny = async () => {
    await onDeny?.()
    setAsking(false)
  }
  return (
    <>
      {createPortal(
        <>
          <button type="button" className="ev2-bubble__btn" aria-label="Copy escalation id" onClick={() => void copy()}>
            {copied ? <Check className="ev2-bubble__small" aria-hidden="true" /> : <Copy className="ev2-bubble__small" aria-hidden="true" />}
          </button>
          <span className="ev2-bubble__space" />
          {onDeny && (
            <button type="button" className="ev2-bubble__btn ev2-bubble__pill" disabled={deciding} aria-haspopup="dialog" onClick={() => setAsking(true)}>Deny</button>
          )}
          {main && (
            <button type="button" className="ev2-bubble__btn ev2-bubble__pill ev2-bubble__pill--main" disabled={deciding || main.disabled} onClick={main.run}>{main.label}</button>
          )}
        </>,
        slots.bar,
      )}
      {asking && onDeny && (
        <PhoneSheet
          title="Why not, and what to do instead"
          className="ev2-esc__notesheet"
          onClose={() => setAsking(false)}
          footer={(
            <>
              <Button variant="normal" disabled={deciding} onClick={() => setAsking(false)}>Cancel</Button>
              <Button variant="danger" disabled={deciding || note.trim() === ''} onClick={() => void sendDeny()}>Deny</Button>
            </>
          )}
        >
          <textarea
            className="ev2-esc__textarea" rows={3} value={note} disabled={deciding} autoFocus
            aria-label="Guidance note" aria-describedby="ev2-esc-notehint" onChange={(event) => onNote(event.target.value)}
          />
          <p className="ev2-esc__notehint" id="ev2-esc-notehint">The asker reads this note. You need one to deny.</p>
        </PhoneSheet>
      )}
    </>
  )
}

interface BulkFlashItem {
  id: string
  type: 'success' | 'warning' | 'error'
  header: ReactNode
  content: ReactNode
  dismissible: boolean
}

/**
 * One compact result flash per escalation (io's gamma test on a phone: full receipts were a wall of JSON): a one-line
 * header with the outcome and the ID; the cockpit's own copy (describeReceipt / describeError) and the raw receipt sit
 * in a collapsed details block.
 */
function bulkFlashFor(result: DecisionResult<DecideReceipt>, row: EscalationRow, verdict: Verdict, notice: CockpitNotice | undefined): BulkFlashItem {
  if (result.state === 'ok' && result.outcome !== undefined) {
    const n = describeReceipt(row.card, verdict, result.outcome)
    return {
      id: row.key, type: 'success', dismissible: true,
      header: <TextWithIds text={`${verdict.type === 'approve' ? 'Approved' : 'Denied'} ${row.id}`} />,
      content: (
        <details className="ev2-esc__flashmore">
          <summary>Show receipt</summary>
          <div>{n.detail}</div>
          {n.receipt && <pre className="ev2-esc__payload ev2-esc__receipt">{n.receipt}</pre>}
        </details>
      ),
    }
  }
  const detail = notice?.detail ?? result.message ?? 'Decision failed'
  const conflict = result.state === 'conflict'
  return {
    id: row.key, type: conflict ? 'warning' : 'error', dismissible: true,
    header: <TextWithIds text={conflict ? `Conflict: ${row.id} stays in Pending for a second look` : `Not recorded: ${row.id}`} />,
    content: (
      <details className="ev2-esc__flashmore">
        <summary>Show details</summary>
        <div>{notice ? `${notice.header}. ` : ''}{detail}</div>
      </details>
    ),
  }
}

function BulkReviewItem({ row, note, onNote, onCopyToAll }: {
  row: EscalationRow
  note: string | undefined
  onNote: (v: string) => void
  onCopyToAll: () => void
}) {
  const [open, setOpen] = useState(false)
  const card = row.card
  const calls = card.proposedCalls ?? []
  return (
    <div className="ev2-esc__bulkitem" data-testid="bulk-item" data-key={row.key}>
      <div className="ev2-esc__focus-head">
        <RecordId id={row.id} className="ev2-esc__mono" /> <Tag code>{row.projectId}</Tag> <Tag>{row.kind.replace('_', ' ')}</Tag> <UrgencyBadge value={row.risk} title="Gate risk" />
      </div>
      <div className="ev2-esc__mono">
        <EscalationTarget row={row} /> <TextWithIds text={row.title} />
        {row.filedAgainst?.changed && <span className="ev2-esc__drift" title="The record changed after this was filed; review the computed diff">changed since filed</span>}
      </div>
      <button type="button" className="ev2-esc__idlink" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        {open ? 'Hide what is applied' : 'Show what is applied'}
      </button>
      {open && (
        <div className="ev2-esc__bulkpreview" data-testid="bulk-preview">
          {calls.map((c) => <ProposedCallPreview key={c.callHash} call={c} diff={card.diff} />)}
          {calls.length === 0 && card.diff && <DiffView diff={card.diff} />}
          {calls.length === 0 && !card.diff && <p className="ev2-esc__prose">This card carries no proposed call or computed diff; the hub applies its requested mutation: <TextWithIds text={row.title} />.</p>}
        </div>
      )}
      {note !== undefined && (
        <>
          <textarea
            className="ev2-esc__textarea" rows={2} value={note}
            placeholder="Why this is denied, and what to do instead…" aria-label={`Guidance note for ${row.id}`}
            onChange={(event) => onNote(event.target.value)}
          />
          <Button variant="link" disabled={note.trim() === ''} onClick={onCopyToAll}>Copy this note to all</Button>
        </>
      )}
    </div>
  )
}

/** The card's full data, read by the cockpit's modal and by the feed's reading pane (EscalationPane.tsx). */
export function EscalationDetail({ row, candidateId, onCandidate, disabled }: {
  row: EscalationRow
  candidateId: string | undefined
  onCandidate: (id: string) => void
  disabled: boolean
}) {
  const card = row.card
  const calls = card.proposedCalls ?? []
  const prompt = card.why?.summary ?? card.justification
  return (
    <div className="ev2-esc__detail">
      <KeyValuePairs
        columns={3}
        items={[
          { label: 'Status', value: <StatusPill status={row.status} kind="escalation" /> },
          { label: 'Kind', value: row.kind, mono: true },
          { label: 'Risk', value: <UrgencyBadge value={row.risk} title="Gate risk" /> },
          { label: 'Project', value: row.projectId, mono: true },
          { label: 'Target record', value: <EscalationTarget row={row} />, mono: true },
          { label: 'Requested by', value: <TextWithIds text={row.requestedBy} />, mono: true },
          { label: 'Expires', value: card.expiresAt ? `${card.expiresAt} (${card.onExpire})` : '—', mono: true },
          { label: 'Created', value: row.createdAt ?? '—', mono: true },
          { label: 'Decided by', value: <TextWithIds text={card.decision?.decider ?? '—'} />, mono: true },
        ]}
      />
      {prompt && (
        <Container header={<Header variant="h3">Justification</Header>}>
          <p className="ev2-esc__prose">{prompt}</p>
        </Container>
      )}
      {card.decision?.note && (
        <Container header={<Header variant="h3">Guidance returned</Header>}>
          <p className="ev2-esc__prose">{card.decision.note}</p>
        </Container>
      )}
      {row.filedAgainst?.changed && (
        <Alert type="info" header="The record changed after this was filed">
          Filed against version {row.filedAgainst.expectedVersion || '—'}; the record is now at version{' '}
          {row.filedAgainst.currentVersion || '—'}. The computed diff shows the record as it is now; you can still approve or deny.
        </Alert>
      )}
      {calls.map((c) => (
        <Container key={c.callHash} header={<Header variant="h3">Proposed call</Header>}>
          <ProposedCallPreview call={c} diff={card.diff} />
        </Container>
      ))}
      {calls.length === 0 && card.diff && (
        <Container header={<Header variant="h3">Computed diff</Header>}>
          <DiffView diff={card.diff} />
        </Container>
      )}
      {card.candidates && (
        <Container header={<Header variant="h3">Candidates (choose one to approve)</Header>}>
          <fieldset disabled={disabled || !row.decidable}>
            {card.candidates.map((c) => (
              <label key={c.id} className="ev2-esc__candidate">
                <input type="radio" name={`candidate-${row.key}`} value={c.id} checked={candidateId === c.id} onChange={() => onCandidate(c.id)} />{' '}
                {c.label}{c.rule ? ` (${c.rule})` : ''}
                {c.call ? <ProposedCallPreview call={c.call} diff={card.diff} /> : null}
              </label>
            ))}
          </fieldset>
        </Container>
      )}
      {card.evidence.length > 0 && (
        <Container header={<Header variant="h3">Evidence</Header>}>
          <ul>
            {card.evidence.map((e, i) => (
              <li key={`${e.ref}-${i}`}><span>{e.label}</span> <code><TextWithIds text={e.ref} /></code>{e.excerpt ? <div className="ev2-esc__prose">{e.excerpt}</div> : null}</li>
            ))}
          </ul>
        </Container>
      )}
    </div>
  )
}
