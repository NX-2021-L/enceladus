/** /component-registry/proposals/$ref: review one proposal (push-notification deep link). ENC-TSK-S84 slice 2. */
import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from '@tanstack/react-router'
import { Alert, Button, Modal } from '../design-system'
import { PageHeader } from '../components/PageHeader'
import { Tag } from '../components/Pill'
import { useCanExecute } from '../auth/useCan'
import { useApprovalQueue } from '@io-kit/approvals/react'
import type { Verdict } from '@io-kit/approvals'
import { useDocumentTitle } from '../hooks/useDocumentTitle'
import {
  COMPONENT_ID_PATTERN, MIN_REJECT_REASON, componentProposalAdapter, getProposal,
  type ComponentFloor, type ComponentProposal, type ProposalPayload,
} from '../api/components'
import { floorClass } from './componentRegistry'
import './componentRegistry.css'
import { OwnershipNotices, OwnershipSummary } from './OwnershipReview'
import { claimLines, conflictsOf, isManifest, needsClaims, plural } from './ownershipRules'
import { RecordId } from '../components/RecordId'
import { CopyIdButton } from '../components/CopyIdButton'
import { TextWithIds } from '../components/TextWithIds'

const FLOORS: ComponentFloor[] = ['code', 'external_deploy', 'documentation']

export function ProposalReviewRoute() {
  const { ref = '' } = useParams({ strict: false }) as { ref?: string }
  useDocumentTitle('Proposal review')
  const canDecide = useCanExecute('component.advance')
  const adapter = useMemo(() => ({ ...componentProposalAdapter, list: async () => [await getProposal(ref)] }), [ref])
  const q = useApprovalQueue(adapter)
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [id, setId] = useState('')
  const [floor, setFloor] = useState<ComponentFloor>('code')
  const [reason, setReason] = useState('')
  const [claims, setClaims] = useState('')
  const p: ComponentProposal | undefined = q.items[0]

  useEffect(() => { if (p) q.setSelection([p.component_id]) }, [p?.component_id, p?.version]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!p) return
    setId(p.suggested_component_id ?? '')
    const f = floorClass(p.requested_minimum_transition_type ?? '')
    setFloor((FLOORS as string[]).includes(f ?? '') ? (f as ComponentFloor) : 'code')
    setClaims('')
  }, [p?.component_id, p?.version]) // eslint-disable-line react-hooks/exhaustive-deps

  const last = q.results[q.results.length - 1]
  const decided = last?.state === 'ok'
  const manifest = !!p && isManifest(p)
  const conflicts = p ? conflictsOf(p).length : 0
  const askClaims = !!p && needsClaims(p, floor)
  const settled = decided || (!!p?.proposal_status && p.proposal_status !== 'pending')
  const valid = verdict === 'approve'
    ? manifest || (COMPONENT_ID_PATTERN.test(id) && (!askClaims || claimLines(claims).length > 0))
    : reason.trim().length >= MIN_REJECT_REASON

  async function confirm() {
    if (!verdict) return
    const v = verdict
    setVerdict(null)
    const results = await q.decideSelected(v, (): ProposalPayload => {
      if (v === 'reject') return { verdict: 'reject', rejection_reason: reason.trim() }
      if (manifest) return { verdict: 'approve', manifest: true }
      return { verdict: 'approve', component_id: id, required_transition_type: floor, ...(askClaims ? { ownership_claims: claimLines(claims) } : {}) }
    })
    // A refusal can mean the registry moved: read the proposal again so its conflicts are current.
    if (results.some((r) => r.state !== 'ok')) await q.reload()
  }

  return (
    <div className="ev2-page">
      <PageHeader title={p?.component_name ?? 'Proposal review'} description={<>{ref} <CopyIdButton id={ref} /></>} />
      {q.loadError && <Alert type="error" header="Could not load the proposal">{q.loadError}</Alert>}
      {last && last.state === 'ok' && (
        <Alert type="success" header={<TextWithIds text={last.verdict !== 'approve' ? 'Rejected. No component was created.'
          : last.outcome?.components
            ? `Approved. Applied to ${plural(last.outcome.components.length, 'component')}.`
            : `Approved. Minted component ID ${last.outcome?.component_id ?? '(see registry)'}`} />}
        >
          {last.outcome?.components && <ul className="ev2-own__paths">{last.outcome.components.map((c) => <li key={c.component_id}><RecordId id={c.component_id} className="" /> ({c.action === 'create' ? 'created' : 'claims changed'})</li>)}</ul>}
        </Alert>
      )}
      {last && last.state !== 'ok' && (
        <Alert type={last.state === 'conflict' ? 'warning' : 'error'} header="Not applied">
          <ul className="ev2-own__list">{(last.message ?? `Request failed (${last.status ?? 'no status'})`).split('\n').map((m, i) => <li key={i}>{m}</li>)}</ul>
          {last.state === 'conflict' && <span>The proposal below is read again.</span>}
        </Alert>
      )}
      {p && p.proposal_status && p.proposal_status !== 'pending' && !decided && (
        <Alert type="info" header={`This proposal is already ${p.proposal_status}`} />
      )}
      {p && <OwnershipNotices p={p} />}
      {p && (
        <div className="ev2-queue__bar ev2-own__decide" role="group" aria-label="Decide">
          <Button variant="primary" disabled={!canDecide || settled || q.progress.running || conflicts > 0} onClick={() => setVerdict('approve')}>Approve</Button>
          <Button variant="normal" disabled={!canDecide || settled || q.progress.running} onClick={() => { setReason(''); setVerdict('reject') }}>Reject</Button>
          {conflicts > 0 && !settled && <span className="ev2-queue__err">Approve is off because this proposal claims files that another claim already covers.</span>}
          {!canDecide && <span className="ev2-queue__sug">Deciding needs execute permission.</span>}
        </div>
      )}
      {p && <OwnershipSummary key={`${p.component_id}@${p.version}`} p={p} />}
      {p && (
        <section className="ev2-reg__section">
          {!manifest && <p>Suggested ID: <code><TextWithIds text={p.suggested_component_id ?? 'none'} /></code> (suggestion, not yet minted)</p>}
          <p><Tag code>{p.project_id}</Tag>{manifest ? <> <Tag>repository manifest</Tag></> : <>{p.category ? <> <Tag>{p.category}</Tag></> : null} <Tag>{floorClass(p.requested_minimum_transition_type ?? '') || 'no floor'}</Tag></>}</p>
          {!manifest && <p className="ev2-queue__paths">Source paths: {Object.values(p.source_paths ?? {}).join(', ') || 'none'}</p>}
          <p>Proposed by <TextWithIds text={p.proposing_agent_session_id ?? 'unknown'} /> at {(p.proposed_at ?? '').replace('T', ' ').slice(0, 16) || 'unknown'}</p>
        </section>
      )}
      <Link to="/component-registry" className="ev2-reg__back">Back to the registry</Link>
      <Modal
        visible={verdict !== null}
        header={verdict === 'approve' ? (manifest ? 'Approve repository manifest' : 'Approve proposal') : manifest ? 'Reject repository manifest' : 'Reject proposal'}
        onDismiss={() => setVerdict(null)}
        footer={(
          <div className="ev2-queue__bar">
            <Button variant="normal" onClick={() => setVerdict(null)}>Cancel</Button>
            <Button variant="primary" disabled={!valid} onClick={() => void confirm()}>{verdict === 'approve' ? 'Approve' : 'Reject'}</Button>
          </div>
        )}
      >
        {verdict === 'approve' && manifest ? (
          <p>This approves every change to <code>{p?.repo}</code> at once: {plural(p?.changes?.length ?? 0, 'component')}. If one is refused, none is applied.</p>
        ) : verdict === 'approve' ? (
          <>
            <label>Component ID<input className="ev2-queue__input" aria-label="Component ID" value={id} onChange={(e) => setId(e.target.value)} /></label>
            {!COMPONENT_ID_PATTERN.test(id) && <span className="ev2-queue__err">Must match comp-[a-z0-9][a-z0-9-]*</span>}
            <label>Floor
              <select className="ev2-queue__input" aria-label="Floor" value={floor} onChange={(e) => setFloor(e.target.value as ComponentFloor)}>{FLOORS.map((f) => <option key={f}>{f}</option>)}</select>
            </label>
            {askClaims && (
              <>
                <label>Claims, one per line<textarea className="ev2-queue__input" rows={4} aria-label="Claims" autoCapitalize="off" autoCorrect="off" spellCheck={false} placeholder="owner/repo:dir/**" value={claims} onChange={(e) => setClaims(e.target.value)} /></label>
                {claimLines(claims).length === 0 && <span className="ev2-queue__err">A code component needs at least one claim.</span>}
              </>
            )}
          </>
        ) : (
          <>
            <label>Reason<textarea className="ev2-queue__input" rows={3} aria-label="Reason" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
            {reason.trim().length < MIN_REJECT_REASON && <span className="ev2-queue__err">At least {MIN_REJECT_REASON} characters.</span>}
          </>
        )}
      </Modal>
    </div>
  )
}
