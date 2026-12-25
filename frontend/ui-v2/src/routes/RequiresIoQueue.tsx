/**
 * "Requires io" queue on the registry page (ENC-TSK-S84 slice 1). Pending proposals only: a row never shows
 * a component ID as existing. The suggested ID is labelled; the minted ID appears only in the results.
 */
import { Fragment, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Button, Flashbar, Modal, Select } from '../design-system'
import { Table } from '../components/StackedTable'
import { Tag } from '../components/Pill'
import { useCanExecute } from '../auth/useCan'
import { useApprovalQueue } from '@io-kit/approvals/react'
import type { Verdict } from '@io-kit/approvals'
import {
  COMPONENT_ID_PATTERN, MIN_REJECT_REASON, componentProposalAdapter,
  type ComponentFloor, type ComponentProposal, type ProposalPayload,
} from '../api/components'
import { floorClass } from './componentRegistry'
import { claimLines, conflictsOf, isManifest, needsClaims, plural } from './ownershipRules'
import { TextWithIds } from '../components/TextWithIds'

const FLOORS: ComponentFloor[] = ['code', 'external_deploy', 'documentation']
/** No component.approve ActionId exists in the manifest vocabulary; component.advance is the nearest decider gate. */
const DECIDE_GATE = 'component.advance'

interface Draft { id: string; floor: ComponentFloor; reason: string; claims?: string }
type Drafts = Record<string, Draft>

/** One path per line under its own label. A line wraps only after "/" or ":", never inside a word or at a hyphen (ENC-TSK-U84-0A). */
function PathGroup({ label, paths }: { label: string; paths: string[] }) {
  return (
    <span className="ev2-queue__pathgroup" role="group" aria-label={label}>
      <span className="ev2-queue__sug">{label}</span>
      {paths.map((path) => (
        <span key={path} className="ev2-queue__path">
          {(path.match(/[^/:]*[/:]|[^/:]+/g) ?? []).map((part, i) => <Fragment key={i}><span>{part}</span><wbr /></Fragment>)}
        </span>
      ))}
    </span>
  )
}

function draftFor(p: ComponentProposal): Draft {
  const f = floorClass(p.requested_minimum_transition_type ?? '')
  return { id: p.suggested_component_id ?? '', floor: (FLOORS as string[]).includes(f) ? (f as ComponentFloor) : 'code', reason: '' }
}

export function draftValid(verdict: Verdict, d: Draft, p?: ComponentProposal): boolean {
  if (verdict === 'reject') return d.reason.trim().length >= MIN_REJECT_REASON
  if (!COMPONENT_ID_PATTERN.test(d.id)) return false
  return !p || !needsClaims(p, d.floor) || claimLines(d.claims ?? '').length > 0
}

export function RequiresIoQueue() {
  const canDecide = useCanExecute(DECIDE_GATE)
  const q = useApprovalQueue(componentProposalAdapter)
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [drafts, setDrafts] = useState<Drafts>({})

  function open(v: Verdict) {
    setDrafts(Object.fromEntries(q.selectedItems.map((p) => [p.component_id, draftFor(p)])))
    setVerdict(v)
  }
  const patch = (k: string, d: Partial<Draft>) => setDrafts((cur) => ({ ...cur, [k]: { ...cur[k]!, ...d } }))
  const allValid = verdict !== null && q.selectedItems.length > 0 && q.selectedItems.every((p) => draftValid(verdict, drafts[p.component_id] ?? draftFor(p), p))

  async function confirm() {
    if (!verdict) return
    const v = verdict
    setVerdict(null)
    await q.decideSelected(v, (p): ProposalPayload => {
      const d = drafts[p.component_id] ?? draftFor(p)
      if (v === 'reject') return { verdict: 'reject', rejection_reason: d.reason.trim() }
      return {
        verdict: 'approve', component_id: d.id, required_transition_type: d.floor,
        ...(needsClaims(p, d.floor) ? { ownership_claims: claimLines(d.claims ?? '') } : {}),
      }
    })
  }

  const flash = q.results.map((r) => ({
    id: `${r.key}-${r.verdict}`,
    type: r.state === 'ok' ? 'success' : r.state === 'conflict' ? 'warning' : 'error',
    dismissible: true,
    header: r.state === 'ok'
      ? (r.verdict === 'approve' ? `Approved ${r.key}` : `Rejected ${r.key}`)
      : `${r.verdict === 'approve' ? 'Approve' : 'Reject'} not applied: ${r.key}`,
    content: r.state === 'ok'
      ? (r.verdict === 'approve' ? <TextWithIds text={`Minted component ID ${r.outcome?.component_id ?? '(see registry)'}`} /> : 'Proposal rejected; no component was created.')
      : `${r.status ?? ''} ${(r.message ?? '').split('\n').join('; ')}`.trim() + (r.state === 'conflict' ? '. The row stays in the queue.' : ''),
  }))

  const columns = [
    { id: 'name', header: 'Proposed name', cell: (p: ComponentProposal) => (
      <span>
        {p.component_name}<br />
        {isManifest(p)
          ? <span className="ev2-queue__sug">Repository manifest: <code>{p.repo}</code>, {plural(p.changes?.length ?? 0, 'component')}</span>
          : <span className="ev2-queue__sug">Suggested ID: <code><TextWithIds text={p.suggested_component_id ?? 'none'} /></code> (suggestion, not yet minted)</span>}
        <br /><Link to="/component-registry/proposals/$ref" params={{ ref: p.component_id }} className="ev2-own__review">Review files and conflicts</Link>
        {conflictsOf(p).length > 0 && <div className="ev2-queue__err">{plural(conflictsOf(p).length, 'conflict')}</div>}
      </span>
    ) },
    { id: 'project', header: 'Project', cell: (p: ComponentProposal) => <Tag code>{p.project_id}</Tag> },
    { id: 'category', header: 'Category', cell: (p: ComponentProposal) => (isManifest(p) || p.category) && <Tag>{isManifest(p) ? 'manifest' : p.category}</Tag> },
    { id: 'floor', header: 'Requested floor', cell: (p: ComponentProposal) => <Tag>{isManifest(p) ? 'per component' : floorClass(p.requested_minimum_transition_type ?? '') || 'none'}</Tag> },
    { id: 'paths', header: 'Claims or source paths', cell: (p: ComponentProposal) => {
      const claims = p.ownership_claims ?? []
      const paths = claims.length ? claims : Object.values(p.source_paths ?? {})
      return (
        <span className="ev2-queue__paths">
          {isManifest(p) ? 'See review' : paths.length ? <PathGroup label={claims.length ? 'Claims' : 'Source paths'} paths={paths} /> : 'none'}
          {p.required_checks?.length ? <PathGroup label="Required checks" paths={p.required_checks} /> : null}
        </span>
      )
    } },
    { id: 'session', header: 'Proposed by', cell: (p: ComponentProposal) => <TextWithIds text={p.proposing_agent_session_id ?? 'none'} /> },
    { id: 'when', header: 'Proposed', cell: (p: ComponentProposal) => (p.proposed_at ?? '').replace('T', ' ').slice(0, 16) || 'none' },
  ]

  if (!q.loading && !q.loadError && q.items.length === 0 && q.results.length === 0) return null
  const n = q.selectedItems.length
  // A manifest is judged by its files, so it is approved only where they are shown; a conflict is never approved.
  const blocked = q.selectedItems.some(isManifest)
    ? 'A repository manifest is approved on its own review page.'
    : q.selectedItems.some((p) => conflictsOf(p).length > 0)
      ? 'Approve is off because a selected proposal has a claim conflict.'
      : null
  return (
    <section className="ev2-queue" aria-label="Requires io">
      <h2 className="ev2-reg__h2">Requires io {q.items.length > 0 && <span className="ev2-reg__segcount">{q.items.length}</span>}</h2>
      {flash.length > 0 && <Flashbar items={flash} />}
      {q.loadError && <div className="ev2-queue__err">Could not load proposals: {q.loadError}</div>}
      <div className="ev2-queue__bar">
        <Button variant="primary" disabled={!canDecide || n === 0 || q.progress.running || blocked !== null} onClick={() => open('approve')}>Approve{n > 0 ? ` (${n})` : ''}</Button>
        <Button variant="normal" disabled={!canDecide || n === 0 || q.progress.running} onClick={() => open('reject')}>Reject{n > 0 ? ` (${n})` : ''}</Button>
        {q.progress.running && <span>Deciding {q.progress.done} of {q.progress.total}…</span>}
        {blocked && <span className="ev2-queue__err">{blocked}</span>}
        {!canDecide && <span className="ev2-queue__sug">Deciding needs execute permission.</span>}
      </div>
      <Table
        columnDefinitions={columns}
        items={q.loading ? [] : q.items}
        trackBy="component_id"
        selectionType="multi"
        selectedItems={q.selectedItems}
        onSelectionChange={({ detail }: { detail: { selectedItems: ComponentProposal[] } }) => q.setSelection(detail.selectedItems.map((i) => i.component_id))}
        empty={q.loading ? 'Loading proposals…' : 'No pending proposals.'}
      />
      <Modal
        visible={verdict !== null}
        header={verdict === 'approve' ? `Approve ${n} proposal${n === 1 ? '' : 's'}` : `Reject ${n} proposal${n === 1 ? '' : 's'}`}
        size="large"
        onDismiss={() => setVerdict(null)}
        footer={(
          <div className="ev2-queue__bar">
            <Button variant="normal" onClick={() => setVerdict(null)}>Cancel</Button>
            <Button variant="primary" disabled={!allValid} onClick={() => void confirm()}>
              {verdict === 'approve' ? 'Approve each' : 'Reject each'}
            </Button>
          </div>
        )}
      >
        <p>Each proposal is decided on its own, with its own request.</p>
        {q.selectedItems.map((p) => {
          const d = drafts[p.component_id] ?? draftFor(p)
          return (
            <div key={p.component_id} className="ev2-queue__item">
              <strong>{p.component_name}</strong>
              {verdict === 'approve' ? (
                <>
                  <label>Component ID<input className="ev2-queue__input" aria-label={`Component ID for ${p.component_name}`} value={d.id} onChange={(e) => patch(p.component_id, { id: e.target.value })} /></label>
                  {!COMPONENT_ID_PATTERN.test(d.id) && <span className="ev2-queue__err">Must match comp-[a-z0-9][a-z0-9-]*</span>}
                  <label>Floor
                    <Select
                      selectedOption={{ label: d.floor, value: d.floor }}
                      options={FLOORS.map((f) => ({ label: f, value: f }))}
                      onChange={({ detail }: { detail: { selectedOption: { value: string } } }) => patch(p.component_id, { floor: detail.selectedOption.value as ComponentFloor })}
                    />
                  </label>
                  {needsClaims(p, d.floor) && (
                    <>
                      <label>Claims, one per line<textarea className="ev2-queue__input" rows={3} aria-label={`Claims for ${p.component_name}`} autoCapitalize="off" autoCorrect="off" spellCheck={false} placeholder="owner/repo:dir/**" value={d.claims ?? ''} onChange={(e) => patch(p.component_id, { claims: e.target.value })} /></label>
                      {claimLines(d.claims ?? '').length === 0 && <span className="ev2-queue__err">A code component needs at least one claim.</span>}
                    </>
                  )}
                </>
              ) : (
                <>
                  <label>Reason<textarea className="ev2-queue__input" rows={2} aria-label={`Reason for ${p.component_name}`} value={d.reason} onChange={(e) => patch(p.component_id, { reason: e.target.value })} /></label>
                  {d.reason.trim().length < MIN_REJECT_REASON && <span className="ev2-queue__err">At least {MIN_REJECT_REASON} characters.</span>}
                </>
              )}
            </div>
          )
        })}
      </Modal>
    </section>
  )
}
