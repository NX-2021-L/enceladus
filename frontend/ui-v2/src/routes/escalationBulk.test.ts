import { describe, expect, it, vi } from 'vitest'
import type { GateCard } from '@io-kit/gates'
import { batchOrder, bulkBlockReason, bulkEligible, escalationAdapter, hubVerdict, reviewOrder } from './escalationCockpit'
import { toEscalationRows } from './escalationRows'

/** ENC-TSK-T44: bulk eligibility (D-02, D-12), batch and review order (D-01, D-06), and the escalation adapter (§5). */
const NOW = Date.parse('2026-12-21T12:00:00Z')
const card = (o: Partial<GateCard> & Record<string, unknown>): GateCard => ({
  id: 'ENC-ESC-1', project_id: 'enceladus', kind: 'escalation', family: 'decision', risk: 'high', state: 'pending',
  subject: { record_id: 'ENC-TSK-1', project: 'enceladus', version: '3' }, etag: '"e1"', evidence: [],
  createdAt: '2026-12-21T10:00:00Z', expiresAt: '2026-12-24T10:00:00Z', requiredAuth: 'interactive_human', ...o,
}) as unknown as GateCard
const row = (o: Partial<GateCard> & Record<string, unknown> = {}) => toEscalationRows([card(o)], NOW)[0]!
const call = (over: Record<string, unknown> = {}) => ({
  capability: 'tracker.set_status', method: 'PATCH', path: '/api/v1/tracker/enceladus/task/ENC-TSK-1', args: { status: 'closed' },
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }, ifMatch: 'v3', callHash: 'abc', ...over,
})

describe('title (ENC-TSK-U96)', () => {
  const title = (mutation_type: string, payload: Record<string, unknown> = {}, own?: string) => row({ mutation_type, payload, title: own }).title
  it('says what is asked, from the mutation type and the target', () => {
    expect(title('delivery_lease', { repo: 'a/b' })).toBe('Delivery lease for ENC-TSK-1 on a/b')
    expect(title('delivery_lease', { repo: 'a/b', merge_when_green: true })).toBe('Delivery lease for ENC-TSK-1 on a/b, may merge on its own')
    expect(title('direct_state_override', { target_status: 'merged-main' })).toBe('Set ENC-TSK-1 to merged main, skipping the usual steps')
    expect(title('deploy_arc_change', { new_deploy_arc_type: 'no_code' })).toBe('Change how ENC-TSK-1 is closed to no_code')
    expect(title('repo_add', { repo: 'a/b' })).toBe('Add the private repository a/b')
    expect(title('repo_add', { repo: 'a/b', private: false })).toBe('Add the public repository a/b')
    expect(title('repo_add', { repo: 'a/b', grant_write: true })).toBe('Let agents open pull requests in a/b')
  })
  it('gives a type it does not know its own name in words, never the bare id', () => {
    expect(title('lane_hand_over')).toBe('Lane hand over for ENC-TSK-1')
    expect(title('repo_add')).toBe('Repo add for ENC-TSK-1')
  })
  it('replaces the titles the hub fills in and keeps one that somebody wrote', () => {
    expect(title('delivery_lease', {}, 'ENC-ESC-1')).toBe('Delivery lease for ENC-TSK-1')
    expect(title('delivery_lease', {}, 'delivery_lease on ENC-TSK-1')).toBe('Delivery lease for ENC-TSK-1')
    expect(title('delivery_lease', {}, 'Lease for the rehearsals')).toBe('Lease for the rehearsals')
    expect(row({ proposedCalls: [call()] as never }).title).toBe('tracker.set_status')
  })
})

describe('bulkEligible', () => {
  it('admits a pending, decidable decision card, at high and critical risk too (D-01)', () => {
    expect(bulkEligible(row(), true)).toBe(true)
    expect(bulkEligible(row({ risk: 'critical' }), true, 'approve')).toBe(true)
    expect(bulkEligible(row({ risk: 'high' }), true, 'reject')).toBe(true)
    expect(bulkEligible(row({ proposedCalls: [call()] } as never), true)).toBe(true)
    // legacy strict mutation_type cards carry none of the destructive signals and stay eligible (D-02)
    expect(bulkEligible(row({ kind: 'reconciliation', mutation_type: 'direct_state_override', target_record_id: 'ENC-TSK-1', payload: { target_status: 'closed' } } as never), true)).toBe(true)
  })

  it('excludes candidates, acknowledge-only, non-pending and no-permission rows', () => {
    expect(bulkBlockReason(row({ candidates: [{ id: 'a', label: 'A' }] } as never), true)).toBe('has candidates')
    expect(bulkBlockReason(row({ kind: 'notice', family: 'notification' } as never), true)).toBe('acknowledge-only')
    expect(bulkBlockReason(row({ state: 'decided', decision: { decision: 'approve' } } as never), true)).toBe('not pending')
    expect(bulkBlockReason(row({ state: 'expired' } as never), true)).toBe('not pending')
    expect(bulkBlockReason(row(), false)).toBe('not decidable here')
    expect(bulkBlockReason(row({ etag: undefined } as never), true)).toBe('not decidable here')
  })

  it('excludes cards the hub derives at read time: a paused approval DRV-PA and a stale lock DRV-SL', () => {
    expect(bulkBlockReason(row({ id: 'DRV-PA-1', kind: 'tool_call', derived: true, source: 'github_actions' } as never), true)).toBe('derived')
    expect(bulkBlockReason(row({ id: 'DRV-SL-ENC-TSK-1', kind: 'stale_lock', family: 'decision', derived: true } as never), true)).toBe('derived')
    expect(bulkBlockReason(row({ id: 'DRV-PA-2', kind: 'tool_call' } as never), true)).toBe('derived')
    // a stored tool_call or reconciliation record is decided by the hub like any escalation
    expect(bulkEligible(row({ id: 'TC-200', kind: 'tool_call' } as never), true)).toBe(true)
    expect(bulkEligible(row({ kind: 'reconciliation' } as never), true)).toBe(true)
  })

  it('excludes destructive cards: destructiveHint, DELETE, irreversible blast radius, step_up (D-02)', () => {
    const destructive = call({ annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false } })
    expect(bulkBlockReason(row({ proposedCalls: [call(), destructive] } as never), true)).toBe('destructive call')
    expect(bulkBlockReason(row({ proposedCalls: [call({ method: 'DELETE' })] } as never), true)).toBe('DELETE call')
    expect(bulkBlockReason(row({ blastRadius: { irreversible: true } } as never), true)).toBe('irreversible')
    expect(bulkEligible(row({ blastRadius: { irreversible: false } } as never), true)).toBe(true)
    expect(bulkBlockReason(row({ requiredAuth: 'step_up' }), true)).toBe('step-up')
    expect(bulkBlockReason(row({ mutation_type: 'repo_add', payload: { repo: 'a/b', grant_write: true } } as never), true)).toBe('repository card')
  })
})

describe('order', () => {
  const rows = toEscalationRows([
    card({ id: 'C', createdAt: '2026-12-21T10:03:00Z', risk: 'low' }),
    card({ id: 'A', createdAt: '2026-12-21T10:01:00Z', risk: 'medium' }),
    card({ id: 'B', createdAt: '2026-12-21T10:02:00Z', risk: 'critical' }),
    card({ id: 'D', createdAt: '2026-12-21T10:04:00Z', risk: 'high' }),
  ], NOW)

  it('batches in createdAt order (D-06)', () => {
    expect(batchOrder(rows).map((r) => r.id)).toEqual(['A', 'B', 'C', 'D'])
  })

  it('reviews critical and high first, then createdAt (D-01)', () => {
    expect(reviewOrder(rows).map((r) => r.id)).toEqual(['B', 'D', 'A', 'C'])
  })
})

describe('escalation adapter', () => {
  it('maps the queue verdicts to hub verdicts: reject is a deny carrying its note', () => {
    expect(hubVerdict('approve', 'x')).toEqual({ type: 'approve' })
    expect(hubVerdict('reject', 'not now')).toMatchObject({ type: 'deny', reason: 'not now' })
  })

  it('keys by row and versions by the card etag', () => {
    const r = row()
    expect(escalationAdapter.key(r)).toBe('enceladus/ENC-ESC-1')
    expect(escalationAdapter.version(r)).toBe('"e1"')
  })

  it('a card that cannot be decided from here becomes an ApprovalDecisionError with the cockpit copy', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await expect(escalationAdapter.decide(row({ etag: undefined } as never), 'approve', '')).rejects.toMatchObject({
      name: 'EscalationDecisionError', status: 0, notice: { type: 'error', header: 'Decision was not recorded' },
    })
    spy.mockRestore()
  })
})
