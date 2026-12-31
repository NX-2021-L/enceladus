/**
 * DVP-TSK-A20: row model of the restored escalations cockpit, adapted from the pre-970
 * escalationRows.ts to @io-kit/gates GateCards (any kind, any project). Pure functions only.
 */
import type { GateCard } from '@io-kit/gates'

export type EscalationBucket = 'pending' | 'deploys' | 'approved' | 'denied' | 'all'

export interface EscalationRow {
  key: string
  id: string
  projectId: string
  kind: string
  risk: string
  state: string
  status: string
  title: string
  targetRecordId: string
  requestedBy: string
  expiresAt: string | undefined
  expiresLabel: string
  createdAt: string | undefined
  ageLabel: string
  bucket: Exclude<EscalationBucket, 'all' | 'deploys'> | 'closed'
  /** A deploy that waits at GitHub. io approves it there, so it has a tab of its own (ENC-TSK-V26). */
  waitingDeploy: boolean
  decidable: boolean
  /** Filing-time drift (hub diff.filed_against, ENC-TSK-R50). Informational: it never blocks a verdict. */
  filedAgainst: FiledAgainst | undefined
  card: GateCard
}

export interface FiledAgainst {
  expectedVersion: string
  currentVersion: string
  changed: boolean
}

/** The hub's diff carries `filed_against` next to the kit GateDiff fields; read it defensively. */
export function filedAgainstOf(card: GateCard): FiledAgainst | undefined {
  const raw = (card.diff as unknown as { filed_against?: Record<string, unknown> } | undefined)?.filed_against
  if (raw === null || typeof raw !== 'object') return undefined
  return {
    expectedVersion: String(raw.expected_version ?? ''),
    currentVersion: String(raw.current_sync_version ?? ''),
    changed: raw.changed === true,
  }
}

function requesterOf(card: GateCard): string | undefined {
  const session = (card as GateCard & { requested_by?: { session_id?: unknown } }).requested_by?.session_id
  return typeof session === 'string' && session !== '' ? session : undefined
}

const MIN = 60_000
const HOUR = 60 * MIN
const DAY = 24 * HOUR

export function ageLabel(iso: string | undefined, now: number): string {
  const t = iso ? Date.parse(iso) : NaN
  if (Number.isNaN(t)) return '—'
  const d = Math.max(0, now - t)
  if (d < MIN) return '<1m'
  if (d < HOUR) return `${Math.floor(d / MIN)}m`
  if (d < DAY) return `${Math.floor(d / HOUR)}h`
  return `${Math.floor(d / DAY)}d`
}

export function expiryLabel(iso: string | undefined, now: number): string {
  const t = iso ? Date.parse(iso) : NaN
  if (Number.isNaN(t)) return '—'
  const d = t - now
  if (d <= 0) return 'expired'
  if (d < HOUR) return `in ${Math.max(1, Math.floor(d / MIN))}m`
  if (d < DAY) return `in ${Math.floor(d / HOUR)}h`
  return `in ${Math.floor(d / DAY)}d`
}

export function statusOf(card: GateCard): string {
  if (card.state === 'decided') {
    const d = card.decision?.decision
    return d === 'deny' ? 'denied' : d === 'approve' ? 'approved' : 'decided'
  }
  return card.state === 'pending' ? 'requested' : card.state
}

export function bucketOf(card: GateCard): EscalationRow['bucket'] {
  if (card.state === 'pending' || card.state === 'snoozed') return 'pending'
  if (card.state === 'decided') return card.decision?.decision === 'deny' ? 'denied' : 'approved'
  return 'closed'
}

/** The hub builds these cards from GitHub's own list of paused runs; there is no record to decide here. */
function isWaitingDeploy(card: GateCard): boolean {
  return bucketOf(card) === 'pending' && cardId(card).startsWith('DRV-PA-')
}

export function cardId(card: GateCard): string {
  return card.id ?? card.item_id ?? card.title ?? card.subject.record_id
}

/** ENC-TSK-U96: what a card asks, short enough for a list, from its mutation type and target; undefined for a card without one. */
function requestTitle(card: GateCard): string | undefined {
  const { mutation_type: type, payload } = card as GateCard & { mutation_type?: unknown; payload?: unknown }
  if (typeof type !== 'string' || type === '') return undefined
  const p = (payload ?? {}) as Record<string, unknown>
  const target = card.subject.record_id
  const words = (v: string) => v.replace(/[_.-]+/g, ' ').trim()
  // A title may not say less than the card, since the bulk review shows only the title: the merge right, an open
  // repository, skipped steps and the new rules belong in it.
  if (type === 'delivery_lease') {
    return `Delivery lease for ${target}${typeof p.repo === 'string' ? ` on ${p.repo}` : ''}${p.merge_when_green === true ? ', may merge on its own' : ''}`
  }
  if (type === 'direct_state_override' && typeof p.target_status === 'string') return `Set ${target} to ${words(p.target_status)}, skipping the usual steps`
  if (type === 'deploy_arc_change') return `Change how ${target} is closed${typeof p.new_deploy_arc_type === 'string' ? ` to ${p.new_deploy_arc_type}` : ''}`
  if (type === 'repo_add' && typeof p.repo === 'string' && p.grant_write === true) return `Let agents open pull requests in ${p.repo}`
  if (type === 'repo_add' && typeof p.repo === 'string') return `Add the ${p.private === false ? 'public' : 'private'} repository ${p.repo}`
  const name = words(type)
  return `${name.charAt(0).toUpperCase()}${name.slice(1)} for ${target}`
}

/** The hub fills an untitled card's title with its id or with "<mutation_type> on <target>"; neither is what someone wrote. */
function titleOf(card: GateCard, id: string): string {
  const type = (card as GateCard & { mutation_type?: unknown }).mutation_type
  const filled = [id, card.item_id, `${type} on ${card.subject.record_id}`]
  const own = card.title && !filled.includes(card.title) ? card.title : undefined
  return own ?? requestTitle(card) ?? card.proposedCalls?.[0]?.capability ?? card.why?.summary ?? id
}

export function toEscalationRows(cards: readonly GateCard[], now: number = Date.now()): EscalationRow[] {
  const rows = cards.map((card): EscalationRow => {
    const id = cardId(card)
    const projectId = card.project_id ?? card.subject.project ?? '—'
    return {
      key: `${projectId}/${id}`,
      id,
      projectId,
      kind: card.kind,
      risk: card.risk,
      state: card.state,
      status: statusOf(card),
      title: titleOf(card, id),
      targetRecordId: card.subject.record_id,
      requestedBy: card.requestedBy ?? card.sourcePrincipal ?? requesterOf(card) ?? '—',
      expiresAt: card.expiresAt,
      expiresLabel: expiryLabel(card.expiresAt, now),
      createdAt: card.createdAt,
      ageLabel: ageLabel(card.createdAt, now),
      bucket: bucketOf(card),
      waitingDeploy: isWaitingDeploy(card),
      decidable:
        (card.state === 'pending' || card.state === 'snoozed') &&
        card.etag !== undefined && card.id !== undefined && card.project_id !== undefined,
      filedAgainst: filedAgainstOf(card),
      card,
    }
  })
  // Pending: soonest expiry first (undecided gates that lapse first lead); terminal: newest first.
  const when = (r: EscalationRow) => Date.parse(r.card.decision?.decidedAt ?? r.createdAt ?? '') || 0
  return rows.sort((a, b) => {
    if ((a.bucket === 'pending') !== (b.bucket === 'pending')) return a.bucket === 'pending' ? -1 : 1
    if (a.bucket === 'pending') {
      const ea = a.expiresAt ? Date.parse(a.expiresAt) : Infinity
      const eb = b.expiresAt ? Date.parse(b.expiresAt) : Infinity
      return ea - eb
    }
    return when(b) - when(a)
  })
}

export function countByBucket(rows: readonly EscalationRow[]): Record<EscalationBucket, number> {
  const c: Record<EscalationBucket, number> = { pending: 0, deploys: 0, approved: 0, denied: 0, all: rows.length }
  for (const r of rows) if (r.waitingDeploy) c.deploys += 1
  else if (r.bucket === 'pending' || r.bucket === 'approved' || r.bucket === 'denied') c[r.bucket] += 1
  return c
}

export function filterRows(rows: readonly EscalationRow[], bucket: EscalationBucket): EscalationRow[] {
  if (bucket === 'all') return [...rows]
  if (bucket === 'deploys') return rows.filter((r) => r.waitingDeploy)
  return rows.filter((r) => r.bucket === bucket && !r.waitingDeploy)
}
