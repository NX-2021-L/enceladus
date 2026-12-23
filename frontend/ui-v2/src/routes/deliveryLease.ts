/**
 * ENC-TSK-T66-0G (BRD DOC-DAA271DB76AF, T-9 / A-14): io ends a delivery lease from the escalation page.
 *
 * The lease is written only by io's approval of a mutation_type delivery_lease card; the two routes below
 * only read it and end it (coordination_api, ENC-TSK-T66-0A):
 *   GET  /api/v1/coordination/delivery-leases?repo=owner/name[&session_id=ENC-SES-...]
 *   POST /api/v1/coordination/delivery-leases/revoke   {"repo": "owner/name"}   (io's human sign-in only)
 *
 * Both go through gateFetch, the escalation page's own signed-in fetch: it strips the '/api/v1' prefix
 * before auth.authFetch (which adds its own), so a path written in full never doubles it, and it sends
 * the HttpOnly cookie. Nothing here reads, stores or forwards a token; the backend refuses anyone who is
 * not io. Pure functions plus the two fetches; the page piece is DeliveryLeasePanel.tsx.
 */
import type { GateCard } from '@io-kit/gates'
import { gateFetch } from './GateInboxPanel'

const LEASES_PATH = '/api/v1/coordination/delivery-leases'
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/

/** What the public read returns: no email, approver and revoker read "io". */
export interface LeaseView {
  repo?: string
  session_id?: string
  approved_at?: string
  granted_at?: string
  deadline?: string
  ttl_days?: number
  escalation_id?: string
  lease_seq?: number
  revoked_at?: string
  last_revoked_at?: string
  merge_when_green?: boolean
  approved_by?: string
  revoked_by?: string
}

/** none: no lease on the repo. active: io can end it. ended: io ended it. expired: the deadline passed.
 *  session_ended: the session the lease names has retired. */
export type LeaseState = 'none' | 'active' | 'ended' | 'expired' | 'session_ended'

export interface LeaseRead {
  lease: LeaseView | null
  /** The check for the lease's own session, when the lease still looked live: false means the session is gone. */
  sessionLive: boolean
}

export class LeaseRouteError extends Error {
  readonly status: number
  readonly code: string
  constructor(message: string, status: number, code: string) {
    super(message)
    this.name = 'LeaseRouteError'
    this.status = status
    this.code = code
  }
}

function objectOf(value: unknown): Record<string, unknown> | undefined {
  let v = value
  if (typeof v === 'string') {
    try { v = JSON.parse(v) } catch { return undefined }
  }
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined
}

/**
 * The repo of an APPROVED delivery_lease card, else null. Any other kind of card, and a card io has not
 * approved (pending, denied, expired), has no lease to end, so the page shows nothing for it.
 */
export function leaseRepoOf(card: GateCard): string | null {
  const c = card as GateCard & { mutation_type?: unknown; payload?: unknown }
  if (c.mutation_type !== 'delivery_lease') return null
  if (card.state !== 'decided' || card.decision?.decision !== 'approve') return null
  const requested = objectOf(objectOf((card.diff as unknown as { after?: unknown } | undefined)?.after)?.delivery_lease)
  const repo = objectOf(c.payload)?.repo ?? requested?.repo ?? objectOf((card.diff as unknown as { requested?: unknown } | undefined)?.requested)?.repo
  return typeof repo === 'string' && REPO_RE.test(repo.trim()) ? repo.trim() : null
}

export function leaseState(read: LeaseRead, now: number = Date.now()): LeaseState {
  const lease = read.lease
  if (!lease) return 'none'
  if (lease.revoked_at) return 'ended'
  const deadline = Date.parse(lease.deadline ?? '')
  if (Number.isNaN(deadline) || deadline <= now) return 'expired' // an unreadable deadline reads as ended, like the server
  return read.sessionLive ? 'active' : 'session_ended'
}

/** Local time with its zone, so "ends at 3:40 PM" is never ambiguous. */
export function formatLeaseTime(iso: string | undefined): string {
  const t = Date.parse(iso ?? '')
  if (Number.isNaN(t)) return 'an unknown time'
  return new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' }).format(new Date(t))
}

async function failureOf(res: Response): Promise<LeaseRouteError> {
  let message = `The request was refused (HTTP ${res.status}).`
  let code = ''
  try {
    const body = (await res.json()) as { error?: unknown; error_envelope?: { message?: unknown; code?: unknown } }
    const env = body.error_envelope
    if (typeof env?.message === 'string' && env.message) message = env.message
    else if (typeof body.error === 'string' && body.error) message = body.error
    if (typeof env?.code === 'string') code = env.code
  } catch { /* a non-JSON body keeps the generic line */ }
  return new LeaseRouteError(message, res.status, code)
}

interface LeaseBody { lease?: LeaseView | null; allowed?: boolean; reason?: string }

async function getJson(query: string): Promise<LeaseBody> {
  const res = await gateFetch(`${LEASES_PATH}?${query}`, { method: 'GET' })
  if (!res.ok) throw await failureOf(res)
  return (await res.json()) as LeaseBody
}

/**
 * The lease on this repo. When it still looks live a second read asks the server whether its own session
 * is still live (a lease ends with its session); if that check cannot be made the lease is shown as read.
 */
export async function readLease(repo: string): Promise<LeaseRead> {
  const body = await getJson(`repo=${encodeURIComponent(repo)}`)
  const lease = body.lease ?? null
  if (!lease || lease.revoked_at || !lease.session_id) return { lease, sessionLive: true }
  const deadline = Date.parse(lease.deadline ?? '')
  if (Number.isNaN(deadline) || deadline <= Date.now()) return { lease, sessionLive: true }
  try {
    const check = await getJson(`repo=${encodeURIComponent(repo)}&session_id=${encodeURIComponent(lease.session_id)}`)
    const gone = check.reason === 'session_retired' || check.reason === 'session_unknown'
    return { lease, sessionLive: !gone }
  } catch {
    return { lease, sessionLive: true }
  }
}

/** io ends the lease. Throws LeaseRouteError with the server's own words when it is refused. */
export async function revokeLease(repo: string): Promise<LeaseView> {
  const res = await gateFetch(`${LEASES_PATH}/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo }),
  })
  if (!res.ok) throw await failureOf(res)
  const body = (await res.json()) as LeaseBody
  if (!body.lease) throw new LeaseRouteError('The server answered without the lease, so it is not known to have ended. Read it again.', res.status, '')
  return body.lease
}
