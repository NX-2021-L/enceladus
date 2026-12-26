/**
 * Plan-scoped read — POST /api/v1/feed/plan-scope {ids} (ENC-TSK-T46/T47, ENC-ISS-933, DOC-AE30A50B5D31 D-2).
 *
 * The three lifecycle TIMESTAMPS of a task stay off the corpus row (ruling D-26). They ride this route instead, through
 * the same `build_tracker_entry` the corpus uses at `scope=plan`: one row contract, two scopes (P-4).
 *
 * The client names the ids. `usePlansLens` orders plans from the corpus (plan rows carry `created_at` since
 * ENC-TSK-T46, D-1a), selects the visible page, resolves each plan's tree from the parent pointers the corpus already
 * holds (D-28) and asks here for exactly those plans and tasks. The server therefore never rebuilds the task->parent
 * index from a full tracker load, which is what made the old GET take 15 to 21 s on a cold Lambda (ENC-ISS-933).
 *
 * GET /feed/plan-scope still exists on the server for service-worker-cached bundles; this build no longer calls it.
 */

import { API_BASE, SessionExpiredError } from './client'

/** One row as the route returns it: the corpus row shape, at plan scope. */
export interface PlanScopeItem {
  record_id: string
  record_type: string
  project_id?: string | null
  title?: string | null
  updated_at?: string | null
  attrs?: Record<string, unknown> | null
}

export interface PlanScopeResponse {
  success: boolean
  generated_at?: string
  scope?: string
  /** Distinct ids the server was asked for. */
  requested?: number
  plan_count?: number
  task_count?: number
  /** Ids asked for and not returned: unknown, not a plan or task, or closed past the corpus window. */
  skipped?: number
  items?: PlanScopeItem[]
}

/**
 * One id to ask for, with the project from the client's own corpus row. The server keys the read by that project:
 * an id's prefix does not determine its project (gamma keeps prod ids under gamma-prefixed projects), so a bare id
 * is only a fallback.
 */
export interface PlanScopeAsk {
  id: string
  project_id?: string | null
}

/** The server's per-request bound (feed_query PLAN_SCOPE_POST_MAX_IDS). Larger asks are split. */
export const PLAN_SCOPE_MAX_IDS = 1000

export class PlanScopeFetchError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'PlanScopeFetchError'
    this.status = status
  }
}

/**
 * The facts this route exists to deliver, keyed by record id: the three lifecycle stamps, and (ENC-TSK-T55) on task
 * rows the checkout count and arc that the Plans tooltip prints. Each is present only when the row carries it.
 */
export interface PlanScopeTimes {
  created_at?: string | null
  first_checked_out_at?: string | null
  closed_at?: string | null
  /** ENC-TSK-V19: the server says the task is superseded, and since when. */
  superseded?: true
  superseded_at?: string | null
  checkout_count?: number | null
  transition_type?: string | null
  /** ENC-TSK-T60: the row's own updated_at (top level, not attrs), for the tooltip's Last update line. */
  updated_at?: string | null
}

export interface PlanScopeResult {
  times: ReadonlyMap<string, PlanScopeTimes>
  generatedAt: string | null
}

const text = (v: unknown): string | null => {
  if (typeof v !== 'string') return null
  const t = v.trim()
  return t ? t : null
}

/** Reduce response rows to the overlay the lens needs: the three timestamps, plus checkout_count and transition_type. */
function toTimes(items: readonly PlanScopeItem[], into: Map<string, PlanScopeTimes>): void {
  for (const item of items) {
    const id = text(item.record_id)
    if (!id) continue
    const attrs = item.attrs ?? {}
    const entry: PlanScopeTimes = {}
    const created = text(attrs.created_at)
    const firstOut = text(attrs.first_checked_out_at)
    const closed = text(attrs.closed_at)
    if (created) entry.created_at = created
    if (firstOut) entry.first_checked_out_at = firstOut
    if (closed) entry.closed_at = closed
    if (text(attrs.status)?.toLowerCase() === 'superseded') {
      entry.superseded = true
      const at = text(attrs.superseded_at)
      if (at) entry.superseded_at = at
    }
    // ENC-TSK-T55: the tooltip's Checkouts and Arc lines. A count must be a whole number of 0 or more to count.
    const count = attrs.checkout_count
    if (typeof count === 'number' && Number.isInteger(count) && count >= 0) entry.checkout_count = count
    const arc = text(attrs.transition_type)
    if (arc) entry.transition_type = arc
    const updated = text(item.updated_at)
    if (updated) entry.updated_at = updated
    // An empty entry still records "this row was in scope", which is not useful; skip it so the overlay stays small.
    if (Object.keys(entry).length > 0) into.set(id, entry)
  }
}

/**
 * POST the plan-scoped read for exactly `ids` and reduce it to the timestamp overlay.
 *
 * Only the three timestamps, and the tooltip's checkout count and arc, are taken. Everything else on these rows — title,
 * status, parent, wave, objectives_set —
 * is deliberately ignored in favour of the corpus copy, so there is exactly one source of truth for structure and
 * this route cannot drift the page's wave resolution. One exception (ENC-TSK-V19): the status `superseded`, because a
 * supersession does not move version_seq, so a delta never brings it to a device that already holds the row. More than PLAN_SCOPE_MAX_IDS ids go out as several requests in
 * parallel; any one failing fails the whole call, so the caller sees one outcome per ask.
 */
export async function postPlanScope(asks: readonly PlanScopeAsk[], init?: { signal?: AbortSignal }): Promise<PlanScopeResult> {
  const times = new Map<string, PlanScopeTimes>()
  if (asks.length === 0) return { times, generatedAt: null }
  const ids = asks.map((a) => (a.project_id ? { id: a.id, project_id: a.project_id } : a.id))
  const chunks: (string | { id: string; project_id: string })[][] = []
  for (let i = 0; i < ids.length; i += PLAN_SCOPE_MAX_IDS) chunks.push(ids.slice(i, i + PLAN_SCOPE_MAX_IDS))
  const bodies = await Promise.all(
    chunks.map(async (chunk) => {
      const res = await fetch(`${API_BASE}/feed/plan-scope`, {
        method: 'POST',
        signal: init?.signal,
        credentials: 'include',
        cache: 'no-store',
        headers: { accept: 'application/json', 'content-type': 'application/json', 'x-requested-with': 'XMLHttpRequest' },
        body: JSON.stringify({ ids: chunk }),
      })
      if (res.status === 401) throw new SessionExpiredError()
      if (!res.ok) throw new PlanScopeFetchError(res.status, `Failed to read plan scope (${res.status})`)
      return (await res.json()) as PlanScopeResponse
    }),
  )
  let generatedAt: string | null = null
  for (const body of bodies) {
    toTimes(body.items ?? [], times)
    generatedAt = text(body.generated_at) ?? generatedAt
  }
  return { times, generatedAt }
}
