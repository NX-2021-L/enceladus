/**
 * Home asks the corpus nine small questions (ENC-TSK-V06, ENC-ISS-A05). Sent as nine requests at once they need nine
 * containers in the function and so nine corpus builds; sent as one (GET /api/v1/feed/corpus?queries=..., ENC-TSK-V05)
 * they need one.
 *
 * Nothing about the tiles changes: each tile keeps its own query key, its own 60 s staleTime, its refresh and focus
 * behaviour and its own error state. Only the network call under the nine query functions is shared: the first query
 * function to run opens a short window, every query function that runs inside it joins the same request, and each
 * gets the answer of ITS question exactly as a request of its own would have returned it. Where the batch cannot be
 * used (a function that does not know the parameter, a failed batch request) each tile falls back to the single request
 * it sent before, so an older function never breaks the page. A query that is answered with another status than 200
 * inside the batch fails only its own tile.
 */

import { queryOptions, type QueryFunctionContext } from '@tanstack/react-query'
import { SessionExpiredError, fetchFeedCorpusBatch, fetchFeedCorpusPage } from './client'
import { feedCorpusByTypeQueryOptions, feedCorpusQueryOptions } from './feedCorpusQueryOptions'
import { fetchOpenP0P1Count } from './homeQueue'
import { DASHBOARD_RECORD_TYPES } from '../routes/homeDashboard'
import type { FeedCorpusPage } from '../sync/types'

/** The questions of a Home load, in a FIXED order so the query string is the same every time. */
export const HOME_BATCH_QUERIES = [
  { name: 'open_p0_p1', status: 'open', priority: 'p0,p1', limit: 1 },
  { name: 'facets', limit: 1 },
  { name: 'recent_documents', record_type: 'document', limit: 8, sort: 'updated_at_desc' },
  ...DASHBOARD_RECORD_TYPES.map((type) => ({
    name: `latest_${type}`,
    record_type: type,
    limit: 1,
    sort: 'updated_at_desc',
  })),
] as const

export const HOME_BATCH_QUERIES_JSON = JSON.stringify(HOME_BATCH_QUERIES)

/** How long the first query function waits for its siblings before the one request goes out. */
export const HOME_BATCH_WINDOW_MS = 5

type BatchOutcome = Map<string, { status: number; body: FeedCorpusPage | { error?: string } }> | null

let pending: Promise<BatchOutcome> | null = null
/** True once a function answered 200 without `results`: it does not know the parameter. Kept for the page's life so an
 *  older function is not asked twice per tile. */
let unsupported = false

/** Forget what was learned (tests, and a deploy that changes the function under a long-lived tab is picked up on reload). */
export function resetHomeCorpusBatch(): void {
  pending = null
  unsupported = false
}

async function sendBatch(): Promise<BatchOutcome> {
  try {
    const answer = await fetchFeedCorpusBatch(HOME_BATCH_QUERIES_JSON)
    if (!answer || !Array.isArray(answer.results)) {
      unsupported = true
      return null
    }
    const byName: NonNullable<BatchOutcome> = new Map()
    for (const r of answer.results) {
      if (r && typeof r.name === 'string') byName.set(r.name, { status: r.status, body: r.body as FeedCorpusPage })
    }
    return byName
  } catch (err) {
    if (err instanceof SessionExpiredError) throw err
    return null // the batch request failed: every tile asks for itself
  }
}

function joinBatch(): Promise<BatchOutcome> {
  if (!pending) {
    pending = new Promise<BatchOutcome>((resolve, reject) => {
      setTimeout(() => {
        pending = null // query functions that run from now on open the next window
        sendBatch().then(resolve, reject)
      }, HOME_BATCH_WINDOW_MS)
    })
  }
  return pending
}

/** The answer of one named question: from the shared batch when possible, from `single` (the request the tile sent
 *  before) when not. */
export async function homeCorpusAnswer(name: string, single: () => Promise<FeedCorpusPage>): Promise<FeedCorpusPage> {
  if (unsupported) return single()
  const outcome = await joinBatch()
  const hit = outcome?.get(name)
  if (!hit) return single()
  if (hit.status === 200 && hit.body && (hit.body as FeedCorpusPage).success !== false) return hit.body as FeedCorpusPage
  throw new Error(`Request failed (${hit.status}): feed/corpus`)
}

type Ctx = QueryFunctionContext<readonly unknown[]>

/** Home's tile queries: same keys and options as before, the network call goes through the shared batch. */
export const homeFacetsQueryOptions = () => {
  const base = feedCorpusQueryOptions({ limit: 1 })
  return queryOptions<FeedCorpusPage>({
    ...base,
    queryFn: (ctx: Ctx) =>
      homeCorpusAnswer('facets', () => fetchFeedCorpusPage({ limit: 1 }, { signal: ctx.signal })),
  })
}

export const homeLatestByTypeQueryOptions = (recordType: string, limit: number, name: string) => {
  const base = feedCorpusByTypeQueryOptions(recordType, { limit })
  return queryOptions<FeedCorpusPage>({
    ...base,
    queryFn: (ctx: Ctx) => homeCorpusAnswer(name, () => (base.queryFn as (c: Ctx) => Promise<FeedCorpusPage>)(ctx)),
  })
}

export const homeRecentDocumentsQueryOptions = () => homeLatestByTypeQueryOptions('document', 8, 'recent_documents')

export const homeLatestQueryOptions = (type: string) => homeLatestByTypeQueryOptions(type, 1, `latest_${type}`)

/** The "Open P0/P1" tile: its number is total_matches of the first question. */
export async function fetchOpenP0P1CountBatched(init?: { signal?: AbortSignal }): Promise<number> {
  const page = await homeCorpusAnswer('open_p0_p1', async () => {
    const n = await fetchOpenP0P1Count(init)
    return { success: true, items: [], next_cursor: null, facets: {}, total_matches: n } as FeedCorpusPage
  })
  return page.total_matches ?? 0
}
