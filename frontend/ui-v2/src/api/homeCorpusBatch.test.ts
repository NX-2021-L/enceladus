import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { SessionExpiredError } from './client'
import {
  HOME_BATCH_QUERIES,
  HOME_BATCH_QUERIES_JSON,
  fetchOpenP0P1CountBatched,
  homeFacetsQueryOptions,
  homeLatestQueryOptions,
  homeRecentDocumentsQueryOptions,
  resetHomeCorpusBatch,
} from './homeCorpusBatch'
import { DASHBOARD_RECORD_TYPES } from '../routes/homeDashboard'
import type { FeedCorpusPage } from '../sync/types'

const page = (over: Partial<FeedCorpusPage> = {}): FeedCorpusPage =>
  ({ success: true, items: [], next_cursor: null, facets: {}, total_matches: 0, ...over }) as FeedCorpusPage

const ctx = () => ({ signal: new AbortController().signal, queryKey: [] as readonly unknown[] }) as never

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
}

/** The nine tile query functions, as HomeRoute starts them in one render. */
function startAllTiles() {
  const facets = homeFacetsQueryOptions().queryFn!(ctx())
  const docs = homeRecentDocumentsQueryOptions().queryFn!(ctx())
  const types = DASHBOARD_RECORD_TYPES.map((t) => homeLatestQueryOptions(t).queryFn!(ctx()))
  const p0p1 = fetchOpenP0P1CountBatched()
  return { facets, docs, types, p0p1 }
}

function batchBody(overrides: Record<string, { status?: number; body?: unknown }> = {}) {
  return {
    success: true,
    results: HOME_BATCH_QUERIES.map((q) => ({
      name: q.name,
      status: overrides[q.name]?.status ?? 200,
      body: overrides[q.name]?.body ?? page({ total_matches: q.name === 'open_p0_p1' ? 7 : 3, items: [{ record_id: q.name } as never] }),
    })),
  }
}

let fetchMock: ReturnType<typeof vi.fn>
beforeEach(() => {
  resetHomeCorpusBatch()
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Home corpus batch', () => {
  it('sends ONE request for the nine tiles, with the same query string every time, and every tile gets its own answer', async () => {
    fetchMock.mockImplementation(async () => json(batchBody()))
    const t = startAllTiles()
    const [facets, docs, p0p1, ...types] = await Promise.all([t.facets, t.docs, t.p0p1, ...t.types])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const url = String(fetchMock.mock.calls[0]![0])
    expect(url).toBe(`/api/v1/feed/corpus?${new URLSearchParams({ queries: HOME_BATCH_QUERIES_JSON }).toString()}`)
    expect(HOME_BATCH_QUERIES).toHaveLength(9)
    expect(HOME_BATCH_QUERIES.map((q) => q.name)).toEqual([
      'open_p0_p1', 'facets', 'recent_documents', ...DASHBOARD_RECORD_TYPES.map((x) => `latest_${x}`),
    ])
    expect(p0p1).toBe(7)
    expect((facets as FeedCorpusPage).items[0]!.record_id).toBe('facets')
    expect((docs as FeedCorpusPage).items[0]!.record_id).toBe('recent_documents')
    types.forEach((r, i) => expect((r as FeedCorpusPage).items[0]!.record_id).toBe(`latest_${DASHBOARD_RECORD_TYPES[i]}`))
    // a second load later: the same string again
    const t2 = startAllTiles()
    await Promise.all([t2.facets, t2.docs, t2.p0p1, ...t2.types])
    expect(String(fetchMock.mock.calls[1]![0])).toBe(url)
  })

  it('asks for exactly what the nine single requests asked for', () => {
    const byName = Object.fromEntries(HOME_BATCH_QUERIES.map((q) => [q.name, q]))
    expect(byName.open_p0_p1).toEqual({ name: 'open_p0_p1', status: 'open', priority: 'p0,p1', limit: 1 })
    expect(byName.facets).toEqual({ name: 'facets', limit: 1 })
    expect(byName.recent_documents).toEqual({ name: 'recent_documents', record_type: 'document', limit: 8, sort: 'updated_at_desc' })
    expect(byName.latest_task).toEqual({ name: 'latest_task', record_type: 'task', limit: 1, sort: 'updated_at_desc' })
  })

  it('keeps every tile on its own query key (cache, 60 s staleTime, refresh and focus behaviour are the old ones)', () => {
    expect(homeFacetsQueryOptions().queryKey).toEqual(['feed', 'corpus', 'limit=1'])
    expect(homeFacetsQueryOptions().staleTime).toBe(60_000)
    expect(homeRecentDocumentsQueryOptions().queryKey).toEqual(['feed', 'corpus', 'limit=8', 'recordType=document'])
    expect(homeLatestQueryOptions('task').queryKey).toEqual(['feed', 'corpus', 'limit=1', 'recordType=task'])
    expect(homeLatestQueryOptions('task').staleTime).toBe(60_000)
  })

  it('falls back to the single requests when the function does not know the parameter (no results field)', async () => {
    fetchMock.mockImplementation(async () => json(page({ total_matches: 5 })))
    const t = startAllTiles()
    const all = await Promise.all([t.facets, t.docs, t.p0p1, ...t.types])
    expect(all).toHaveLength(9)
    // one batch attempt, then nine singles
    expect(fetchMock).toHaveBeenCalledTimes(1 + 9)
    const urls = fetchMock.mock.calls.map((c) => String(c[0]))
    expect(urls.filter((u) => u.includes('queries='))).toHaveLength(1)
    // remembered for the page's life: a second load goes straight to the singles
    fetchMock.mockClear()
    const t2 = startAllTiles()
    await Promise.all([t2.facets, t2.docs, t2.p0p1, ...t2.types])
    expect(fetchMock).toHaveBeenCalledTimes(9)
    expect(fetchMock.mock.calls.every((c) => !String(c[0]).includes('queries='))).toBe(true)
  })

  it('a 500 of the one request causes NO single request: every tile gets the error, the retry sends ONE request again', async () => {
    fetchMock.mockImplementation(async () => json({}, 500))
    const t = startAllTiles()
    const settled = await Promise.allSettled([t.facets, t.docs, t.p0p1, ...t.types])
    expect(settled.every((r) => r.status === 'rejected')).toBe(true)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    // the normal retry of all nine tiles joins the next window: one request, not nine
    fetchMock.mockClear()
    fetchMock.mockImplementation(async () => json(batchBody()))
    const t2 = startAllTiles()
    const again = await Promise.allSettled([t2.facets, t2.docs, t2.p0p1, ...t2.types])
    expect(again.every((r) => r.status === 'fulfilled')).toBe(true)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it.each([429, 502, 503, 504])('a %i of the one request causes no single request either', async (status) => {
    fetchMock.mockImplementation(async () => json({}, status))
    const t = startAllTiles()
    const settled = await Promise.allSettled([t.facets, t.docs, t.p0p1, ...t.types])
    expect(settled.every((r) => r.status === 'rejected')).toBe(true)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('a network error or time-out causes no single request', async () => {
    fetchMock.mockImplementation(async () => {
      throw new TypeError('Failed to fetch')
    })
    const t = startAllTiles()
    const settled = await Promise.allSettled([t.facets, t.docs, t.p0p1, ...t.types])
    expect(settled.every((r) => r.status === 'rejected')).toBe(true)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it.each([400, 404, 414])('a %i (the function refuses the request itself) falls back once per tile and is remembered', async (status) => {
    fetchMock.mockImplementation(async (url: string) => (String(url).includes('queries=') ? json({}, status) : json(page({ total_matches: 2 }))))
    const t = startAllTiles()
    const all = await Promise.all([t.facets, t.docs, t.p0p1, ...t.types])
    expect(all).toHaveLength(9)
    expect(fetchMock).toHaveBeenCalledTimes(1 + 9)
    fetchMock.mockClear()
    const t2 = startAllTiles()
    await Promise.all([t2.facets, t2.docs, t2.p0p1, ...t2.types])
    expect(fetchMock).toHaveBeenCalledTimes(9)
    expect(fetchMock.mock.calls.every((c) => !String(c[0]).includes('queries='))).toBe(true)
  })

  it('a query answered with another status than 200 fails only its own tile', async () => {
    fetchMock.mockImplementation(async () => json(batchBody({ latest_issue: { status: 400, body: { success: false, error: 'bad' } } })))
    const t = startAllTiles()
    const settled = await Promise.allSettled([t.facets, t.docs, t.p0p1, ...t.types])
    const failed = settled.map((r, i) => (r.status === 'rejected' ? i : -1)).filter((i) => i >= 0)
    expect(failed).toEqual([3 + DASHBOARD_RECORD_TYPES.indexOf('issue')])
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('a 401 is a session error for the tiles, as before', async () => {
    fetchMock.mockImplementation(async () => json({}, 401))
    const t = startAllTiles()
    const settled = await Promise.allSettled([t.facets, t.docs, t.p0p1, ...t.types])
    expect(settled.every((r) => r.status === 'rejected' && r.reason instanceof SessionExpiredError)).toBe(true)
  })

  it('carries the incomplete flag through to the data', async () => {
    fetchMock.mockImplementation(async () =>
      json(batchBody({ facets: { body: page({ incomplete: true, incomplete_projects: ['harrison'], total_matches: 9 }) } })),
    )
    const t = startAllTiles()
    const [facets] = await Promise.all([t.facets, t.docs, t.p0p1, ...t.types])
    expect((facets as FeedCorpusPage).incomplete).toBe(true)
    expect((facets as FeedCorpusPage).incomplete_projects).toEqual(['harrison'])
  })

  it('a tile that refetches alone (refresh button, focus) joins a new window and still costs one request', async () => {
    fetchMock.mockImplementation(async () => json(batchBody()))
    await homeFacetsQueryOptions().queryFn!(ctx())
    expect(fetchMock).toHaveBeenCalledTimes(1)
    await homeLatestQueryOptions('plan').queryFn!(ctx())
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })
})
