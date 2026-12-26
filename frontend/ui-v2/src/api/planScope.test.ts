import { afterEach, describe, expect, it, vi } from 'vitest'
import { PLAN_SCOPE_MAX_IDS, PlanScopeFetchError, postPlanScope } from './planScope'
import { SessionExpiredError } from './client'

/** ENC-TSK-T47 (DOC-AE30A50B5D31 D-2): the POST client for the plan-scoped read. */
const ok = (items: unknown[]) => new Response(JSON.stringify({ success: true, generated_at: '2026-12-22T17:00:00Z', items }), { status: 200 })

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('postPlanScope', () => {
  it('POSTs {ids} and keeps only the three timestamps per id', async () => {
    const fetchMock = vi.fn(async () =>
      ok([
        { record_id: 'ENC-PLN-108', record_type: 'plan', attrs: { created_at: '2026-11-19T00:29:27Z', objectives_set: ['X'] } },
        { record_id: 'ENC-TSK-S94', record_type: 'task', attrs: { first_checked_out_at: '2026-11-20T00:00:00Z', closed_at: ' ', parent: 'P' } },
        { record_id: 'ENC-TSK-BARE', record_type: 'task', attrs: { status: 'open' } },
      ]),
    )
    vi.stubGlobal('fetch', fetchMock)
    const result = await postPlanScope([
      { id: 'ENC-PLN-108', project_id: 'enceladus' },
      { id: 'ENC-TSK-S94', project_id: 'enceladus' },
      { id: 'ENC-TSK-BARE' },
    ])
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toMatch(/\/feed\/plan-scope$/)
    expect(init.method).toBe('POST')
    // The project from the client's corpus row keys the read; an ask without one goes as a bare id (prefix fallback).
    expect(JSON.parse(String(init.body))).toEqual({
      ids: [{ id: 'ENC-PLN-108', project_id: 'enceladus' }, { id: 'ENC-TSK-S94', project_id: 'enceladus' }, 'ENC-TSK-BARE'],
    })
    expect((init.headers as Record<string, string>)['content-type']).toBe('application/json')
    expect(result.times.get('ENC-PLN-108')).toEqual({ created_at: '2026-11-19T00:29:27Z' })
    expect(result.times.get('ENC-TSK-S94')).toEqual({ first_checked_out_at: '2026-11-20T00:00:00Z' })
    expect(result.times.has('ENC-TSK-BARE')).toBe(false)
  })

  it('ENC-TSK-V19: takes the status superseded with its time, and no other status', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        ok([
          { record_id: 'ENC-TSK-A', record_type: 'task', attrs: { status: 'superseded', superseded_at: '2026-12-24T22:17:19Z' } },
          { record_id: 'ENC-TSK-B', record_type: 'task', attrs: { status: 'superseded' } },
          { record_id: 'ENC-TSK-C', record_type: 'task', attrs: { status: 'closed', superseded_at: '2026-12-24T22:17:19Z' } },
        ]),
      ),
    )
    const { times } = await postPlanScope([{ id: 'ENC-TSK-A' }, { id: 'ENC-TSK-B' }, { id: 'ENC-TSK-C' }])
    expect([...times]).toEqual([
      ['ENC-TSK-A', { superseded: true, superseded_at: '2026-12-24T22:17:19Z' }],
      ['ENC-TSK-B', { superseded: true }],
    ])
  })

  it('ENC-TSK-T55: keeps checkout_count and transition_type when a row carries them, and nothing when it does not', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        ok([
          { record_id: 'ENC-TSK-A', record_type: 'task', attrs: { checkout_count: 3, transition_type: ' github_pr_deploy ' } },
          { record_id: 'ENC-TSK-Z', record_type: 'task', attrs: { checkout_count: 0, transition_type: 'no_code' } },
          { record_id: 'ENC-TSK-BAD', record_type: 'task', attrs: { checkout_count: '3', transition_type: ' ' } },
          { record_id: 'ENC-TSK-NEG', record_type: 'task', attrs: { checkout_count: -1 } },
          { record_id: 'ENC-TSK-FRAC', record_type: 'task', attrs: { checkout_count: 1.5 } },
        ]),
      ),
    )
    const { times } = await postPlanScope([{ id: 'ENC-TSK-A' }, { id: 'ENC-TSK-Z' }, { id: 'ENC-TSK-BAD' }, { id: 'ENC-TSK-NEG' }, { id: 'ENC-TSK-FRAC' }])
    expect(times.get('ENC-TSK-A')).toEqual({ checkout_count: 3, transition_type: 'github_pr_deploy' })
    expect(times.get('ENC-TSK-Z')).toEqual({ checkout_count: 0, transition_type: 'no_code' })
    expect(times.has('ENC-TSK-BAD')).toBe(false)
    expect(times.has('ENC-TSK-NEG')).toBe(false)
    expect(times.has('ENC-TSK-FRAC')).toBe(false)
  })

  it('ENC-TSK-T60: keeps the row-level updated_at, not an attrs copy', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        ok([
          { record_id: 'ENC-TSK-A', record_type: 'task', updated_at: '2026-12-22T19:36:45Z', attrs: {} },
          { record_id: 'ENC-TSK-B', record_type: 'task', updated_at: ' ', attrs: { updated_at: '2026-12-22T00:00:00Z' } },
        ]),
      ),
    )
    const { times } = await postPlanScope([{ id: 'ENC-TSK-A' }, { id: 'ENC-TSK-B' }])
    expect(times.get('ENC-TSK-A')).toEqual({ updated_at: '2026-12-22T19:36:45Z' })
    expect(times.has('ENC-TSK-B')).toBe(false)
  })

  it('sends nothing for no ids', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    expect((await postPlanScope([])).times.size).toBe(0)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('splits more than the server bound into parallel requests of at most 1000', async () => {
    const fetchMock = vi.fn(async () => ok([]))
    vi.stubGlobal('fetch', fetchMock)
    await postPlanScope(Array.from({ length: 2 * PLAN_SCOPE_MAX_IDS + 1 }, (_, i) => ({ id: `ENC-TSK-${i}`, project_id: 'enceladus' })))
    const sizes = fetchMock.mock.calls.map((c) => (JSON.parse(String((c as unknown as [string, RequestInit])[1].body)) as { ids: string[] }).ids.length)
    expect(sizes).toEqual([1000, 1000, 1])
  })

  it('maps 401 to SessionExpiredError and any other failure to PlanScopeFetchError', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('', { status: 401 })))
    await expect(postPlanScope([{ id: 'ENC-PLN-1', project_id: 'enceladus' }])).rejects.toBeInstanceOf(SessionExpiredError)
    vi.stubGlobal('fetch', vi.fn(async () => new Response('', { status: 502 })))
    await expect(postPlanScope([{ id: 'ENC-PLN-1', project_id: 'enceladus' }])).rejects.toBeInstanceOf(PlanScopeFetchError)
  })
})
