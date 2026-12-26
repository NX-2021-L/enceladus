import { act, useEffect } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PlansRow } from './planView'

/**
 * ENC-TSK-S98-0C (ENC-PLN-108 W3.3): the corpus-to-lens adapter.
 *
 * The split under test is ruling D-26 and D-28 made real: STRUCTURE (parent, wave, objectives_set, status) comes
 * from the corpus, which is already seeded on every route, and the three lifecycle TIMESTAMPS come from
 * ENC-TSK-T05's plan-scoped read. The page must therefore draw complete wave structure before that read lands, and
 * must make exactly ONE such request per page open (ENC-TSK-T05 AC-4).
 */

let corpusState: {
  rows: unknown[]
  status: string
  lastSeededAt: string | null
  staleNotice: unknown
  error: unknown
  storageFault?: string | null
  refresh: () => Promise<void>
}

/** ENC-TSK-T47 (D-9): whether this device has completed a sync under the current corpus row contract. */
let contractCurrent = true
vi.mock('../search/CorpusProvider', () => ({
  useEnceladusCorpus: () => corpusState,
  corpusRowContractIsCurrent: () => contractCurrent,
}))

const planScope = vi.fn()
vi.mock('../api/planScope', () => ({
  postPlanScope: (...args: unknown[]) => planScope(...args),
  PlanScopeFetchError: class extends Error {},
}))

const { usePlansLens, __resetStampMemory, __resetReseedGuard, READY_CEILING_MS } = await import('./usePlansLens')

const row = (id: string, type: string, fields: Record<string, unknown>) => ({ id, type, title: `${id} title`, fields })

/** ENC-TSK-T47: the ids of the nth plan-scope ask (each ask is {id, project_id}). */
const askedIds = (n: number): string[] => (planScope.mock.calls[n][0] as { id: string }[]).map((a) => a.id)

let host: HTMLDivElement
let root: Root
/**
 * The probe publishes through a stable outer box rather than reassigning an outer binding: the React Compiler lint
 * rejects a component that writes to a variable declared outside it, and a box keeps every assertion below unchanged.
 */
/**
 * The probe publishes through a module-level setter called from an effect, not by assigning an outer binding from the
 * component body: react-hooks/immutability and the React Compiler lint both reject the latter. Every assertion below
 * is unchanged -- `act()` flushes the effect, so the value is in place by the time the test reads it.
 */
let seen: ReturnType<typeof usePlansLens> | null = null
const publish = (v: ReturnType<typeof usePlansLens>): void => {
  seen = v
}

/** ENC-TSK-T47: the filter and visible count the route would pass. */
let probeOpts: { project?: string; count?: number } = {}

function Probe() {
  const lens = usePlansLens(probeOpts)
  useEffect(() => {
    publish(lens)
  }, [lens])
  return null
}

async function mount() {
  await act(async () => {
    root.render(<Probe />)
  })
}

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  // ENC-TSK-T27: the stamp memory is module-scoped, so without this a stamp from one case would leak into the next.
  __resetStampMemory()
  __resetReseedGuard()
  contractCurrent = true
  probeOpts = {}
  seen = null
  planScope.mockReset()
  planScope.mockResolvedValue({ times: new Map(), generatedAt: null })
  corpusState = {
    rows: [
      row('ENC-PLN-1', 'plan', { project_id: 'enceladus', status: 'started', objectives_set: ['ENC-TSK-A'] }),
      row('ENC-TSK-A', 'task', { project_id: 'enceladus', status: 'closed', parent: 'ENC-PLN-1', wave: 'W1', checkout_state: 'checked_in' }),
      row('DOC-1', 'document', { project_id: 'enceladus' }),
    ],
    status: 'live',
    lastSeededAt: '2026-11-19T00:00:00Z',
    staleNotice: null,
    error: null,
    storageFault: null,
    refresh: vi.fn(async () => {}),
  }
  host = document.createElement('div')
  document.body.appendChild(host)
  root = createRoot(host)
})

afterEach(async () => {
  await act(async () => root.unmount())
  host.remove()
})

describe('usePlansLens (ENC-TSK-S98-0C)', () => {
  it('maps only plan and task rows, carrying the structure the resolver needs', async () => {
    await mount()
    const rows = seen!.rows as PlansRow[]
    expect(rows.map((r) => r.item_id)).toEqual(['ENC-PLN-1', 'ENC-TSK-A'])
    // A document is in the corpus and is not the Plans page's business.
    expect(rows.some((r) => r.item_id === 'DOC-1')).toBe(false)
    const task = rows.find((r) => r.item_id === 'ENC-TSK-A')!
    expect(task.parent).toBe('ENC-PLN-1')
    expect(task.wave).toBe('W1')
    expect(task.status).toBe('closed')
    const plan = rows.find((r) => r.item_id === 'ENC-PLN-1')!
    expect(plan.objectives_set).toEqual(['ENC-TSK-A'])
  })

  it('draws structure before the plan-scoped read lands, then overlays the time scale', async () => {
    // A read that never resolves: structure must still be there.
    planScope.mockReturnValue(new Promise(() => {}))
    await mount()
    const before = seen!.rows as PlansRow[]
    expect(before).toHaveLength(2)
    expect(before.find((r) => r.item_id === 'ENC-TSK-A')!.first_checked_out_at ?? null).toBeNull()
  })

  it('overlays created_at, first_checked_out_at and closed_at onto the matching rows', async () => {
    planScope.mockResolvedValue({
      times: new Map([
        ['ENC-PLN-1', { created_at: '2026-11-01T00:00:00Z' }],
        ['ENC-TSK-A', { created_at: '2026-11-02T00:00:00Z', first_checked_out_at: '2026-11-03T00:00:00Z', closed_at: '2026-11-04T00:00:00Z' }],
      ]),
      generatedAt: '2026-11-19T00:00:00Z',
    })
    await mount()
    const task = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-A')!
    expect(task.created_at).toBe('2026-11-02T00:00:00Z')
    expect(task.first_checked_out_at).toBe('2026-11-03T00:00:00Z')
    expect(task.closed_at).toBe('2026-11-04T00:00:00Z')
    const plan = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-PLN-1')!
    expect(plan.created_at).toBe('2026-11-01T00:00:00Z')
  })

  it('ENC-TSK-T55: overlays checkout_count and transition_type from the plan-scoped read, and leaves them off otherwise', async () => {
    planScope.mockResolvedValue({
      times: new Map([
        ['ENC-PLN-1', { created_at: '2026-11-01T00:00:00Z' }],
        ['ENC-TSK-A', { created_at: '2026-11-02T00:00:00Z', checkout_count: 0, transition_type: 'github_pr_deploy' }],
      ]),
      generatedAt: '2026-11-19T00:00:00Z',
    })
    await mount()
    const task = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-A')!
    expect(task.checkout_count).toBe(0)
    expect(task.transition_type).toBe('github_pr_deploy')
    const plan = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-PLN-1')!
    expect('checkout_count' in plan).toBe(false)
    expect('transition_type' in plan).toBe(false)
  })

  it('ENC-TSK-T60: takes the newer updated_at of the corpus row and the plan-scoped read', async () => {
    corpusState.rows = [
      row('ENC-PLN-1', 'plan', { project_id: 'enceladus', status: 'started', objectives_set: ['ENC-TSK-A', 'ENC-TSK-B'] }),
      row('ENC-TSK-A', 'task', { project_id: 'enceladus', status: 'closed', parent: 'ENC-PLN-1', updated_at: '2026-12-22T10:00:00Z' }),
      row('ENC-TSK-B', 'task', { project_id: 'enceladus', status: 'open', parent: 'ENC-PLN-1', updated_at: '2026-12-22T12:00:00Z' }),
    ]
    planScope.mockResolvedValue({
      times: new Map([
        ['ENC-TSK-A', { updated_at: '2026-12-22T11:00:00Z' }], // newer than the corpus row: wins
        ['ENC-TSK-B', { updated_at: '2026-12-22T09:00:00Z' }], // older than a live corpus row: loses
      ]),
      generatedAt: '2026-12-22T12:00:00Z',
    })
    await mount()
    const rows = seen!.rows as PlansRow[]
    expect(rows.find((r) => r.item_id === 'ENC-TSK-A')!.updated_at).toBe('2026-12-22T11:00:00Z')
    expect(rows.find((r) => r.item_id === 'ENC-TSK-B')!.updated_at).toBe('2026-12-22T12:00:00Z')
  })

  /** ENC-TSK-T05 AC-4, as ENC-TSK-T47 (D-3) restates it: one request per page, none again for the same ids. */
  it('asks for the plan scope exactly once, even when the corpus notifies again', async () => {
    await mount()
    expect(planScope).toHaveBeenCalledTimes(1)
    expect(askedIds(0)).toEqual(['ENC-PLN-1', 'ENC-TSK-A'])
    // A corpus notification re-renders the hook; it must not re-request.
    await act(async () => {
      corpusState = { ...corpusState, rows: [...corpusState.rows] }
      root.render(<Probe />)
    })
    expect(planScope).toHaveBeenCalledTimes(1)
  })

  /**
   * Found on gamma: /feed/plan-scope 404'd (its API Gateway route had not been deployed there) and the page replaced
   * 60 plans with "Plans could not be loaded". PlansPage treats `error` as fatal, so the time-scale failure must
   * never travel in it.
   */
  it('a failed plan-scope read loses the time scale, NOT the page', async () => {
    planScope.mockRejectedValue(new Error('Failed to read plan scope (404)'))
    await mount()
    expect(seen!.rows).toHaveLength(2)
    // Structure is intact and the page is not in its fatal state.
    expect(seen!.error).toBeNull()
    expect(seen!.timeScaleError).toBe('Failed to read plan scope (404)')
  })

  it('a corpus failure IS fatal: there is nothing to draw', async () => {
    corpusState = { ...corpusState, rows: [], error: 'corpus unreachable' }
    await mount()
    expect(seen!.error).toBe('corpus unreachable')
  })

  /**
   * The refresh control must be AUTHORITATIVE. Without `{ seed: true }` the kit takes its heal-only branch while
   * the stored seed is younger than seedMaxAgeMs (24h, W2.5), so it issues /feed/delta and never /feed/corpus --
   * and a delta only returns rows whose version_seq moved. W2.1 widened the row SHAPE, so a plan whose record has
   * not changed since keeps its pre-W2.1 fields and resolves to "0 tree tasks in 0 waves" forever. Observed on
   * gamma, where the page's own refresh could not repair it.
   */
  it('refresh forces a full re-seed, not a delta heal', async () => {
    await mount()
    seen!.refresh()
    expect(corpusState.refresh).toHaveBeenCalledWith({ seed: true })
  })

  /**
   * ENC-TSK-T16 W7-F1. A corpus store that could not be opened used to hang the whole app silently; @io-kit/search
   * 1.1.3 bounds it and reports storageFault instead. It must NOT travel in `error`, which PlansPage treats as
   * fatal -- the rows still arrive over the network, so every card draws and only the warm start is lost.
   */
  it('passes a storage fault through without making the page fatal', async () => {
    corpusState = { ...corpusState, storageFault: 'corpus storage read timed out after 5000ms' }
    await mount()
    expect(seen!.storageFault).toBe('corpus storage read timed out after 5000ms')
    expect(seen!.error).toBeNull()
    expect(seen!.rows).toHaveLength(2)
  })

  it('reports no storage fault when the device cache is healthy', async () => {
    await mount()
    expect(seen!.storageFault).toBeNull()
  })

  it('reports corpus freshness, not a manual-refresh stamp (section 5.8)', async () => {
    await mount()
    expect(seen!.asOf).toBe('2026-11-19T00:00:00Z')
    expect(seen!.stale).toBe(false)
  })
})

/**
 * ENC-TSK-T22 (ENC-ISS-922). The seeded corpus row carries none of the three lifecycle timestamps -- ruling D-26 took
 * them off it. A LIVE row can carry them: ENC-TSK-S97-0B puts recordCreatedAt, recordFirstCheckedOutAt and
 * recordClosedAt on the /feed/updates event and the kit's mergeHeadline writes them into IndexRow.fields. Before this
 * the adapter read only created_at, so those arrived and were dropped, and the plan-scoped read -- which runs ONCE per
 * page open -- was the lens's only route to a stamp. That is what stopped criterion 8 firing on an open page.
 */
describe('live lifecycle stamps from the corpus row (ENC-TSK-T22, ENC-ISS-922)', () => {
  const liveRow = () =>
    row('ENC-TSK-LIVE', 'task', {
      project_id: 'enceladus',
      status: 'in-progress',
      parent: 'ENC-PLN-1',
      checkout_state: 'checked_out',
      first_checked_out_at: '2026-11-20T03:39:52Z',
      closed_at: '2026-11-20T04:00:00Z',
    })

  it('carries first_checked_out_at and closed_at through when the plan-scope map has no entry for the row', async () => {
    corpusState.rows = [...corpusState.rows, liveRow()]
    planScope.mockResolvedValue({ times: new Map(), generatedAt: null })
    await mount()
    const live = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!
    expect(live.first_checked_out_at).toBe('2026-11-20T03:39:52Z')
    expect(live.closed_at).toBe('2026-11-20T04:00:00Z')
  })

  /**
   * CHANGED by ENC-TSK-T27 (ENC-ISS-925), deliberately. This test used to assert "the plan-scope value wins when
   * both are present". It now asserts the newest value wins, whichever source reported it.
   *
   * Why the old rule was wrong. The plan-scope request is made ONCE per page open (ENC-TSK-T05 AC-4), so on a page
   * that stays open it is the source that goes stale, not the live row. `closed_at` is the one of the three that
   * moves: a re-entry and re-close writes a LATER value, and under the old rule an open page would have gone on
   * showing the FIRST close time for as long as it stayed open. For `created_at` and `first_checked_out_at` the two
   * rules cannot actually disagree, because both fields are written once -- `first_checked_out_at` through
   * `if_not_exists` -- so every event carries the same value and the differing fixture below is synthetic.
   */
  it('takes the newest value when the two sources disagree, whichever reported it', async () => {
    corpusState.rows = [...corpusState.rows, liveRow()]
    planScope.mockResolvedValue({
      times: new Map([['ENC-TSK-LIVE', { first_checked_out_at: '2026-11-20T01:00:00Z', closed_at: '2026-11-20T02:00:00Z' }]]),
      generatedAt: null,
    })
    await mount()
    const live = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!
    expect(live.first_checked_out_at).toBe('2026-11-20T03:39:52Z')
    expect(live.closed_at).toBe('2026-11-20T04:00:00Z')
  })

  /** The complement: when plan-scope is the newer of the two, it wins. The rule is about recency, not about source. */
  it('takes the plan-scope value when it is the newer of the two', async () => {
    corpusState.rows = [...corpusState.rows, liveRow()]
    planScope.mockResolvedValue({
      times: new Map([['ENC-TSK-LIVE', { first_checked_out_at: '2026-11-20T06:00:00Z', closed_at: '2026-11-20T07:00:00Z' }]]),
      generatedAt: null,
    })
    await mount()
    const live = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!
    expect(live.first_checked_out_at).toBe('2026-11-20T06:00:00Z')
    expect(live.closed_at).toBe('2026-11-20T07:00:00Z')
  })

  it('falls back to the row value for a field the plan-scope entry omits', async () => {
    corpusState.rows = [...corpusState.rows, liveRow()]
    planScope.mockResolvedValue({
      times: new Map([['ENC-TSK-LIVE', { created_at: '2026-11-18T00:00:00Z' }]]),
      generatedAt: null,
    })
    await mount()
    const live = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!
    expect(live.created_at).toBe('2026-11-18T00:00:00Z')
    // The entry said nothing about these two, so the live row's own values must survive rather than be nulled.
    expect(live.first_checked_out_at).toBe('2026-11-20T03:39:52Z')
    expect(live.closed_at).toBe('2026-11-20T04:00:00Z')
  })

  /**
   * ENC-TSK-T27 (ENC-ISS-925). The bug these pin shipped to production and was visible within half a minute: a wave
   * that expanded on a live checkout re-collapsed 29 seconds later, with nobody touching it, because ruling D-26
   * keeps the three lifecycle stamps OFF every corpus and delta row -- so the next 60-second heal delta replaced the
   * live-enriched row with a bare one and the stamp the lens needs for hot(w) was simply gone.
   *
   * Asserted rather than left to observation for the reason the row-contract test gives: nothing fails loudly. The
   * page keeps working and merely forgets that work had started.
   */
  describe('a stamp survives a delta that omits it (ENC-TSK-T27, ENC-ISS-925)', () => {
    /** The bare row ruling D-26 actually sends on a heal delta: same id and version, no lifecycle timestamps. */
    const strippedRow = () =>
      row('ENC-TSK-LIVE', 'task', {
        project_id: 'enceladus',
        status: 'in-progress',
        parent: 'ENC-PLN-1',
        checkout_state: 'checked_out',
      })

    const rerenderWith = async (rows: unknown[]) => {
      corpusState = { ...corpusState, rows }
      await act(async () => {
        root.render(<Probe />)
      })
    }

    it('keeps first_checked_out_at when the next corpus row drops the field', async () => {
      corpusState.rows = [...corpusState.rows, liveRow()]
      await mount()
      expect((seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!.first_checked_out_at).toBe(
        '2026-11-20T03:39:52Z',
      )

      // The heal delta lands. On the old code the stamp vanished here and the wave collapsed.
      await rerenderWith([corpusState.rows[0], corpusState.rows[1], strippedRow()])
      const after = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!
      expect(after.first_checked_out_at).toBe('2026-11-20T03:39:52Z')
      expect(after.closed_at).toBe('2026-11-20T04:00:00Z')
      // Structure still comes from the row that just arrived, not from the remembered stamps.
      expect(after.checkout_state).toBe('checked_out')
    })

    it('moves closed_at forward when a task is re-closed, rather than pinning the first value seen', async () => {
      corpusState.rows = [...corpusState.rows, liveRow()]
      await mount()
      expect((seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!.closed_at).toBe('2026-11-20T04:00:00Z')

      const reclosed = row('ENC-TSK-LIVE', 'task', {
        project_id: 'enceladus',
        status: 'closed',
        parent: 'ENC-PLN-1',
        checkout_state: 'checked_in',
        first_checked_out_at: '2026-11-20T03:39:52Z',
        closed_at: '2026-11-20T09:00:00Z',
      })
      await rerenderWith([corpusState.rows[0], corpusState.rows[1], reclosed])
      expect((seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!.closed_at).toBe('2026-11-20T09:00:00Z')
    })

    it('does not let an older stamp overwrite a newer one it already holds', async () => {
      corpusState.rows = [...corpusState.rows, liveRow()]
      await mount()
      const older = row('ENC-TSK-LIVE', 'task', {
        project_id: 'enceladus',
        status: 'closed',
        parent: 'ENC-PLN-1',
        closed_at: '2026-11-19T00:00:00Z',
      })
      await rerenderWith([corpusState.rows[0], corpusState.rows[1], older])
      expect((seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-LIVE')!.closed_at).toBe('2026-11-20T04:00:00Z')
    })

    /**
     * The plan-scope request resolves asynchronously, so a live event can land a stamp first. Assigning the response
     * straight into state would discard it -- the same loss by a different route.
     */
    it('merges the plan-scope response instead of replacing what a live event already contributed', async () => {
      corpusState.rows = [...corpusState.rows, liveRow()]
      planScope.mockResolvedValue({
        times: new Map([['ENC-PLN-1', { created_at: '2026-11-01T00:00:00Z' }]]),
        generatedAt: null,
      })
      await mount()
      const rows = seen!.rows as PlansRow[]
      expect(rows.find((r) => r.item_id === 'ENC-PLN-1')!.created_at).toBe('2026-11-01T00:00:00Z')
      // The response said nothing about ENC-TSK-LIVE; the event's stamps must still be there.
      const live = rows.find((r) => r.item_id === 'ENC-TSK-LIVE')!
      expect(live.first_checked_out_at).toBe('2026-11-20T03:39:52Z')
      expect(live.closed_at).toBe('2026-11-20T04:00:00Z')
    })

    it('leaves a row that never carried a stamp with none, rather than inventing one', async () => {
      await mount()
      const task = (seen!.rows as PlansRow[]).find((r) => r.item_id === 'ENC-TSK-A')!
      expect(task.first_checked_out_at ?? null).toBeNull()
      expect(task.closed_at ?? null).toBeNull()
    })
  })
})

/**
 * ENC-TSK-T47 (ENC-ISS-933, DOC-AE30A50B5D31 section 9). io's report: every load of /plans opened on TRK-PLN-001 and
 * reordered 15 to 21 s later. Plan rows now carry created_at on the corpus (D-1a), so the order is right from the
 * device copy; the page asks POST /feed/plan-scope for exactly the visible plans and their trees (D-2, D-3); and it
 * draws nothing but its header and skeletons until the corpus has settled and those times have landed (D-4).
 */
describe('order from the corpus, one POST per page, and the paint gate (ENC-TSK-T47)', () => {
  const plan = (id: string, project: string, created: string | null, objectives: string[] = []) =>
    row(id, 'plan', { project_id: project, status: 'started', objectives_set: objectives, ...(created ? { created_at: created } : {}) })
  const task = (id: string, parent: string | null, project = 'enceladus', type = 'task') =>
    row(id, type, { project_id: project, status: 'open', ...(parent ? { parent } : {}) })

  /**
   * Three projects. TRK-PLN-001 is the OLDEST plan and sorts first by id descending, which is exactly the order the
   * page used to paint while no plan row had a date. Its tree is deep, to show the depth bound.
   */
  const world = () => [
    plan('TRK-PLN-001', 'track', '2026-10-01T00:00:00Z', ['TRK-TSK-1']),
    task('TRK-TSK-1', null, 'track'),
    plan('ENC-PLN-108', 'enceladus', '2026-11-19T00:29:27Z', ['ENC-TSK-S94', 'ENC-ISS-1', 'ENC-TSK-GONE']),
    task('ENC-TSK-S94', null),
    task('ENC-TSK-S94-0A', 'ENC-TSK-S94'),
    task('ENC-TSK-S94-0A1', 'ENC-TSK-S94-0A'),
    task('ENC-TSK-S94-0A11', 'ENC-TSK-S94-0A1'),
    task('ENC-TSK-S94-0A111', 'ENC-TSK-S94-0A11'), // four levels below the objective: outside the tree
    row('ENC-ISS-1', 'issue', { project_id: 'enceladus' }), // a non-task objective is a chip, never asked for
    plan('DVP-PLN-022', 'devops', '2026-12-20T00:00:00Z', ['DVP-TSK-1']),
    task('DVP-TSK-1', null, 'devops'),
    task('DVP-TSK-1-0A', 'DVP-TSK-1', 'devops'),
  ]

  const rerender = async () => {
    await act(async () => {
      root.render(<Probe />)
    })
  }

  it('orders the device copy newest first from corpus plan dates: TRK-PLN-001 is not first', async () => {
    corpusState = { ...corpusState, rows: world() }
    await mount()
    const plans = (seen!.rows as PlansRow[]).filter((r) => r.record_type === 'plan')
    expect(plans.find((p) => p.item_id === 'TRK-PLN-001')!.created_at).toBe('2026-10-01T00:00:00Z')
    // The ask is in page order, newest plan first, which is the order the page draws.
    const ids = askedIds(0)
    expect(ids[0]).toBe('DVP-PLN-022')
    expect(ids.indexOf('TRK-PLN-001')).toBeGreaterThan(ids.indexOf('ENC-PLN-108'))
  })

  it('POSTs exactly the visible plans and their trees from parent pointers, in one request', async () => {
    corpusState = { ...corpusState, rows: world() }
    probeOpts = { count: 2 }
    await mount()
    expect(planScope).toHaveBeenCalledTimes(1)
    expect(askedIds(0)).toEqual([
      'DVP-PLN-022',
      'DVP-TSK-1',
      'DVP-TSK-1-0A',
      'ENC-PLN-108',
      'ENC-TSK-S94',
      'ENC-TSK-S94-0A',
      'ENC-TSK-S94-0A1',
      'ENC-TSK-S94-0A11',
    ])
  })

  it('sends each id with the project from its own corpus row, never inferred from the id', async () => {
    corpusState = { ...corpusState, rows: world() }
    probeOpts = { count: 1 }
    await mount()
    expect(planScope.mock.calls[0][0]).toEqual([
      { id: 'DVP-PLN-022', project_id: 'devops' },
      { id: 'DVP-TSK-1', project_id: 'devops' },
      { id: 'DVP-TSK-1-0A', project_id: 'devops' },
    ])
  })

  it('on a filter change and on "Show older plans", POSTs only the ids not already held', async () => {
    corpusState = { ...corpusState, rows: world() }
    probeOpts = { count: 1 }
    await mount()
    expect(askedIds(0)).toEqual(['DVP-PLN-022', 'DVP-TSK-1', 'DVP-TSK-1-0A'])

    probeOpts = { count: 2 } // "Show older plans"
    await rerender()
    expect(planScope).toHaveBeenCalledTimes(2)
    expect(askedIds(1)).toEqual(['ENC-PLN-108', 'ENC-TSK-S94', 'ENC-TSK-S94-0A', 'ENC-TSK-S94-0A1', 'ENC-TSK-S94-0A11'])

    probeOpts = { project: 'track', count: 20 } // filter to a project with no plan on the page yet
    await rerender()
    expect(planScope).toHaveBeenCalledTimes(3)
    expect(askedIds(2)).toEqual(['TRK-PLN-001', 'TRK-TSK-1'])

    probeOpts = { project: 'devops', count: 20 } // everything held: no request at all
    await rerender()
    expect(planScope).toHaveBeenCalledTimes(3)
  })

  it('holds the gate until the corpus has settled AND the first page has landed', async () => {
    let land: (v: unknown) => void = () => {}
    planScope.mockReturnValue(new Promise((resolve) => (land = resolve)))
    corpusState = { ...corpusState, rows: world(), status: 'warm' }
    await mount()
    // The device copy is dated, so the ask goes out while the sync is still running...
    expect(planScope).toHaveBeenCalledTimes(1)
    expect(seen!.loading).toBe(true)
    expect(seen!.warm).toBe(true)
    // ...but the page stays gated while the sync runs, even once the times are in.
    await act(async () => land({ times: new Map(), generatedAt: null }))
    expect(seen!.loading).toBe(true)
    corpusState = { ...corpusState, status: 'live' }
    await rerender()
    expect(seen!.loading).toBe(false)
    expect(seen!.timeScaleLoading).toBe(false)
    expect(planScope).toHaveBeenCalledTimes(1)
  })

  it('a failed time read still opens the gate: structure draws with the error line', async () => {
    planScope.mockRejectedValue(new Error('Failed to read plan scope (502)'))
    corpusState = { ...corpusState, rows: world() }
    await mount()
    expect(seen!.loading).toBe(false)
    expect(seen!.timeScaleError).toBe('Failed to read plan scope (502)')
    expect(seen!.error).toBeNull()
  })

  it('fails open at 12 s with the time scale still loading, then fills in', async () => {
    vi.useFakeTimers()
    try {
      let land: (v: unknown) => void = () => {}
      planScope.mockReturnValue(new Promise((resolve) => (land = resolve)))
      corpusState = { ...corpusState, rows: world() }
      await mount()
      expect(seen!.loading).toBe(true)
      await act(async () => {
        vi.advanceTimersByTime(READY_CEILING_MS - 1)
      })
      expect(seen!.loading).toBe(true)
      await act(async () => {
        vi.advanceTimersByTime(1)
      })
      expect(seen!.loading).toBe(false)
      expect(seen!.timeScaleLoading).toBe(true)
      await act(async () => land({ times: new Map([['DVP-TSK-1', { first_checked_out_at: '2026-12-21T00:00:00Z' }]]), generatedAt: null }))
      expect(seen!.timeScaleLoading).toBe(false)
      expect((seen!.rows as PlansRow[]).find((r) => r.item_id === 'DVP-TSK-1')!.first_checked_out_at).toBe('2026-12-21T00:00:00Z')
    } finally {
      vi.useRealTimers()
    }
  })

  it('once drawn never gates again: a later page shows its new plans as pending instead', async () => {
    corpusState = { ...corpusState, rows: world() }
    probeOpts = { count: 1 }
    await mount()
    expect(seen!.loading).toBe(false)
    let land: (v: unknown) => void = () => {}
    planScope.mockReturnValue(new Promise((resolve) => (land = resolve)))
    probeOpts = { count: 3 }
    await rerender()
    expect(seen!.loading).toBe(false)
    expect([...seen!.pendingPlanIds].sort()).toEqual(['ENC-PLN-108', 'TRK-PLN-001'])
    await act(async () => land({ times: new Map(), generatedAt: null }))
    expect(seen!.pendingPlanIds.size).toBe(0)
  })

  describe('D-9: a device copy from before plan rows carried created_at', () => {
    const undated = () => [plan('ENC-PLN-1', 'enceladus', null, ['ENC-TSK-A']), task('ENC-TSK-A', 'ENC-PLN-1')]

    it('re-seeds exactly once per tab and holds the gate until the re-seed is done', async () => {
      contractCurrent = false
      let reseeded: () => void = () => {}
      const refresh = vi.fn(() => new Promise<void>((resolve) => (reseeded = resolve)))
      corpusState = { ...corpusState, rows: undated(), refresh }
      await mount()
      expect(refresh).toHaveBeenCalledTimes(1)
      expect(refresh).toHaveBeenCalledWith({ seed: true })
      expect(seen!.loading).toBe(true)
      expect(planScope).not.toHaveBeenCalled() // the order is unknown until the dates arrive
      // The seed lands: the kit swaps in dated rows, then the refresh promise resolves.
      corpusState = { ...corpusState, rows: [plan('ENC-PLN-1', 'enceladus', '2026-11-01T00:00:00Z', ['ENC-TSK-A']), task('ENC-TSK-A', 'ENC-PLN-1')] }
      await rerender()
      await act(async () => reseeded())
      expect(planScope).toHaveBeenCalledTimes(1)
      expect(seen!.loading).toBe(false)

      // Leaving the page and coming back in the same tab does not re-seed again, even on another old row.
      await act(async () => root.unmount())
      root = createRoot(host)
      corpusState = { ...corpusState, rows: undated() }
      await mount()
      expect(refresh).toHaveBeenCalledTimes(1)
    })

    it('does not re-seed once this device has synced under the current row contract (a plan with no date)', async () => {
      contractCurrent = true
      const refresh = vi.fn(async () => {})
      corpusState = { ...corpusState, rows: undated(), refresh }
      await mount()
      expect(refresh).not.toHaveBeenCalled()
      expect(seen!.loading).toBe(false)
    })

    it('waits for the corpus to settle before deciding', async () => {
      contractCurrent = false
      const refresh = vi.fn(async () => {})
      corpusState = { ...corpusState, rows: undated(), status: 'warm', refresh }
      await mount()
      expect(refresh).not.toHaveBeenCalled()
      expect(planScope).not.toHaveBeenCalled()
      expect(seen!.loading).toBe(true)
    })
  })
})

describe('ENC-TSK-V19: a device copy that still says open is repaired by the plan-scoped read', () => {
  const taskRow = (updated_at: string) => row('ENC-TSK-A', 'task', { project_id: 'enceladus', status: 'open', parent: 'ENC-PLN-1', updated_at })
  const read = async (updated_at: string) => {
    corpusState.rows = [corpusState.rows[0], taskRow(updated_at)]
    planScope.mockResolvedValue({ times: new Map([['ENC-TSK-A', { superseded: true, superseded_at: '2026-12-24T22:17:19Z', updated_at: '2026-12-25T00:00:00Z' }]]), generatedAt: null })
    await mount()
    const r = seen?.rows.find((x) => x.item_id === 'ENC-TSK-A')
    return [r?.status, r?.superseded_at ?? null]
  }
  it('takes superseded and its time from the read', async () => {
    expect(await read('2026-12-24T03:00:00Z')).toEqual(['superseded', '2026-12-24T22:17:19Z'])
    expect(await read('2026-12-25T00:00:00Z')).toEqual(['superseded', '2026-12-24T22:17:19Z'])
  })
  it('leaves a row with a later write alone: the supersession was reverted', async () => {
    expect(await read('2026-12-25T01:00:00Z')).toEqual(['open', null])
  })
})
