/**
 * ENC-TSK-S98-0C (ENC-PLN-108 W3.3), reworked by ENC-TSK-T47 (ENC-ISS-933, DOC-AE30A50B5D31 section 9): the one piece
 * of I/O the Plans page has.
 *
 * The lens itself is pure (DOC-5E1E205FA664 section 5.6) and knows nothing about the corpus or the kit. This hook is
 * the adapter between them: it maps the live corpus into `PlansRow`s and overlays the three lifecycle timestamps
 * from the plan-scoped read.
 *
 * Where each fact comes from:
 *   - STRUCTURE (parent, wave, objectives_set, status) and the PLAN ORDER come from the CORPUS. Ruling D-28 keeps
 *     `parent` on the corpus row, and since ENC-TSK-T46 (D-1a, io's Q-1 ruling) a PLAN row carries `created_at`, so
 *     the device copy is ordered newest-first with no read at all.
 *   - TASK TIME (created_at, first_checked_out_at, closed_at) and the plans' own checkout and close times come from
 *     POST /feed/plan-scope {ids}: one request per page, for exactly the visible plans and their trees (D-2, D-3).
 *     On a filter change or "Show older plans" only the ids not already held are asked for; the stamps are write-once
 *     facts, so a held value never needs fetching again within a page open.
 *
 * And the PAINT GATE (D-4, io's ask): the page shows nothing but its header and skeletons until the corpus sync has
 * settled and the first page's times have landed (or failed), so it never draws cards that then reorder and fill in.
 * It fails open after READY_CEILING_MS. Once drawn, it never goes back to skeletons (D-5).
 */

import { useEffect, useRef, useState } from 'react'
import { corpusRowContractIsCurrent, useEnceladusCorpus } from '../search/CorpusProvider'
import { postPlanScope, type PlanScopeTimes } from '../api/planScope'
import { PLAN_PAGE_SIZE, selectPlans } from './lens/selectPlans'
import { planScopeIds } from './lens/planScopeIds'
import type { PlansRow } from './planView'

/** D-4: render what is ready after this long, with "Time scale is still loading", and fill in when it lands. */
export const READY_CEILING_MS = 12_000

/** Corpus states in which the sync has finished, well or badly. `warm` (device copy, sync running) and `seeding` have not. */
const SETTLED = new Set(['live', 'stale', 'error'])

/** Row types the Plans page can draw. Anything else in the corpus is not its business. */
const LENS_TYPES = new Set(['plan', 'task'])

const text = (v: unknown): string | null => {
  if (typeof v !== 'string') return null
  const t = v.trim()
  return t ? t : null
}

const list = (v: unknown): readonly string[] | null => {
  if (!Array.isArray(v)) return null
  const out = v.map((x) => text(x)).filter((x): x is string => x !== null)
  return out.length ? out : null
}

/**
 * One corpus `IndexRow` as the lens reads it.
 *
 * All THREE lifecycle timestamps are read here, even though no corpus or delta row carries them at corpus scope
 * (ruling D-26). They are read because a LIVE row can: ENC-TSK-S97-0B (W2.2) puts recordCreatedAt,
 * recordFirstCheckedOutAt and recordClosedAt on the /feed/updates event, and `@io-kit/search`'s mergeHeadline writes
 * them into `IndexRow.fields` in snake_case. The seeded row has none of them; a row that has since received a live
 * event has whichever ones its record carried.
 *
 * ENC-TSK-T22 (ENC-ISS-922): before this, only `created_at` was read, so `withTimes`'s fallback to the row's own
 * value was dead code and the event fields W2.2 ships were delivered and then dropped. That is what stopped criterion
 * 8 firing. ENC-TSK-T05's plan-scoped read runs ONCE per page open, so on an already-open page a task's FIRST
 * checkout has no other route to the lens -- and `hot(w)` is defined on first_checked_out_at alone, so without it a
 * freshly checked-out wave turns `active` (which `isCheckedOut` widens to cover) but never `hot`, and
 * `expandedDefault` never opens it.
 */
function toLensRow(row: { id: string; type?: string; title?: string | null; fields?: Record<string, unknown> }): PlansRow {
  const f = row.fields ?? {}
  return {
    item_id: row.id,
    record_type: String(row.type ?? f.record_type ?? ''),
    title: text(row.title) ?? text(f.title),
    project_id: text(f.project_id),
    status: text(f.status),
    checkout_state: text(f.checkout_state),
    parent: text(f.parent),
    wave: text(f.wave),
    objectives_set: list(f.objectives_set),
    created_at: text(f.created_at),
    first_checked_out_at: text(f.first_checked_out_at),
    closed_at: text(f.closed_at),
    superseded_at: text(f.superseded_at),
    // ENC-TSK-T60: every corpus row carries updated_at, and a live event moves it.
    updated_at: text(f.updated_at),
  }
}

/**
 * ENC-TSK-T27 (ENC-ISS-925): the newer of two values for a stamp that only ever moves forward.
 *
 * All three lifecycle stamps are monotonic by W1's design: `created_at` and `first_checked_out_at` are written once
 * (`first_checked_out_at` through `if_not_exists`) and never change, and `closed_at` is only ever overwritten by a
 * LATER close -- never cleared. They are ISO 8601 UTC with a fixed shape, so a lexicographic compare is a time
 * compare. That makes "newest non-null wins" correct for all three and removes the question of source precedence.
 */
const newest = (a: string | null | undefined, b: string | null | undefined): string | null => {
  const x = a ?? null
  const y = b ?? null
  if (x === null) return y
  if (y === null) return x
  return y > x ? y : x
}

/**
 * Resolve each lifecycle stamp from the three places the page can learn it, newest non-null winning.
 *
 * The three: `times`, ENC-TSK-T05's plan-scoped read, made ONCE per page open; `row`, whatever the last live event
 * left on the corpus row (ENC-TSK-S97-0B writes them, ENC-TSK-T22 made the lens read them); and `seen`, what this
 * mount has already been told by either of the other two (ENC-TSK-T27).
 *
 * ENC-TSK-T27 (ENC-ISS-925) replaced T22's one-way "the plan-scope value WINS", and the change is deliberate rather
 * than incidental. That rule is wrong for `closed_at`: the plan-scope read never happens again, so on a page left
 * open, a re-entry and re-close would go on showing the FIRST close time for as long as the page stayed open. Taking
 * the newest is correct because every one of these stamps only moves forward (see `newest`). For `created_at` and
 * `first_checked_out_at` the two rules cannot genuinely disagree, since both are written once and every event
 * carries the same value.
 *
 * `seen` is what makes the whole thing hold: see `rememberRowStamps`.
 */
function withTimes(row: PlansRow, times: PlanScopeTimes | undefined, seen: PlanScopeTimes | undefined): PlansRow {
  if (!times && !seen) return row
  const created = newest(newest(times?.created_at, seen?.created_at), row.created_at)
  const firstOut = newest(newest(times?.first_checked_out_at, seen?.first_checked_out_at), row.first_checked_out_at)
  const closed = newest(newest(times?.closed_at, seen?.closed_at), row.closed_at)
  // ENC-TSK-T55: the tooltip facts come from the plan-scoped read only; no corpus row or live event carries them.
  const count = times?.checkout_count ?? null
  const arc = times?.transition_type ?? null
  // ENC-TSK-T60: updated_at only moves forward, so the newer of the corpus row and the plan-scoped read wins.
  const updated = newest(times?.updated_at, row.updated_at)
  // ENC-TSK-V19: the read's `superseded` holds until the corpus row reports a later write (a supersession can be reverted).
  const superseded = times?.superseded === true && updated === (times.updated_at ?? null)
  if (
    created === (row.created_at ?? null) &&
    firstOut === (row.first_checked_out_at ?? null) &&
    closed === (row.closed_at ?? null) &&
    updated === (row.updated_at ?? null) &&
    !superseded &&
    count === null &&
    arc === null
  ) {
    return row
  }
  return {
    ...row,
    created_at: created,
    first_checked_out_at: firstOut,
    closed_at: closed,
    updated_at: updated,
    ...(superseded ? { status: 'superseded', superseded_at: times.superseded_at ?? row.superseded_at ?? null } : {}),
    ...(count !== null ? { checkout_count: count } : {}),
    ...(arc !== null ? { transition_type: arc } : {}),
  }
}

/**
 * ENC-TSK-T27 (ENC-ISS-925): remember any stamp a corpus row is carrying, so a later row cannot un-say it.
 *
 * This is the whole fix. A live `/feed/updates` event enriches the corpus row with the three stamps (ENC-TSK-S97-0B
 * writes them, `mergeHeadline` lands them in `IndexRow.fields`, ENC-TSK-T22 made `toLensRow` read them), which is
 * what lets a freshly checked-out wave turn hot and open. But ruling D-26 deliberately keeps those stamps OFF every
 * corpus and delta row, so the NEXT 60-second heal delta replaces the enriched row with a bare one and the stamp is
 * gone again -- measured on prod as a wave that expanded on the checkout and re-collapsed 29 seconds later, with
 * nobody touching it. The stamp is a write-once fact, so losing it is never right, and the honest fix is to keep it
 * rather than to put the timestamps back on the delta row, which D-26 and D-30's seed-size bar both forbid.
 *
 * The memory is MODULE-scoped, not a ref and not state, and that is forced rather than chosen. `react-hooks/refs`
 * forbids reading a ref during render, and `react-hooks/set-state-in-effect` forbids the state version, so neither
 * React-held option is available; a module value may be written from an effect and read during render, which is
 * exactly the access pattern this needs. It is also the honest scope: these are immutable facts about records,
 * identical for every component that asks, so there is nothing per-instance about them. It costs test isolation,
 * which `__resetStampMemory` gives back.
 *
 * Monotonic: a field already held can only be replaced by a strictly newer value, so running it twice, or over rows
 * it has already seen, changes nothing.
 */
const stampMemory = new Map<string, PlanScopeTimes>()

/** Every stamp any corpus row has carried in this tab, newest per field. Read during render; written only below. */
export const recallStamps = (id: string): PlanScopeTimes | undefined => stampMemory.get(id)

/** Test seam. The memory is module-scoped on purpose (see `rememberRowStamps`), so tests must clear it themselves. */
export const __resetStampMemory = (): void => {
  stampMemory.clear()
}

function rememberRowStamps(rows: readonly { id: string; fields?: Record<string, unknown> }[]): void {
  const seen = stampMemory
  for (const row of rows) {
    const f = row.fields
    if (!f) continue
    const created = text(f.created_at)
    const firstOut = text(f.first_checked_out_at)
    const closed = text(f.closed_at)
    if (created === null && firstOut === null && closed === null) continue
    const held = seen.get(row.id)
    seen.set(row.id, {
      created_at: newest(held?.created_at, created),
      first_checked_out_at: newest(held?.first_checked_out_at, firstOut),
      closed_at: newest(held?.closed_at, closed),
    })
  }
}


/**
 * D-9: existing device copies were seeded before plan rows carried created_at, and a delta re-sends only rows whose
 * version_seq moved, so an active device would never get the field on its own. One forced re-seed per tab fixes it.
 * Module-scoped because it is per TAB, not per mount: leaving /plans and coming back must not re-seed again.
 */
let reseedState: 'idle' | 'running' | 'done' = 'idle'
/** Mounted lenses to re-render when the re-seed finishes: the kit's own row update can land before the promise does. */
const reseedListeners = new Set<() => void>()

/** Test seam: the re-seed guard is per tab, so tests reset it themselves. */
export const __resetReseedGuard = (): void => {
  reseedState = 'idle'
}

export interface PlansLensOptions {
  /** Project filter; empty or absent means all projects. */
  project?: string | null
  /** One plan's page (phones): only this plan is visible, whatever the filter and the count. */
  only?: string
  /** How many plans are visible: PLAN_PAGE_SIZE, plus PLAN_PAGE_SIZE per "Show older plans". */
  count?: number
}

export interface PlansLens {
  /** Every row the page may draw, structure from the corpus and time from the plan-scoped read. */
  rows: readonly PlansRow[]
  /** Corpus `lastSeededAt` — the honest freshness signal (section 5.8), not a manual-refresh stamp. */
  asOf: string | null
  stale: boolean
  /** D-6: the corpus is the device copy and its sync is still running. */
  warm: boolean
  /** True until the page may draw (D-4): the paint gate, inverted. Once false it stays false (D-5). */
  loading: boolean
  /** The page was drawn by the READY_CEILING_MS fail-open before the first page's times landed. */
  timeScaleLoading: boolean
  /** D-5: visible plans whose times have not landed yet. The page draws a skeleton row for each, never a blank card. */
  pendingPlanIds: ReadonlySet<string>
  /**
   * FATAL only: the corpus could not be read, so there is nothing to draw. A failed plan-scope read is NOT fatal and
   * is reported separately -- the page keeps its wave structure and loses only the time scale.
   */
  error: string | null
  /** The time scale could not be read. Structure still draws; bars and rings are missing. */
  timeScaleError: string | null
  /**
   * The device cache could not be used, so this session is memory-only (@io-kit/search 1.1.3). NOT an error: rows
   * still arrive over the network and every card draws. Surfaced only so a user whose warm start silently vanished
   * can see why the first paint got slower, instead of the page looking broken for no stated reason.
   */
  storageFault: string | null
  refresh: () => void
}

const addAll = (held: ReadonlySet<string>, ids: readonly string[]): ReadonlySet<string> => {
  const next = new Set(held)
  for (const id of ids) next.add(id)
  return next
}

export function usePlansLens({ project = null, count = PLAN_PAGE_SIZE, only }: PlansLensOptions = {}): PlansLens {
  const corpus = useEnceladusCorpus()
  const [times, setTimes] = useState<ReadonlyMap<string, PlanScopeTimes>>(() => new Map())
  /** Ids whose POST has settled, well or badly. A settled id is never asked for again (write-once facts). */
  const [settled, setSettled] = useState<ReadonlySet<string>>(() => new Set())
  /** Settled ids whose POST failed: the authoritative refresh clears these so they are asked for again. */
  const [failed, setFailed] = useState<ReadonlySet<string>>(() => new Set())
  const [scopeError, setScopeError] = useState<string | null>(null)
  const [, setReseedTick] = useState(0)
  const [ceilingPassed, setCeilingPassed] = useState(false)
  const [everReady, setEverReady] = useState(false)
  // Ids asked for and not yet settled. Read and written in effects only, so a re-render never re-asks for them.
  const inflight = useRef(new Set<string>())
  const abort = useRef<AbortController | null>(null)

  useEffect(() => {
    const ac = new AbortController()
    abort.current = ac
    const held = inflight.current
    const timer = setTimeout(() => setCeilingPassed(true), READY_CEILING_MS)
    const onReseeded = () => setReseedTick((n) => n + 1)
    reseedListeners.add(onReseeded)
    return () => {
      ac.abort()
      clearTimeout(timer)
      reseedListeners.delete(onReseeded)
      // StrictMode re-runs effects: forget what this run asked for so the next run asks again.
      held.clear()
    }
  }, [])

  /**
   * ENC-TSK-T27 (ENC-ISS-925): remember every stamp a corpus row has ever carried.
   *
   * Keyed on `corpus.rows` alone, so it runs once per corpus change rather than once per render, and it writes a ref
   * rather than state, so it triggers no render of its own -- the render that follows the live event already has the
   * value on the row itself, and this only has to make it survive the NEXT one. Rows with no stamps, which is nearly
   * all of them, cost three property reads and nothing else.
   */
  useEffect(() => {
    const rows = corpus.rows
    if (!rows || rows.length === 0) return
    rememberRowStamps(rows as readonly { id: string; fields?: Record<string, unknown> }[])
  }, [corpus.rows])

  // No useMemo: the React Compiler is active and memoizes these (eslint AC-16).
  const rows: PlansRow[] = (() => {
    const out: PlansRow[] = []
    for (const row of corpus.rows ?? []) {
      const type = String((row as { type?: string }).type ?? '').toLowerCase()
      if (!LENS_TYPES.has(type)) continue
      const id = (row as { id: string }).id
      out.push(withTimes(toLensRow(row as never), times.get(id), recallStamps(id)))
    }
    return out
  })()

  const corpusSettled = SETTLED.has(corpus.status)
  const plans = rows.filter((r) => r.record_type.toLowerCase() === 'plan')
  const plansDated = plans.every((p) => p.created_at)
  const selection = only ? { plans: plans.filter((p) => p.item_id === only) } : selectPlans(rows, { project: project || null, count })
  const wanted = planScopeIds(selection.plans, rows)
  // Each id travels with the project from its own corpus row: the server keys the read by it (ENC-TSK-T46 follow-up).
  const projectOf = new Map(rows.map((r) => [r.item_id, r.project_id ?? '']))
  const wantedKey = wanted.map((id) => `${id}\u0001${projectOf.get(id) ?? ''}`).join('\u0002')

  // D-9: once per tab, when the settled corpus still holds plan rows from before they carried created_at. Not once
  // this device has synced under the current row contract: then an undated plan is a plan with no date, and a 4.9 MB
  // re-seed would not give it one.
  const reseeding = reseedState === 'running'
  const needsReseed = corpusSettled && plans.length > 0 && !plansDated && reseedState === 'idle' && !corpusRowContractIsCurrent()
  const { refresh: corpusRefresh } = corpus
  useEffect(() => {
    if (!needsReseed || reseedState !== 'idle') return
    // Module state, not React state: the guard is per tab, and the gate reads it during render (as T27's memory is).
    reseedState = 'running'
    // The kit keeps status 'live' through a forced re-seed, so the gate waits on the promise, not on status.
    void corpusRefresh({ seed: true })
      .catch(() => undefined)
      .finally(() => {
        reseedState = 'done'
        for (const notify of reseedListeners) notify()
      })
  }, [needsReseed, corpusRefresh])

  /**
   * D-3: one POST per page for the ids not already held. The order is already right from the device copy when its
   * plan rows are dated, so the ask goes out while the sync is still running (`warm`) rather than after it; anything
   * the sync then adds to the page is asked for on the next pass.
   */
  const canAsk = !reseeding && !needsReseed && rows.length > 0 && (corpusSettled || (corpus.status === 'warm' && plansDated))
  useEffect(() => {
    if (!canAsk) return
    const ac = abort.current
    if (!ac || ac.signal.aborted) return
    const asks = (wantedKey ? wantedKey.split('\u0002') : []).map((pair) => {
      const [id, project] = pair.split('\u0001')
      return { id, project_id: project || null }
    })
    const pending = asks.filter((a) => !settled.has(a.id) && !inflight.current.has(a.id))
    const ask = pending.map((a) => a.id)
    if (ask.length === 0) return
    for (const id of ask) inflight.current.add(id)
    postPlanScope(pending, { signal: ac.signal })
      .then((result) => {
        if (ac.signal.aborted) return
        setTimes((prev) => {
          const next = new Map(prev)
          for (const [id, t] of result.times) next.set(id, t)
          return next
        })
        setScopeError(null)
      })
      .catch((err: unknown) => {
        if (ac.signal.aborted) return
        // A failed overlay is not a failed page: structure still draws, the time scale is just missing.
        setScopeError(err instanceof Error ? err.message : 'Could not read the plan time scale')
        setFailed((prev) => addAll(prev, ask))
      })
      .finally(() => {
        for (const id of ask) inflight.current.delete(id)
        if (!ac.signal.aborted) setSettled((prev) => addAll(prev, ask))
      })
  }, [canAsk, wantedKey, settled])

  // The gate (D-4). Every visible plan and tree id must have settled; a failed read counts as settled.
  const pageSettled = wanted.every((id) => settled.has(id))
  const gateOpen = corpusSettled && !reseeding && !needsReseed && pageSettled
  // D-5: once drawn, never back to skeletons. Adjusting state while rendering, as React documents for derived state.
  if (gateOpen && !everReady) setEverReady(true)
  // Fail open only when there is something to draw: a cold seed still streaming its first rows keeps its skeleton.
  const failedOpen = ceilingPassed && rows.length > 0 && !gateOpen && !everReady
  const ready = everReady || gateOpen || failedOpen || Boolean(corpus.error && rows.length === 0)
  const pendingPlanIds = new Set(selection.plans.map((p) => p.item_id).filter((id) => !settled.has(id)))

  return {
    rows,
    asOf: corpus.lastSeededAt ?? null,
    stale: Boolean(corpus.staleNotice),
    warm: corpus.status === 'warm',
    loading: !ready,
    timeScaleLoading: failedOpen,
    pendingPlanIds: ready && !failedOpen ? pendingPlanIds : new Set(),
    // Deliberately NOT merged with scopeError: PlansPage treats `error` as fatal and replaces the whole page with
    // "Plans could not be loaded". Losing the time scale must not cost io the structure, which comes from the corpus
    // and is still perfectly good. Found on gamma, where /feed/plan-scope 404'd and blanked a page showing 60 plans.
    error: corpus.error ? String(corpus.error) : null,
    timeScaleError: scopeError,
    storageFault: corpus.storageFault ?? null,
    /**
     * AUTHORITATIVE: `{ seed: true }` is what forces a full re-seed. Without it the kit's sync() takes the
     * heal-only branch whenever the stored seed is younger than seedMaxAgeMs, which W2.5 set to 24 hours --
     * `doSeed = o.seed === true || !(fresh && haveCursors)`. A plain refresh() therefore issues /feed/delta and
     * never /feed/corpus, and a delta only returns rows whose version_seq moved.
     *
     * That matters here more than anywhere else in the app: W2.1 widened the corpus ROW SHAPE, and a row whose
     * record has not changed since never comes down again. On gamma this left plans sitting at their pre-W2.1
     * fields -- no objectives_set, no parent, no wave -- so every card read "0 tree tasks in 0 waves" and the
     * page's own refresh control could not repair it. CorpusRefreshButton already passes the flag for its
     * authoritative mode; this one did not.
     *
     * ENC-TSK-T47: it also forgets the ids whose time read FAILED, so they are asked for again.
     */
    refresh: () => {
      if (failed.size > 0) {
        setSettled((prev) => new Set([...prev].filter((id) => !failed.has(id))))
        setFailed(new Set())
      }
      void corpus.refresh({ seed: true })
    },
  }
}
