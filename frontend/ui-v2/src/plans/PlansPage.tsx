/**
 * ENC-TSK-S98-0B (ENC-PLN-108 W3.2): the Plans page content, DOC-5E1E205FA664 sections 5.7 and 5.12, structure from the
 * approved canvas (Main.dc.html). Presentation only: it takes a corpus and a clock and fetches nothing. The route, the menu
 * entry and the corpus hook are W3.3; the animation layer is W4.
 *
 * Shipped components only: PageHeader, RecordLink, StatusPill, Tag, Select, Button, SkeletonCard and Alert.
 *
 * ENC-TSK-T53 (DOC-EF1B4457188F P-6, P-7, P-8): a mono "Plan telemetry" eyebrow above the title, a lead sentence with the
 * figures of the plans on the page, and one tooltip for the whole page (PlanTipProvider).
 */
import { useEffect, useState } from 'react'
import { Alert, Button, Select } from '../design-system'
import { PageHeader } from '../components/PageHeader'
import { SkeletonCard } from '../components/SkeletonCard'
import { formatFreshStamp, toMs } from './format'
import type { TimeInput } from './lens/layoutTime'
import { PLAN_PAGE_SIZE, nextPlanCount, selectPlans } from './lens/selectPlans'
import { PlanCard } from './PlanCard'
import { PlanTipProvider } from './PlanTip'
import { pageStatsOf, type PlansRow } from './planView'
import { planViewsOf } from './planViews'
import { getDeviceWaveOverrideStore, useWaveOverrides, type WaveOverrideStore } from './waveOverrides'
import { usePlanMotion } from './motion'
import './plans.css'

export interface PlansPageProps {
  /** Every row the page may draw: plans, and the tasks and objectives their waves are made of. */
  corpus: readonly PlansRow[]
  /** The clock. Passed in so rendering reads none: an open bar runs to this instant. */
  now: TimeInput
  /** Corpus `lastSeededAt`; the freshness text is omitted when absent. */
  asOf?: TimeInput | null
  /** The corpus is older than it should be: the freshness dot takes the caution colour. */
  stale?: boolean
  /** D-6: the corpus is the device copy and its sync is still running; the freshness text says so, with no live dot. */
  warm?: boolean
  /**
   * ENC-TSK-T47 (DOC-AE30A50B5D31 D-4): the paint gate. While true the page draws only its header (no count) and three
   * skeleton cards, so nothing is drawn that then reorders or fills in.
   */
  loading?: boolean
  /** D-4: the page was drawn by the 12 s fail-open before the time scale landed. It fills in when it does. */
  timeScaleLoading?: boolean
  /** The time scale could not be read: structure still draws, and this line says why the bars are missing. */
  timeScaleError?: string | null
  /** D-5: visible plans whose times have not landed. Each draws a skeleton row in its place, never a blank card. */
  pendingPlanIds?: ReadonlySet<string>
  error?: string | null
  /**
   * ENC-TSK-T16 W7-F1: the device cache is unusable and this session is memory-only. Deliberately NOT `error` --
   * every card still draws from the network. It is shown so a page that silently lost its warm start says so.
   */
  storageFault?: string | null
  onRefresh?: () => void
  /** Where manual toggles are remembered; the device's own store when omitted. */
  overrideStore?: WaveOverrideStore
  /**
   * ENC-TSK-S98-0C (W3.3): the project filter, controlled. When omitted the page keeps its own state, which is what
   * the W3.2 tests and fixtures use; the /plans route passes it so the selection is mirrored in `?project=`.
   */
  project?: string
  onProjectChange?: (project: string) => void
  /**
   * ENC-TSK-T47: how many plans are visible, controlled. The route owns it so the lens can ask for exactly the visible
   * plans' times; uncontrolled (the page's own state) when omitted.
   */
  count?: number
  onCountChange?: (count: number) => void
  /**
   * ENC-TSK-T53 (DOC-EF1B4457188F section 9.1): the viewport is desktop. The route passes its matchMedia subscription;
   * phone (false) when omitted, the rule that held before io's ruling.
   */
  desktop?: boolean
}

const NO_PENDING: ReadonlySet<string> = new Set()

const ALL_PROJECTS = { label: 'All projects', value: '' }

export function PlansPage({
  corpus,
  now,
  asOf = null,
  stale = false,
  warm = false,
  loading = false,
  timeScaleLoading = false,
  timeScaleError = null,
  pendingPlanIds = NO_PENDING,
  error = null,
  storageFault = null,
  onRefresh,
  overrideStore,
  project: projectProp,
  onProjectChange,
  count: countProp,
  onCountChange,
  desktop = false,
}: PlansPageProps) {
  const store = overrideStore ?? getDeviceWaveOverrideStore()
  const overrides = useWaveOverrides(store)
  const [ownProject, setOwnProject] = useState('')
  const [ownCount, setOwnCount] = useState(PLAN_PAGE_SIZE)
  // Controlled when the route supplies it, uncontrolled otherwise.
  const project = projectProp ?? ownProject
  const setProject = (next: string) => {
    if (projectProp === undefined) setOwnProject(next)
    onProjectChange?.(next)
  }
  const count = countProp ?? ownCount
  const setCount = (next: number) => {
    if (countProp === undefined) setOwnCount(next)
    onCountChange?.(next)
  }

  // No hand-written memoisation: the React Compiler memoises these (AC-16).
  const projects = [...new Set(corpus.filter((r) => r.record_type.toLowerCase() === 'plan' && r.project_id).map((r) => r.project_id as string))].sort()
  const options = [ALL_PROJECTS, ...projects.map((p) => ({ label: p, value: p }))]
  const selected = options.find((o) => o.value === project) ?? ALL_PROJECTS

  const selection = selectPlans(corpus, { project, count })
  // ENC-TSK-S99-0B (W4.2): only the plans whose own rows changed are rebuilt. The corpus array gets a new identity
  // on every heal, so this has to be keyed on content -- see planViews.ts for why the row `version` is not enough.
  const views = planViewsOf(selection.plans, corpus, now)

  // ENC-TSK-S99-0A (W4.1): the change set drives the motion. Only the completion hold (D-10) needs holding here;
  // every other transition falls out of the lens state plus the transitions already in plans.css.
  const motion = usePlanMotion({ plans: selection.plans, rows: corpus })

  // A manual toggle is discarded once its wave's state or hotness has changed (D-3). The store holds the rule; this is the
  // only place that tells it what the waves are now.
  //
  // Keyed on the serialised wave states rather than on `views`, because `views` is a fresh array on every render even
  // when every card in it was a cache hit (W4.2) -- and reconcile writes to device storage, which an idle page must
  // not do once a minute for nothing (criterion 12).
  const liveWaves = JSON.stringify(
    Object.fromEntries(views.flatMap((v) => v.waves.map((w) => [w.key, { state: w.state, hot: w.hot }] as const))),
  )
  useEffect(() => {
    store.reconcile(JSON.parse(liveWaves) as Record<string, { state: 'todo' | 'active' | 'done'; hot: boolean }>)
  }, [store, liveWaves])

  // P-7: the lead sentence's figures, from the cards the page drew (pending plans have no times yet and are left out).
  const lead = pageStatsOf(views.filter((v) => !pendingPlanIds.has(v.id)))

  const asOfMs = toMs(asOf)
  const nowMs = toMs(now) ?? 0
  // The gate (D-4) holds the whole body, legend included, so the first thing drawn is the finished page.
  const gated = loading && !error

  return (
    <div className="pl">
      <div className="pl-head">
        <div className="pl-head__title">
          <p className="pl-eyebrow">Plan telemetry</p>
          <PageHeader title="Plans" count={gated ? undefined : selection.total} />
        </div>
        <div className="pl-tools">
          {asOfMs !== null ? (
            warm ? (
              // D-6: a device copy whose sync is still running is not "current", and gets no live dot.
              <span className="pl-fresh" data-warm="true" title="The device copy; the corpus sync is still running">
                updating, device copy from {formatFreshStamp(asOfMs, nowMs)}
              </span>
            ) : (
              <span className="pl-fresh" data-stale={stale ? 'true' : undefined} title="Corpus lastSeededAt: moves on every heal">
                current as of {formatFreshStamp(asOfMs, nowMs)}
              </span>
            )
          ) : null}
          <button type="button" className="pl-iconbtn" aria-label="Refresh the corpus" onClick={onRefresh}>
            <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
              <path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" />
              <path d="M21 3v5h-5" />
              <path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" />
              <path d="M8 16H3v5" />
            </svg>
          </button>
          <div className="pl-filter">
            <Select
              selectedOption={selected}
              options={options}
              placeholder="Project"
              onChange={({ detail }: { detail: { selectedOption: { value: string } } }) => {
                setProject(detail.selectedOption.value)
                setCount(PLAN_PAGE_SIZE)
              }}
            />
          </div>
        </div>
      </div>

      {!gated && !error && lead.nPlans > 0 ? (
        <p className="pl-lead">
          Showing the latest <b>{lead.nPlans}</b> {lead.nPlans === 1 ? 'plan' : 'plans'} by creation date{' '}
          {project ? (
            <>
              in <b>{project}</b>
            </>
          ) : (
            'across all projects'
          )}
          : <b>{lead.nTasks}</b> tree tasks, <b>{lead.nClosed}</b> closed{lead.nSuperseded > 0 ? <>, <b>{lead.nSuperseded}</b> superseded</> : null}.
          {lead.medianWait ? (
            <>
              {' '}
              The median leaf task waited <b>{lead.medianWait}</b> between creation and first checkout
              {lead.medianWork ? (
                <>
                  , then took <b>{lead.medianWork}</b> from checkout to close
                </>
              ) : null}
              .
            </>
          ) : lead.medianWork ? (
            <>
              {' '}
              The median leaf task took <b>{lead.medianWork}</b> from checkout to close.
            </>
          ) : null}
        </p>
      ) : null}

      {gated ? null : (
      <ul className="pl-legend" aria-label="How to read a lane">
        <li>
          <span className="pl-key">
            <span className="pl-c" style={{ left: '50%' }} />
          </span>
          Created
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-wait" data-open="true" style={{ left: 0, width: '100%' }} />
          </span>
          Not started, waiting for checkout
        </li>
        {/* ENC-TSK-T55 (io): bar colour is the task's status role. */}
        <li>
          <span className="pl-key">
            <span className="pl-work" data-role="active" data-open="true" style={{ left: 0, width: '100%' }} />
          </span>
          In progress
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-work" data-role="waiting" data-open="true" style={{ left: 0, width: '100%' }} />
          </span>
          In PR
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-work" data-role="caution" data-open="true" style={{ left: 0, width: '100%' }} />
          </span>
          Coding updates
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-work" data-role="done" style={{ left: 0, width: '100%' }} />
          </span>
          Checked out to closed
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-z" style={{ left: '50%' }} />
          </span>
          Closed
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-z" data-superseded="true" style={{ left: '50%' }} />
          </span>
          Superseded
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-band" style={{ left: 0, width: '100%' }} />
          </span>
          Wave window
        </li>
        <li>
          <span className="pl-key">
            <span className="pl-gap" style={{ left: 0, width: '100%', top: 0, bottom: 0 }} />
          </span>
          Folded idle gap
        </li>
      </ul>
      )}

      {storageFault ? (
        <Alert type="warning" header="This device could not open its saved copy">
          Plans are loading over the network instead, so the first paint is slower and nothing is kept for next time.
          Everything on the page is current.
        </Alert>
      ) : null}

      {!gated && timeScaleLoading ? <p className="pl-note" role="status">Time scale is still loading</p> : null}
      {!gated && !timeScaleLoading && timeScaleError ? (
        <p className="pl-note" role="status">
          The time scale could not be read, so bars and rings are missing: {timeScaleError}
        </p>
      ) : null}

      {error ? (
        <Alert type="error" header="Plans could not be loaded">
          {error}
        </Alert>
      ) : gated ? (
        <div className="pl-list" aria-busy="true">
          <SkeletonCard label="Loading plans" />
          <SkeletonCard label="Loading plans" />
          <SkeletonCard label="Loading plans" />
        </div>
      ) : (
        <PlanTipProvider>
        <div className="pl-list">
          {views.length === 0 ? <p className="pl-empty">No plans in this project.</p> : null}
          {views.map((v) =>
            // D-5: a newly requested plan holds a skeleton row until its times land; drawn cards are never blanked.
            pendingPlanIds.has(v.id) ? (
              <SkeletonCard key={v.id} label={`Loading ${v.id}`} />
            ) : (
              <PlanCard key={v.id} plan={v} overrides={overrides} onToggle={store.set} heldOpen={motion.heldOpen} desktop={desktop} />
            ),
          )}
        </div>
        </PlanTipProvider>
      )}

      {selection.hasMore && !error && !gated ? (
        <div className="pl-foot">
          <Button variant="normal" onClick={() => setCount(nextPlanCount(count))}>
            Show {Math.min(PLAN_PAGE_SIZE, selection.remaining)} older plans
          </Button>
        </div>
      ) : null}
    </div>
  )
}
