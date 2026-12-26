/**
 * ENC-TSK-U94, board E8: Plans on a phone. One row per plan: id, project, age, title, how many of its tasks are finished,
 * and its status. A row opens the plan; its waves over time are on that page (PlanTimeline.tsx), so this list asks for no
 * times. The project filter stands at the end, where the board does not reach.
 */
import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { recordHref } from '../routes/recordLink'
import { Alert, Button, Select } from '../design-system'
import { RecordId } from '../components/RecordId'
import { SkeletonCard } from '../components/SkeletonCard'
import { StatusPill } from '../components/StatusPill'
import { shortAge } from '../utils/phoneTime'
import { PLAN_PAGE_SIZE, nextPlanCount, selectPlans } from './lens/selectPlans'
import { planViewsOf } from './planViews'
import type { PlansRow, PlanView } from './planView'
import '../components/recordCard.css'
import './plansList.css'

export interface PlansListProps {
  corpus: readonly PlansRow[]
  now: number
  loading: boolean
  error: string | null
  project: string
  onProjectChange: (project: string) => void
}

const ALL = { label: 'All projects', value: '' }

export function PlansList({ corpus, now, loading, error, project, onProjectChange }: PlansListProps) {
  const [paged, setPaged] = useState({ project, count: PLAN_PAGE_SIZE })
  const count = paged.project === project ? paged.count : PLAN_PAGE_SIZE
  const selection = selectPlans(corpus, { project, count, order: 'changed' })
  const views = planViewsOf(selection.plans, corpus, now)
  const updated = new Map(corpus.map((r) => [r.item_id, r.updated_at]))
  const projects = [...new Set(corpus.filter((r) => r.record_type.toLowerCase() === 'plan' && r.project_id).map((r) => r.project_id as string))].sort()
  const options = [ALL, ...projects.map((p) => ({ label: p, value: p }))]

  if (error) return <Alert type="error" header="Plans could not be loaded">{error}</Alert>
  if (loading && corpus.length === 0) {
    return (
      <div aria-busy="true">
        <SkeletonCard label="Loading plans" />
        <SkeletonCard label="Loading plans" />
        <SkeletonCard label="Loading plans" />
      </div>
    )
  }
  return (
    <div className="ev2-pls">
      <h1 className="ev2-pls__name">Plans</h1>
      {views.length === 0 ? <p>No plans in this project.</p> : null}
      {views.map((v) => <PlanRow key={v.id} plan={v} age={shortAge(updated.get(v.id) ?? v.createdAt, now)} />)}
      <div className="ev2-pls__foot">
        <Select
          selectedOption={options.find((o) => o.value === project) ?? ALL}
          options={options}
          placeholder="Project"
          onChange={({ detail }: { detail: { selectedOption: { value: string } } }) => onProjectChange(detail.selectedOption.value)}
        />
        {selection.hasMore ? (
          <Button variant="normal" onClick={() => setPaged({ project, count: nextPlanCount(count) })}>
            Show {Math.min(PLAN_PAGE_SIZE, selection.remaining)} older plans
          </Button>
        ) : null}
      </div>
    </div>
  )
}

function PlanRow({ plan, age }: { plan: PlanView; age: string }) {
  const { nFinished, nSuperseded, nTasks } = plan.stats
  const body = (
    <>
      <span className="ev2-rc__feed-top">
        <span className="ev2-rc__feed-ids">
          <span className="ev2-rc__feed-kind">Plan</span>
          <RecordId id={plan.id} nested />
          <span className="ev2-rc__feed-project">{plan.project}</span>
        </span>
        {age ? <span className="ev2-rc__feed-time">{age}</span> : null}
      </span>
      <span className="ev2-rc__feed-title">{plan.title}</span>
      <span className="ev2-pls__progress">
        <span
          className="ev2-pls__bar" role="progressbar" aria-valuemin={0} aria-valuemax={nTasks} aria-valuenow={nFinished}
          aria-label={nSuperseded > 0 ? `${nFinished} of ${nTasks} tasks finished, ${nSuperseded} superseded` : `${nFinished} of ${nTasks} tasks closed`}
        >
          <span style={{ width: `${nTasks > 0 ? (100 * nFinished) / nTasks : 0}%` }} />
        </span>
        <span className="ev2-pls__count">{nFinished} of {nTasks}</span>
      </span>
      <span className="ev2-rc__feed-chips"><StatusPill status={plan.status} kind="plan" /></span>
    </>
  )
  const className = 'ev2-rc ev2-rc--feed ev2-pls__row'
  return plan.project ? (
    <Link to={recordHref(plan.project, 'plan', plan.id)} className={className} data-type="plan">{body}</Link>
  ) : (
    <div className={className} data-type="plan">{body}</div>
  )
}
