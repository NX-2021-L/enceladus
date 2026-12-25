import { lazy, Suspense, type ReactNode } from 'react'
import { Map as MapIcon } from 'lucide-react'
import type { Plan } from '../types/records'
import { ContextNodeBadges } from '../components/ContextNodeBadges'
import { ActiveSessionChip, CategoryChip, CheckoutChip, ComponentChips, PriorityChip } from '../components/ChipRow'
import { PlanGraphExplorer } from '../components/PlanGraphExplorer'
import { MetaRow, Metric, Prose, SectionHeading } from '../components/PrimitiveCard'
import { CheckoutVitalValue, NeighborsTab, RecordDetailHub, WorklogTab, useRecordHubTabJump } from '../components/RecordDetailHub'
import { isCheckedOut } from '../utils/transitionArcs'
import { loadOrFallback } from '../shell/phoneShell'
import type { PlanTimeline as TimelineType } from '../plans/PlanTimeline'

// Only a phone draws it, so nothing else downloads it.
const PlanTimeline = lazy(() => loadOrFallback<typeof TimelineType>(() => import('../plans/PlanTimeline').then((m) => m.PlanTimeline), () => null))

export function PlanPrimitive({ record }: { record: Plan }) {
  const checkedOut = isCheckedOut(record)
  const description = record.description?.trim() ? record.description : (record.intent ?? '')
  const vitals = [
    { label: 'Priority', value: record.priority },
    { label: 'Project', value: record.project_id },
    { label: 'Category', value: record.category ?? 'Uncategorized' },
    ...(record.transition_type ? [{ label: 'Transition type', value: record.transition_type }] : []),
    ...(record.checked_out_by
      ? [{ label: 'Checkout', value: <CheckoutVitalValue by={record.checked_out_by} state={record.checkout_state} /> }]
      : []),
  ]

  return (
    <RecordDetailHub
      recordId={record.plan_id}
      kindLabel="Plan"
      title={record.title}
      status={record.status}
      priority={record.priority}
      vitals={vitals}
      chips={
        <>
          <PriorityChip priority={record.priority} />
          <ActiveSessionChip active={record.active_agent_session} sessionId={record.active_agent_session_id} checkedOut={checkedOut} />
          <CheckoutChip
            checkedOut={checkedOut}
            checkedOutBy={record.checked_out_by}
            checkedInBy={record.checked_in_by}
          />
          <CategoryChip category={record.category} />
        </>
      }
      tags={<ComponentChips components={record.components} />}
      mutation={{
        projectId: record.project_id,
        recordType: 'plan',
        recordId: record.plan_id,
        status: record.status,
        checkedOut,
        syncVersion: record.sync_version,
        metadata: record as unknown as Record<string, unknown>,
      }}
      actions={record.github_issue_url ? [{ label: 'GitHub ↗', href: record.github_issue_url }] : []}
      overview={
        <>
          <SectionHeading>Description</SectionHeading>
          <Prose projectId={record.project_id}>{description}</Prose>
          {record.intent && record.description?.trim() ? (
            <>
              <SectionHeading>Intent</SectionHeading>
              <Prose projectId={record.project_id}>{record.intent}</Prose>
            </>
          ) : null}
        </>
      }
      timeline={<Suspense fallback={null}><PlanTimeline planId={record.plan_id} /></Suspense>}
      details={
        <>
          <MetaRow label="Objectives">
            <TabJumpCounter tabId="neighbors" label="objectives — open Neighbors tab">
              <MapIcon size={14} strokeWidth={1.5} color="var(--accent)" />
              <Metric>{record.objectives_set?.length ?? 0}</Metric>
            </TabJumpCounter>
          </MetaRow>
          <MetaRow label="Attached docs">
            <TabJumpCounter tabId="neighbors" label="attached documents — open Neighbors tab">
              <Metric>{record.attached_documents?.length ?? 0}</Metric>
            </TabJumpCounter>
          </MetaRow>
          <PlanGraphExplorer
            projectId={record.project_id}
            planId={record.plan_id}
            objectiveIds={record.objectives_set ?? []}
          />
          <ContextNodeBadges contextNode={record.context_node} />
        </>
      }
      neighbors={
        <NeighborsTab
          projectId={record.project_id}
          groups={[
            { label: 'Objectives', ids: record.objectives_set, type: 'task' },
            { label: 'Attached documents', ids: record.attached_documents, type: 'document' },
            { label: 'Related tasks', ids: record.related_task_ids, type: 'task' },
          ]}
          typedEdges={record.typed_relationships}
        />
      }
      worklog={<WorklogTab history={record.history} projectId={record.project_id} kind="plan" />}
    />
  )
}

/** ENC-TSK-P59 (ENC-ISS-724): link-styled counters now DO something — they
 * jump the hub to the Neighbors tab where the ids are enumerated. */
function TabJumpCounter({
  tabId,
  label,
  children,
}: {
  tabId: string
  label: string
  children: ReactNode
}) {
  const jump = useRecordHubTabJump()
  if (!jump) {
    return (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-2)' }}>
        {children}
      </span>
    )
  }
  return (
    <button
      type="button"
      className="plan-primitive__tabjump"
      aria-label={label}
      onClick={() => jump(tabId)}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 'var(--space-2)',
        background: 'none',
        border: 'none',
        padding: 0,
        cursor: 'pointer',
        color: 'var(--accent)',
        font: 'inherit',
      }}
    >
      {children}
    </button>
  )
}
