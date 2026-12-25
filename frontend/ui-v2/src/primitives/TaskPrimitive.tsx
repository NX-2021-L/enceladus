import { ListChecks } from 'lucide-react'
import type { Task } from '../types/records'
import { ContextNodeBadges } from '../components/ContextNodeBadges'
import { ActiveSessionChip, CheckoutChip, ComponentChips, PriorityChip } from '../components/ChipRow'
import { MetaRow, Metric, Prose, SectionHeading } from '../components/PrimitiveCard'
import { EvidenceTab, CheckoutVitalValue, NeighborsTab, RecordDetailHub, WorklogTab } from '../components/RecordDetailHub'
import { isCheckedOut } from '../utils/transitionArcs'

export function TaskPrimitive({ record }: { record: Task }) {
  const checkedOut = isCheckedOut(record)
  const vitals = [
    { label: 'Priority', value: record.priority },
    { label: 'Project', value: record.project_id },
    ...(record.transition_type ? [{ label: 'Transition type', value: record.transition_type }] : []),
    ...(record.checked_out_by
      ? [{ label: 'Checkout', value: <CheckoutVitalValue by={record.checked_out_by} state={record.checkout_state} /> }]
      : []),
  ]

  return (
    <RecordDetailHub
      recordId={record.task_id}
      kindLabel="Task"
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
        </>
      }
      tags={<ComponentChips components={record.components} />}
      mutation={{
        projectId: record.project_id,
        recordType: 'task',
        recordId: record.task_id,
        status: record.status,
        transitionType: record.transition_type,
        checkedOut,
        syncVersion: record.sync_version,
        metadata: record as unknown as Record<string, unknown>,
      }}
      actions={record.github_issue_url ? [{ label: 'GitHub ↗', href: record.github_issue_url }] : []}
      overview={
        <>
          <SectionHeading>Description</SectionHeading>
          <Prose projectId={record.project_id}>{record.description}</Prose>
        </>
      }
      details={
        <>
          <MetaRow label="Assigned">{record.assigned_to ?? 'Unassigned'}</MetaRow>
          <MetaRow label="Checklist">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-2)' }}>
              <ListChecks size={14} strokeWidth={1.5} color="var(--accent)" />
              <Metric>
                {record.checklist_done ?? 0}/{record.checklist_total ?? 0}
              </Metric>
            </span>
          </MetaRow>
          <ContextNodeBadges contextNode={record.context_node} />
        </>
      }
      neighbors={
        <NeighborsTab
          projectId={record.project_id}
          groups={[
            { label: 'Related tasks', ids: record.related_task_ids, type: 'task' },
            { label: 'Related issues', ids: record.related_issue_ids, type: 'issue' },
            { label: 'Related features', ids: record.related_feature_ids, type: 'feature' },
            { label: 'Subtasks', ids: record.subtask_ids, type: 'task' },
          ]}
          typedEdges={record.typed_relationships}
        />
      }
      worklog={<WorklogTab history={record.history} projectId={record.project_id} kind="task" />}
      evidence={<EvidenceTab criteria={record.acceptance_criteria} projectId={record.project_id} />}
    />
  )
}
