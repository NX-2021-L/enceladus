/** DVP-TSK-A24 (E4-R28/R31): one catalog group, one type per gate kind. ENC-TSK-R80-0G adds the anomaly type (ENC-FTR-150 AC-7). */
import { ANOMALY_GROUP_ID, ANOMALY_TYPE_ID, anomalyNotifyType, type NotifyCatalog, type NotifyType } from '@io-kit/notify'

const KINDS: { id: string; label: string; desc: string }[] = [
  { id: 'acceptance', label: 'Acceptance', desc: 'A task awaits acceptance evidence sign-off' },
  { id: 'escalation', label: 'Escalation', desc: 'A governed mutation needs your approval' },
  { id: 'tool_call', label: 'Tool call', desc: 'A gated tool call needs approval' },
  { id: 'reconciliation', label: 'Reconciliation', desc: 'A record mismatch needs a ruling' },
  { id: 'limit', label: 'Limit', desc: 'A limit or budget needs raising' },
  { id: 'security', label: 'Security', desc: 'A security-sensitive action needs approval' },
  { id: 'stale_lock', label: 'Stale lock', desc: 'A stale lock needs release' },
  { id: 'drift', label: 'Drift', desc: 'A record drifted from what was approved' },
  { id: 'notice', label: 'Notice', desc: 'An informational notice to acknowledge' },
]

const types: Record<string, NotifyType> = {}
for (const k of KINDS) {
  types[k.id] = {
    group: 'escalations',
    label: k.label,
    desc: k.desc,
    title: 'Escalation · {risk}',
    generic: 'A decision is waiting in Enceladus',
    detailed: '{project_id}: {kind} — {summary}',
  }
}

/** ENC-TSK-S84: an agent proposed a component; io decides in the registry (deep link /component-registry/proposals/$ref). */
const COMPONENT_PROPOSAL_TYPE: NotifyType = {
  group: 'components',
  label: 'Component proposal',
  desc: 'An agent proposed a component for your approval',
  title: 'Component proposal',
  generic: 'A component proposal is waiting in Enceladus',
  detailed: '{project_id}: {summary}',
}

/**
 * ENC-FTR-154 / ENC-TSK-T50: governed pings. A one-shot push io asked for: it fires when a record
 * reaches a state or an agent cites evidence, or once when its deadline passes. Off by default like
 * every type (absent == disabled). Text matches the sender (coordination_api pings.render, DOC-419261DC0870
 * section 4.5); the push itself carries the deep link to the record, or to the evidence document.
 */
const PING_TYPE: NotifyType = {
  group: 'pings',
  label: 'Ping',
  desc: 'A ping you asked an agent to set has fired, or is overdue',
  title: 'Ping',
  generic: 'A ping you set has fired.',
  detailed: '{record_id} {status}: {label}',
}

export const escalationCatalog: NotifyCatalog = {
  groups: [{ id: 'escalations', label: 'Escalations' }, { id: ANOMALY_GROUP_ID, label: 'Anomalies' }, { id: 'components', label: 'Components' }, { id: 'pings', label: 'Pings' }],
  types: { ...types, [ANOMALY_TYPE_ID]: anomalyNotifyType, component_proposal: COMPONENT_PROPOSAL_TYPE, ping: PING_TYPE },
  levels: { generic: 'Generic', detailed: 'Detailed', hint: 'Detailed shows the project, kind and summary on the lock screen.' },
  extraFields: [
    {
      id: 'min_risk', label: 'Minimum risk', kind: 'select',
      options: ['low', 'medium', 'high', 'critical'].map((v) => ({ value: v, label: v })),
    },
  ],
  sample: { risk: 'high', project_id: 'devops', kind: 'escalation', summary: 'Rotate signing key', service: 'AWS Lambda', impact: '$41.20', record_id: 'ENC-TSK-T48', status: 'closed', label: 'ship the ping checker' },
}
