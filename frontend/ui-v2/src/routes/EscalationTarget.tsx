import { CopyIdButton } from '../components/CopyIdButton'
import { RecordLink } from '../components/RecordLink'
import type { EscalationRow } from './escalationRows'

const GITHUB_RUN = /^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\/actions\/runs\/[0-9]+$/

/**
 * What an escalation is about: a record, or for a deploy that waits at GitHub the run where io approves it
 * (ENC-TSK-U77). Only a whole, exact run address becomes a link out; anything else is a record id or plain text.
 */
export function EscalationTarget({ row }: { row: EscalationRow }) {
  const target = row.targetRecordId
  if (!GITHUB_RUN.test(target)) return <RecordLink id={target} />
  const waits = row.bucket === 'pending' && row.kind === 'tool_call'
  return (
    <span className="enc-record-link-copyable">
      <a className="ev2-esc__runlink" href={target} target="_blank" rel="noopener noreferrer" title={target}>
        {waits ? 'Approve in GitHub' : 'Open in GitHub'}
      </a>
      <CopyIdButton id={target} />
    </span>
  )
}
