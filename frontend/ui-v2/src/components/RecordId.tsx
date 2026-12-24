import { CopyIdButton } from './CopyIdButton'
import './copyIdButton.css'

/**
 * A record id with its copy button (JetBrains Mono, teal: Law 5, "telemetry is decoration").
 *
 * ENC-TSK-U54 / ENC-FTR-151: the button is the default. `noCopy` takes it away and needs the reason in words; the only
 * good one is that the same id already has a button right beside it. `nested` is for an id inside a link or a button.
 */
export function RecordId({
  id,
  className = 'enc-record-id enc-id',
  nested,
  noCopy,
}: {
  id: string
  className?: string
  nested?: boolean
  noCopy?: string
}) {
  const text = <span className={className}>{id}</span>
  if (noCopy) return text
  return (
    <span className="enc-record-link-copyable">
      {text}
      <CopyIdButton id={id} nested={nested} />
    </span>
  )
}
