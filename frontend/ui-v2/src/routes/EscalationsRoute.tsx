/**
 * Escalations -- io's approval cockpit (ENC-TSK-O40 / ENC-FTR-121 Ph3), restored by DVP-TSK-A20.
 *
 * DVP-TSK-970 made /escalations the ONE all-projects inbox on @io-kit/gates; DVP-TSK-981 removed
 * the pre-kit page with its per-project fan-out and ESC-only reader. io asked for the cockpit look
 * and feel back (2026-10-12), so the original presentation (PageHeader, pending/terminal tabs,
 * StackedTable rows, modal decide flow) is the default again, rendered on the hub data and the kit
 * decide path: see EscalationsCockpit.tsx / escalationCockpit.ts. The route owns the single
 * PageHeader (layout contract); the cockpit reports its pending count up.
 */
import { useState } from 'react'
import { useParams } from '@tanstack/react-router'
import { PageHeader } from '../components/PageHeader'
import { useDocumentTitle } from '../hooks/useDocumentTitle'
import { EscalationsCockpit } from './EscalationsCockpit'
import { usePhoneShell } from '../shell/phoneShell'

export function EscalationsRoute({ escalationId }: { escalationId?: string } = {}) {
  useDocumentTitle('Escalations')
  const [pending, setPending] = useState<number | null>(null)
  const phone = usePhoneShell()
  // Board E6: the page is the escalation, headed by its own title.
  const phonePage = phone && escalationId !== undefined
  return (
    <div className="ev2-page">
      {phonePage ? null : <PageHeader
        title="Escalations"
        count={pending === null ? undefined : `${pending} pending`}
        description="Every gate from every project that needs a human verdict. Approve or deny with the exact call shown; each verdict is bound to the card's version and recorded as a receipt."
      />}
      {/* A choice or a note never carries over from one escalation's page to the next. */}
      <EscalationsCockpit key={phonePage ? escalationId : 'list'} focusId={escalationId} phonePage={phonePage} onPendingCount={setPending} />
    </div>
  )
}

/** /escalations/$escalationId: the push deep link (E4-R31). */
export function EscalationDeepRoute() {
  const { escalationId } = useParams({ strict: false }) as { escalationId?: string }
  return <EscalationsRoute escalationId={escalationId} />
}
