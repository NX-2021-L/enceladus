/**
 * ENC-ISS-992: an escalation in the feed's reading pane. Same hub source and same detail block as the escalation page.
 *
 * It only reads. The pane falls back to the first feed row when nothing is chosen, and live rows move that row, so an
 * Approve button here could change its card under the pointer. Deciding stays on /escalations/<id>.
 */
import { useEffect } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { GateHttpError } from '@io-kit/gates'
import { Box, Container, Header } from '../design-system'
import { SkeletonCard } from '../components/SkeletonCard'
import { Tag, UrgencyBadge } from '../components/Pill'
import { StatusPill } from '../components/StatusPill'
import { useEscalationRealtimeNonce } from './GateInboxPanel'
import { EscalationDetail } from './EscalationsCockpit'
import { gateSource, normalizeCard } from './escalationCockpit'
import { toEscalationRows } from './escalationRows'
import { ESCALATION_ROUTE_PATH } from './recordLink'
import './escalations.css'

const noCandidate = () => {}

export function EscalationPane({ projectId, escalationId }: { projectId: string; escalationId: string }) {
  const queryClient = useQueryClient()
  // The key starts like the cockpit's, so a decision made there refreshes this card too.
  const { data: card, isPending } = useQuery({
    queryKey: ['escalation-cockpit', 'pane', projectId, escalationId],
    queryFn: async () => normalizeCard(await gateSource.get(escalationId, { project: projectId })),
    retry: (count, e) => !(e instanceof GateHttpError && e.status === 404) && count < 2,
  })
  const nonce = useEscalationRealtimeNonce()
  useEffect(() => {
    if (nonce > 0) void queryClient.invalidateQueries({ queryKey: ['escalation-cockpit', 'pane'] })
  }, [nonce, queryClient])

  if (isPending) return <SkeletonCard label="Loading escalation" />

  // The kit answers 404 both for a card that is not there and for one it cannot parse, so the line claims neither.
  const row = card ? toEscalationRows([card])[0] : undefined
  if (!row) {
    return (
      <Container header={<Header variant="h3">{escalationId}</Header>}>
        <Box variant="p">This escalation could not be loaded here.</Box>
        <PageLink id={escalationId} label="Open its page" />
      </Container>
    )
  }
  return (
    <div data-testid="escalation-pane">
      <div className="ev2-esc__focus">
        <div className="ev2-esc__focus-head">
          <span className="ev2-esc__mono">{row.id}</span> <Tag code>{row.projectId}</Tag> <Tag>{row.kind.replace('_', ' ')}</Tag>{' '}
          <UrgencyBadge value={row.risk} title="Gate risk" /> <StatusPill status={row.status} kind="escalation" />
        </div>
        <div className="ev2-esc__prose">{row.title}</div>
        <PageLink id={row.id} label={row.bucket === 'pending' ? 'Open to approve or deny' : 'Open its page'} />
      </div>
      <EscalationDetail row={row} candidateId={undefined} onCandidate={noCandidate} disabled />
    </div>
  )
}

function PageLink({ id, label }: { id: string; label: string }) {
  return (
    <Link to={ESCALATION_ROUTE_PATH} params={{ escalationId: id }} className="ev2-esc__panelink">
      {label}
    </Link>
  )
}
