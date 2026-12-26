/**
 * ENC-ISS-992: an escalation in the feed's reading pane. Same query and same detail block as the escalation page.
 *
 * The page's all-projects list, not the kit's get(id, { project }): for a single project the hub answers with
 * { pending, terminal } only, which the kit cannot read, so that call fails for every card.
 *
 * It only reads. The pane falls back to the first feed row when nothing is chosen, and live rows move that row, so an
 * Approve button here could change its card under the pointer. Deciding stays on /escalations/<id>.
 */
import { useEffect } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Box, Container, Header } from '../design-system'
import { SkeletonCard } from '../components/SkeletonCard'
import { Tag, UrgencyBadge } from '../components/Pill'
import { StatusPill } from '../components/StatusPill'
import { useEscalationRealtimeNonce } from './GateInboxPanel'
import { EscalationDetail } from './EscalationsCockpit'
import { ESCALATION_FEED_KEY, fetchCockpitFeed } from './escalationCockpit'
import { toEscalationRows } from './escalationRows'
import { ESCALATION_ROUTE_PATH } from './recordLink'
import './escalations.css'
import { RecordId } from '../components/RecordId'
import { TextWithIds } from '../components/TextWithIds'

const noCandidate = () => {}

export function EscalationPane({ projectId, escalationId }: { projectId: string; escalationId: string }) {
  const queryClient = useQueryClient()
  // Shared with the page, so a list it already holds shows at once; a card newer than that list needs the refetch.
  const { data: feed, isPending, isFetching } = useQuery({
    queryKey: [ESCALATION_FEED_KEY, false],
    queryFn: () => fetchCockpitFeed(false),
    refetchOnMount: 'always',
  })
  const card = feed?.cards.find((c) => c.id === escalationId && (c.project_id ?? projectId) === projectId)
  const nonce = useEscalationRealtimeNonce()
  useEffect(() => {
    if (nonce > 0) void queryClient.invalidateQueries({ queryKey: [ESCALATION_FEED_KEY] })
  }, [nonce, queryClient])

  if (isPending || (!card && isFetching)) return <SkeletonCard label="Loading escalation" />

  // The list drops a card it cannot parse and stops at a cap, so a missing card is not proof that there is none.
  const row = card ? toEscalationRows([card])[0] : undefined
  if (!row) {
    return (
      <Container header={<Header variant="h3"><RecordId id={escalationId} /></Header>}>
        <Box variant="p">This escalation could not be loaded here.</Box>
        <PageLink id={escalationId} label="Open its page" />
      </Container>
    )
  }
  return (
    <div data-testid="escalation-pane">
      <div className="ev2-esc__focus">
        <div className="ev2-esc__focus-head">
          <RecordId id={row.id} className="ev2-esc__mono" /> <Tag code>{row.projectId}</Tag> <Tag>{row.kind.replace('_', ' ')}</Tag>{' '}
          <UrgencyBadge value={row.risk} title="Gate risk" /> <StatusPill status={row.status} kind="escalation" />
        </div>
        <div className="ev2-esc__prose"><TextWithIds text={row.title} /></div>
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
