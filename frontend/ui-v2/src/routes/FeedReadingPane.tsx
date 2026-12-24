import { lazy, Suspense, type ComponentType } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Container, Header, Box } from '../design-system'
import { PaneErrorBoundary } from '../components/PaneErrorBoundary'
import { SkeletonCard } from '../components/SkeletonCard'
import { recordQueryOptions } from '../api/queryOptions'
import { getPrimitive } from '../primitives/registry'
import type { SearchResultHit } from '../types/search'
import { FEED_RECORD_TYPES, feedRecordHref, isPrimitiveFeedType, knownFeedType } from './feedRecordTypes'
import { RecordId } from '../components/RecordId'

const EscalationPane = lazy(() => import('./EscalationPane').then((m) => ({ default: m.EscalationPane })))

/**
 * FeedReadingPane -- the wide-viewport master-detail hub (FTR-128 AC-18,
 * ENC-TSK-M35). Selecting a feed row loads the record's real data and
 * renders it through the SAME `Primitive` (RecordDetailHub: Overview ·
 * Neighbors · Worklog · Evidence tabs) used by the full-page record routes
 * (routes/recordRoute.tsx) -- this is a merged in-place view, not a
 * duplicate summary. No separate renderer is forked here.
 *
 * Description/body text renders through each Primitive's existing <Prose>
 * component (plaintext today). Lane L1 is landing a shared MarkdownContent
 * component for description rendering elsewhere in the primitive stack --
 * because this pane reuses the primitives verbatim rather than re-rendering
 * the description itself, it inherits that upgrade automatically on the next
 * rebase with no changes needed here.
 *
 * ENC-ISS-992: a feed row can be any record type (see feedRecordTypes.ts). An escalation opens as its card, a type
 * without a renderer as one plain line, and an error while drawing stays inside the pane.
 */
export function FeedReadingPane({ hit }: { hit: SearchResultHit | null }) {
  if (!hit) {
    return (
      <Container header={<Header variant="h3">Reading pane</Header>}>
        <Box variant="p">Select a result card to preview the record here.</Box>
      </Container>
    )
  }

  return (
    <PaneErrorBoundary
      key={`${hit.recordType}:${hit.recordId}`}
      fallback={<PaneLine hit={hit} note="can't be shown here." />}
    >
      <FeedReadingPaneRow hit={hit} />
    </PaneErrorBoundary>
  )
}

/** The row's type is an open string at run time, so it is looked up here before any per-type registry is touched. */
function FeedReadingPaneRow({ hit }: { hit: SearchResultHit }) {
  const type = knownFeedType(hit.recordType)
  if (type && isPrimitiveFeedType(type)) return <FeedReadingPaneRecord hit={{ ...hit, recordType: type }} />
  if (type === 'escalation') {
    return (
      <Suspense fallback={<SkeletonCard label="Loading escalation" />}>
        <EscalationPane projectId={hit.projectId || 'enceladus'} escalationId={hit.recordId} />
      </Suspense>
    )
  }
  const noun = type ? FEED_RECORD_TYPES[type]!.noun : 'a kind of record this app does not know'
  return <PaneLine hit={hit} note={`is ${noun}. It has no preview here.`} />
}

function PaneLine({ hit, note }: { hit: SearchResultHit; note: string }) {
  const href = feedRecordHref(hit.projectId || 'enceladus', hit.recordType, hit.recordId)
  return (
    <Container header={<Header variant="h3">{hit.title || <RecordId id={hit.recordId} />}</Header>}>
      <Box variant="p"><RecordId id={hit.recordId} /> {note}</Box>
      {href ? (
        <Link to={href} className="feed-route__pane-link">
          Open its page
        </Link>
      ) : null}
    </Container>
  )
}

function FeedReadingPaneRecord({ hit }: { hit: SearchResultHit }) {
  const projectId = hit.projectId || 'enceladus'
  const options =
    hit.recordType === 'document'
      ? recordQueryOptions.document(hit.recordId, projectId)
      : recordQueryOptions[hit.recordType](projectId, hit.recordId)

  const { data, isLoading, isError } = useQuery(options)

  if (isLoading) {
    return <SkeletonCard label={`Loading ${hit.recordType}`} />
  }

  if (isError || !data) {
    return (
      <Container header={<Header variant="h3">Reading pane</Header>}>
        <Box variant="p">Couldn't load <RecordId id={hit.recordId} /> — try selecting it again.</Box>
      </Container>
    )
  }

  // Runtime dispatch across the six record-shape primitives: `hit.recordType`
  // is a union at this point (not narrowed to a single literal K), so this
  // boundary needs one cast -- the same pattern routes/recordRoute.tsx already
  // uses (`route.useParams() as {...}`) for the equivalent dynamic-type seam.
  const Primitive = getPrimitive(hit.recordType) as ComponentType<{ record: unknown }>

  return (
    <Suspense fallback={<SkeletonCard label={`Loading ${hit.recordType}`} />}>
      <Primitive record={data} />
    </Suspense>
  )
}
