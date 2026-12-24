import type { RecordType } from '../types/records'
import {
  AGENT_ROUTE_PATH,
  DOCUMENT_ROUTE_PATH,
  ESCALATION_ROUTE_PATH,
  RECIPE_ROUTE_PATH,
  RECIPE_RUN_ROUTE_PATH,
  SESSION_ROUTE_PATH,
  TRACKER_ROUTE_PATH,
} from './recordLink'

/**
 * ENC-ISS-992: every record type a feed row can carry, and how it opens.
 *
 * Rows reach the feed through three doors, and only the first one filters by type:
 *   1. the corpus seed and delta (corpusSource.ts) let the six record primitives through;
 *   2. live v2 events insert a row for ANY tracker record that changes, escalations included;
 *   3. hybrid search returns graph nodes, whose type is the lowercased graph label ("reciperun").
 *
 * So a row's type is an open string, whatever SearchResultHit says. Read it through here and never index a per-type
 * registry with it. A type missing from this table still opens safely: the pane shows a plain line for it.
 * feedRecordTypes.test.ts holds the table against the backend's own lists.
 */
export interface FeedTypeEntry {
  /** What the reading pane shows: the record itself, the escalation card, or a plain line. */
  pane: 'record' | 'escalation' | 'line'
  /** Name used in sentences, for example "a recipe run". */
  noun: string
  /** Route of the record's own page; absent when the app has none. */
  page?: string
}

export const FEED_RECORD_TYPES: Readonly<Record<string, FeedTypeEntry>> = {
  task: { pane: 'record', noun: 'a task', page: TRACKER_ROUTE_PATH.task },
  issue: { pane: 'record', noun: 'an issue', page: TRACKER_ROUTE_PATH.issue },
  feature: { pane: 'record', noun: 'a feature', page: TRACKER_ROUTE_PATH.feature },
  plan: { pane: 'record', noun: 'a plan', page: TRACKER_ROUTE_PATH.plan },
  lesson: { pane: 'record', noun: 'a lesson', page: TRACKER_ROUTE_PATH.lesson },
  document: { pane: 'record', noun: 'a document', page: DOCUMENT_ROUTE_PATH },
  escalation: { pane: 'escalation', noun: 'an escalation', page: ESCALATION_ROUTE_PATH },
  recipe: { pane: 'line', noun: 'a recipe', page: RECIPE_ROUTE_PATH },
  recipe_run: { pane: 'line', noun: 'a recipe run', page: RECIPE_RUN_ROUTE_PATH },
  agent_session: { pane: 'line', noun: 'an agent session', page: SESSION_ROUTE_PATH },
  agent_identity: { pane: 'line', noun: 'an agent', page: AGENT_ROUTE_PATH },
  agent_credential: { pane: 'line', noun: 'an agent credential' },
  generation: { pane: 'line', noun: 'a generation' },
  deployment_decision: { pane: 'line', noun: 'a deployment decision' },
}

/** Graph labels are CamelCase and arrive lowercased, so "RecipeRun" is "reciperun": match without the underscore. */
const squash = (type: string) => type.toLowerCase().replace(/_/g, '')
const BY_SQUASHED = new Map(Object.keys(FEED_RECORD_TYPES).map((type) => [squash(type), type]))

/** The table's own name for a row's type, or null for a type this app does not know. */
export function knownFeedType(type: string | null | undefined): string | null {
  return BY_SQUASHED.get(squash(type ?? '')) ?? null
}

/** True for the six types with a detail primitive and a query of their own. */
export function isPrimitiveFeedType(type: string): type is RecordType {
  return Object.hasOwn(FEED_RECORD_TYPES, type) && FEED_RECORD_TYPES[type]!.pane === 'record'
}

/** Path of the record's own page, or null when there is none: callers then draw no link instead of a dead one. */
export function feedRecordHref(projectId: string, type: string, id: string): string | null {
  const known = knownFeedType(type)
  const page = known ? FEED_RECORD_TYPES[known]!.page : undefined
  if (!page || !id) return null
  // A recipe version row is "<recipe>@<version>"; both the head and its versions open the recipe's page.
  const target = known === 'recipe' ? id.split('@')[0]! : id
  const path = page
    .replace('$project', encodeURIComponent(projectId))
    .replace(/\$(?:id|agentTypeId|escalationId|recipeId|runId)$/, encodeURIComponent(target))
  return known === 'recipe' || known === 'recipe_run' ? `${path}?project=${encodeURIComponent(projectId)}` : path
}
