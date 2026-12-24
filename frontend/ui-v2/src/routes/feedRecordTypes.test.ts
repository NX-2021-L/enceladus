import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { recordQueryOptions } from '../api/queryOptions'
import { PrimitiveRegistry } from '../primitives/registry'
import { CORPUS_RECORD_TYPES } from '../search/corpusSource'
import { FEED_RECORD_TYPES, feedRecordHref, isPrimitiveFeedType, knownFeedType } from './feedRecordTypes'

/** ENC-ISS-992: the feed's type table against the two registries behind the pane and against the backend's own lists. */
const lambda = (path: string) =>
  readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), '../../../../backend/lambda', path), 'utf8')

/** Reads one Python dict literal as [key, value] pairs. */
function pythonDict(source: string, name: string): [string, string][] {
  const body = new RegExp(`^${name} = \\{([^}]*)\\}`, 'm').exec(source)?.[1]
  if (!body) throw new Error(`${name} was not found: the backend moved it, so point this test at its new place`)
  return [...body.matchAll(/^[^#\n]*$|"[^"]*"\s*:\s*"[^"]*"/gm)]
    .flatMap((line) => [...line[0].matchAll(/"([^"]+)"\s*:\s*"([^"]+)"/g)])
    .map((m) => [m[1]!, m[2]!])
}

const graph = lambda('graph_sync/lambda_function.py')
const tracker = lambda('tracker_mutation/lambda_function.py')

describe('the types a feed row can carry', () => {
  it('has an entry for every type the tracker writes (live events)', () => {
    const types = pythonDict(tracker, '_ID_SEGMENT_TO_TYPE').map(([, type]) => type)
    expect(types).toEqual(expect.arrayContaining(['task', 'escalation', 'recipe_run']))
    expect(types.filter((type) => !Object.hasOwn(FEED_RECORD_TYPES, type))).toEqual([])
  })

  it('has an entry for every node the graph can return (hybrid search), by type and by lowercased label', () => {
    const typed = [...pythonDict(graph, 'RECORD_TYPE_TO_LABEL'), ...pythonDict(graph, 'AGENT_RECORD_TYPE_TO_LABEL')]
    const labels = [...typed.map(([, label]) => label), ...pythonDict(graph, 'ID_PREFIX_TO_LABEL').map(([, label]) => label)]
    expect(labels).toEqual(expect.arrayContaining(['Task', 'RecipeRun', 'AgentCredential', 'DeploymentDecision']))
    expect(typed.filter(([type]) => !Object.hasOwn(FEED_RECORD_TYPES, type))).toEqual([])
    expect(labels.filter((label) => knownFeedType(label.toLowerCase()) === null)).toEqual([])
    for (const [type, label] of typed) expect(knownFeedType(label.toLowerCase())).toBe(type)
  })

  it('opens as a record exactly the types that have a renderer, a query and a place in the corpus', () => {
    const records = Object.keys(FEED_RECORD_TYPES).filter(isPrimitiveFeedType).sort()
    expect(records).toEqual(Object.keys(PrimitiveRegistry).sort())
    expect(records).toEqual(Object.keys(recordQueryOptions).sort())
    expect(records).toEqual([...CORPUS_RECORD_TYPES].sort())
  })
})

describe('feedRecordHref', () => {
  it.each([
    ['enceladus', 'task', 'ENC-TSK-1', '/enceladus/task/ENC-TSK-1'],
    ['global', 'document', 'DOC-1', '/document/DOC-1'],
    ['enceladus', 'escalation', 'ENC-ESC-164', '/escalations/ENC-ESC-164'],
    ['devops', 'recipe', 'DVP-REC-1', '/recipes/DVP-REC-1?project=devops'],
    ['devops', 'recipe', 'DVP-REC-1@1.0.0', '/recipes/DVP-REC-1?project=devops'],
    ['devops', 'reciperun', 'DVP-RUN-1', '/recipes/runs/DVP-RUN-1?project=devops'],
    ['enceladus', 'agentsession', 'ENC-SES-1', '/session/ENC-SES-1'],
    ['enceladus', 'agent_identity', 'ENC-AGT-1', '/agent/ENC-AGT-1'],
    ['enceladus', 'generation', 'ENC-GEN-1', null],
    ['enceladus', 'something_new', 'ENC-NEW-1', null],
    ['enceladus', 'constructor', 'X', null],
  ])('%s %s %s', (project, type, id, href) => {
    expect(feedRecordHref(project, type, id)).toBe(href)
  })
})

describe('a recipe link with its project', () => {
  it('reaches the router as a path plus a search value, so the page opens in the right project', async () => {
    const { createMemoryHistory, createRootRoute, createRoute, createRouter } = await import('@tanstack/react-router')
    const rootRoute = createRootRoute()
    const recipe = createRoute({ getParentRoute: () => rootRoute, path: '/recipes/$recipeId' })
    const router = createRouter({ routeTree: rootRoute.addChildren([recipe]), history: createMemoryHistory({ initialEntries: ['/'] }) })
    await router.load()
    await router.navigate({ to: feedRecordHref('devops', 'recipe', 'DVP-REC-1')! })
    expect(router.state.location.pathname).toBe('/recipes/DVP-REC-1')
    expect(router.state.location.search).toEqual({ project: 'devops' })
  })
})
