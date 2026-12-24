import { act, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { SearchResultHit } from '../types/search'

/** ENC-ISS-992: any feed row opens in the pane, and nothing in the pane takes the page with it. */
const { authFetch, taskBody } = vi.hoisted(() => ({ authFetch: vi.fn(), taskBody: { fail: false } }))
vi.mock('../auth/authClient', () => ({
  auth: { authFetch: (...a: unknown[]) => authFetch(...a), getSession: () => ({ status: 'authenticated' }), stepUp: vi.fn() },
}))
vi.mock('../auth/useCan', () => ({ useCanExecute: () => true, useAuthSession: () => ({}) }))
vi.mock('../api/projects', async () => {
  const actual = await vi.importActual<typeof import('../api/projects')>('../api/projects')
  return { ...actual, fetchProjectsList: vi.fn().mockResolvedValue([]) }
})
vi.mock('../sync/readThrough', () => ({
  readThroughTrackerRecord: async (type: string, _project: string, id: string) => ({ item_id: id, type, title: `Real ${type}` }),
  readThroughDocumentRecord: async (id: string) => ({ document_id: id, title: 'Real document' }),
}))
vi.mock('../primitives/registry', () => ({
  getPrimitive: () =>
    function Stub({ record }: { record: { title: string } }) {
      if (taskBody.fail) throw new Error('cannot draw this record')
      return <p data-testid="primitive">{record.title}</p>
    },
}))
vi.mock('@tanstack/react-router', () => ({
  Link: ({ to, params, children }: { to: string; params?: Record<string, string>; children: ReactNode }) => (
    <a href={Object.entries(params ?? {}).reduce((path, [k, v]) => path.replace(`$${k}`, v), to)}>{children}</a>
  ),
}))

import { FeedReadingPane } from './FeedReadingPane'

const FX = JSON.parse(readFileSync('node_modules/@io-kit/gates/fixtures/list-star.json', 'utf8')) as { response: Record<string, unknown> }
const CARD = {
  ...(FX.response.escalations as Record<string, unknown>[])[0],
  id: 'ENC-ESC-900', project_id: 'enceladus', kind: 'escalation', family: 'decision', risk: 'high', state: 'pending', title: 'Rotate the signing key',
  subject: { record_id: 'ENC-TSK-7', project: 'enceladus', version: '3' }, etag: '"e900"', requiredAuth: 'interactive_human',
  justification: 'The old key is due.', why: undefined, decision: undefined, candidates: undefined, proposedCalls: undefined, diff: undefined, evidence: [{ label: 'Target record', ref: 'ENC-TSK-7' }],
}
/** Like the hub (coordination_api `_handle_escalations_feed`): the flat `escalations` list only for the all-projects scope. */
const hub = (cards: Record<string, unknown>[]) => async (url: string) => {
  const q = new URL(url, 'https://x.invalid').searchParams
  const states = q.get('state')?.split(',')
  const served = cards.filter((c) => !states || states.includes(c.state as string))
  const body = {
    success: true, project_id: q.get('project_id'), pending: served.filter((c) => c.state === 'pending'),
    terminal: served.filter((c) => c.state !== 'pending'), count: served.length,
    ...(q.get('project_id') === '*' ? { scope: 'all_projects', escalations: served } : {}),
  }
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
}
const hit = (recordType: string, recordId: string): SearchResultHit =>
  ({ recordId, recordType, projectId: 'enceladus', title: `Title of ${recordId}`, tier: 'local' }) as unknown as SearchResultHit

let container: HTMLDivElement
let root: Root
let client: QueryClient
const show = async (row: SearchResultHit | null) => {
  await act(async () => {
    root.render(
      <QueryClientProvider client={client}>
        <p data-testid="feed">the feed</p>
        <FeedReadingPane hit={row} />
      </QueryClientProvider>,
    )
  })
  // The escalation chunk is lazy, and react-query notifies on a macrotask.
  await vi.waitFor(async () => {
    await act(async () => { await new Promise((r) => setTimeout(r, 20)) })
    expect(container.textContent).not.toMatch(/Loading/)
    expect(container.querySelector('[aria-busy="true"]')).toBeNull()
  }, { timeout: 20_000 })
}
const link = () => container.querySelector('a[href*="ENC-"]:not([href*="TSK"])')
const feedStays = () => expect(container.querySelector('[data-testid="feed"]')).toBeTruthy()

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  taskBody.fail = false
  authFetch.mockReset().mockImplementation(hub([CARD]))
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
})
afterEach(() => {
  act(() => root.unmount())
  container.remove()
  vi.restoreAllMocks()
})

describe('FeedReadingPane', () => {
  it('opens an escalation as its card, with a way to the page where it is decided and no decision control', async () => {
    await show(hit('escalation', 'ENC-ESC-900'))
    const pane = container.querySelector('[data-testid="escalation-pane"]')!
    expect(pane.textContent).toContain('Rotate the signing key')
    expect(pane.textContent).toContain('The old key is due.')
    expect(pane.textContent).toContain('ENC-TSK-7')
    expect(link()!.getAttribute('href')).toBe('/escalations/ENC-ESC-900')
    expect(link()!.textContent).toBe('Open to approve or deny')
    expect([...pane.querySelectorAll('button')].map((b) => b.textContent)).not.toEqual(expect.arrayContaining([expect.stringMatching(/approve|deny|acknowledge/i)]))
    expect(authFetch.mock.calls.every((c) => ((c[1] as RequestInit | undefined)?.method ?? 'GET') === 'GET')).toBe(true)
    feedStays()
  }, 30_000)

  it('opens a decided escalation too, and one that is newer than the list already held', async () => {
    const decided = { ...CARD, id: 'ENC-ESC-902', state: 'decided', title: 'Already decided' }
    authFetch.mockImplementation(hub([CARD, decided]))
    await show(hit('escalation', 'ENC-ESC-902'))
    expect(container.querySelector('[data-testid="escalation-pane"]')!.textContent).toContain('Already decided')
    expect(link()!.textContent).toBe('Open its page')
    authFetch.mockImplementation(hub([CARD, decided, { ...CARD, id: 'ENC-ESC-903', title: 'Just arrived' }]))
    await show(hit('escalation', 'ENC-ESC-903'))
    expect(container.querySelector('[data-testid="escalation-pane"]')!.textContent).toContain('Just arrived')
  }, 30_000)

  it('says so when the escalation cannot be read, and keeps the link', async () => {
    authFetch.mockImplementation(hub([CARD]))
    await show(hit('escalation', 'ENC-ESC-901'))
    expect(container.textContent).toContain('This escalation could not be loaded here.')
    expect(link()!.getAttribute('href')).toBe('/escalations/ENC-ESC-901')
    feedStays()
  }, 30_000)

  it('shows one plain line for a known type without a preview, linked to its page', async () => {
    await show(hit('reciperun', 'ENC-RUN-1'))
    expect(container.textContent).toContain('ENC-RUN-1 is a recipe run. It has no preview here.')
    expect(link()!.getAttribute('href')).toBe('/recipes/runs/ENC-RUN-1?project=enceladus')
    feedStays()
  })

  it.each(['something_new', 'record', 'constructor', ''])('keeps the feed for the unknown type "%s", without a dead link', async (type) => {
    await show(hit(type, 'ENC-NEW-1'))
    expect(container.textContent).toContain('ENC-NEW-1 is a kind of record this app does not know.')
    expect(link()).toBeNull()
    feedStays()
  })

  it('still opens the six record types with their own renderer', async () => {
    for (const type of ['task', 'issue', 'feature', 'plan', 'lesson', 'document']) {
      await show(hit(type, `ENC-X-${type}`))
      expect(container.querySelector('[data-testid="primitive"]')!.textContent).toBe(`Real ${type}`)
    }
  })

  it('keeps an error while drawing inside the pane, and the next record opens normally', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    taskBody.fail = true
    await show(hit('task', 'ENC-TSK-1'))
    expect(container.textContent).toContain("ENC-TSK-1 can't be shown here.")
    expect(container.querySelector('a')!.getAttribute('href')).toBe('/enceladus/task/ENC-TSK-1')
    feedStays()
    taskBody.fail = false
    await show(hit('task', 'ENC-TSK-2'))
    expect(container.querySelector('[data-testid="primitive"]')!.textContent).toBe('Real task')
  })
})
