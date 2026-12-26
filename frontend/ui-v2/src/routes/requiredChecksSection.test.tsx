/** ENC-TSK-U84-0B: io edits a component's required checks on its detail page. */
// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider, createMemoryHistory, createRootRoute, createRoute, createRouter } from '@tanstack/react-router'

const may = vi.hoisted(() => ({ decide: true }))
vi.mock('../auth/useCan', () => ({ useCanExecute: () => may.decide }))
import { ComponentDetailRoute } from './ComponentRegistryRoute'
import { ProposalReviewRoute } from './ProposalReviewRoute'

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const CI = 'NX-2021-L/enceladus:.github/workflows/ci.yml'
const GUARD = 'NX-2021-L/enceladus:.github/workflows/secrets-guardrail.yml'
const component = (checks?: string[]) => ({ component_id: 'comp-a', component_name: 'A', project_id: 'p', category: 'lambda', required_checks: checks })
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } })

/** A registry holding one list; `patch` answers the write instead of storing it. */
function server(stored: string[], patch?: () => Response) {
  const state = { stored }
  const f = vi.fn(async (_url: string, init?: RequestInit) => {
    if (init?.method !== 'PATCH') return json({ success: true, component: component(state.stored) })
    if (patch) return patch()
    state.stored = (JSON.parse(String(init.body)) as { required_checks: string[] }).required_checks
    return json({ success: true })
  })
  vi.stubGlobal('fetch', f)
  const writes = () => f.mock.calls.filter((c) => c[1]?.method === 'PATCH').map((c) => String(c[1]!.body))
  return { state, writes }
}

let host: HTMLDivElement | undefined
let root: Root | undefined
afterEach(async () => { await act(async () => root?.unmount()); host?.remove(); may.decide = true; vi.unstubAllGlobals() })

const settle = () => act(async () => { await new Promise((x) => setTimeout(x, 30)) })
async function mount(Comp: () => React.ReactElement, path: string, pattern: string) {
  const r0 = createRootRoute()
  const r = createRoute({ getParentRoute: () => r0, path: pattern, component: Comp })
  const router = createRouter({ routeTree: r0.addChildren([r]), history: createMemoryHistory({ initialEntries: [path] }) })
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => root!.render(<QueryClientProvider client={qc}><RouterProvider router={router} /></QueryClientProvider>))
  await settle()
}
const detail = () => mount(() => <ComponentDetailRoute />, '/component-registry/comp-a', '/component-registry/$componentId')
const button = (label: string) => [...document.body.querySelectorAll('button')].find((b) => b.textContent === label)
const click = async (label: string) => { await act(async () => { button(label)!.click() }); await settle() }
const type = async (text: string) => {
  const box = host!.querySelector('textarea')!
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(box, text)
    box.dispatchEvent(new Event('input', { bubbles: true }))
  })
}
const stored = () => [...host!.querySelectorAll('ul[aria-label="Stored required checks"] li')].map((l) => l.textContent)

describe('required checks on the component page', () => {
  it('saves only required_checks and shows what was read back', async () => {
    const s = server([CI])
    await detail()
    await click('Edit required checks')
    await type(`${CI}\n ${GUARD} \n`)
    await click('Save')
    await click('Save list')
    expect(s.writes()).toEqual([JSON.stringify({ required_checks: [CI, GUARD] })])
    expect(stored()).toEqual([CI, GUARD])
    expect(host!.textContent).toContain('Saved')
  })

  it('clears with an empty list and says every check goes', async () => {
    const s = server([CI])
    await detail()
    await click('Edit required checks')
    await type('')
    await click('Save')
    expect(document.body.textContent).toContain('This removes every required check:')
    await click('Save list')
    expect(s.writes()).toEqual(['{"required_checks":[]}'])
    expect(host!.textContent).toContain('No required checks.')
  })

  it('writes nothing when the stored list changed meanwhile, and shows the new one', async () => {
    const s = server([CI])
    await detail()
    await click('Edit required checks')
    await type('')
    s.state.stored = [GUARD]
    await click('Save')
    await click('Save list')
    expect(s.writes()).toEqual([])
    expect(stored()).toEqual([GUARD])
    expect(host!.textContent).toContain('the list changed since this page showed it')
  })

  it('shows a refusal in words and nothing as saved', async () => {
    server([CI], () => json({ error: 'name.yml is not a file of the repository' }, 400))
    await detail()
    await click('Edit required checks')
    await type(GUARD)
    await click('Save')
    await click('Save list')
    expect(host!.textContent).toContain('Not saved')
    expect(host!.textContent).toContain('name.yml is not a file of the repository')
    expect(stored()).toEqual([CI])
    expect(host!.querySelector('textarea')!.value).toBe(GUARD)
    expect([...host!.querySelectorAll('*')].some((e) => e.textContent === 'Saved')).toBe(false)
  })

  it('shows the list and no Edit to someone who cannot decide', async () => {
    may.decide = false
    server([CI])
    await detail()
    expect(stored()).toEqual([CI])
    expect(button('Edit required checks')).toBeUndefined()
  })
})

describe('proposal review header', () => {
  it('has a copy button for the proposal ID', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal: { proposal_ref: 'cprop-0123456789', display_name: 'W', proposal_status: 'pending', version: 1 } })))
    await mount(() => <ProposalReviewRoute />, '/component-registry/proposals/cprop-0123456789', '/component-registry/proposals/$ref')
    expect(host!.querySelector('button[data-copy-id="cprop-0123456789"]')).not.toBeNull()
  })
})
