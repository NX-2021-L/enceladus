import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { readFileSync } from 'node:fs'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

/** ENC-TSK-U81: Home downloads the escalations list on its own. */
const { authFetch, chunk } = vi.hoisted(() => ({ authFetch: vi.fn(), chunk: { missing: false, tries: 0 } }))
vi.mock('../auth/authClient', () => ({
  auth: { authFetch: (...a: unknown[]) => authFetch(...a), getSession: () => ({ status: 'authenticated' }), stepUp: vi.fn() },
}))
vi.mock('../auth/useCan', () => ({ useCanExecute: () => true, useAuthSession: () => ({}) }))
vi.mock('./EscalationsCockpit', async (importActual) => {
  const actual = await importActual<typeof import('./EscalationsCockpit')>()
  return {
    get EscalationsCockpit() {
      chunk.tries += 1
      if (chunk.missing) throw new TypeError('Failed to fetch dynamically imported module')
      return actual.EscalationsCockpit
    },
  }
})

const FX = JSON.parse(readFileSync('node_modules/@io-kit/gates/fixtures/list-star.json', 'utf8')) as Record<string, unknown>
const RESP = (FX as { response: Record<string, unknown> }).response
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
const card = () => {
  const c: Record<string, unknown> = { ...(RESP.escalations as Record<string, unknown>[])[0]! }
  for (const k of ['candidates', 'proposedCalls', 'decision', 'diff', 'decision_log', 'decision_log_head', 'decision_log_valid', 'snoozedUntil']) c[k] = undefined
  return Object.assign(c, {
    id: 'ENC-ESC-800', project_id: 'enceladus', kind: 'escalation', family: 'decision', risk: 'low', state: 'pending', title: 'Apply status change',
    subject: { record_id: 'ENC-TSK-1', project: 'enceladus', version: '1' }, etag: '"e800"',
    createdAt: iso(Date.now() - 60_000), expiresAt: iso(Date.now() + 3600_000), requiredAuth: 'interactive_human', evidence: [{ label: 'Target record', ref: 'ENC-TSK-1' }],
  })
}
const feed = (cards: unknown[]) => {
  const b: Record<string, unknown> = { ...RESP, escalations: cards }
  for (const k of Object.keys(b)) if (/cursor/i.test(k)) delete b[k]
  return new Response(JSON.stringify(b), { status: 200, headers: { 'Content-Type': 'application/json' } })
}

let container: HTMLDivElement
let root: Root
/** A fresh copy of the component each time: React keeps a download's first answer for good. */
const mount = async () => {
  vi.resetModules()
  const { HomeEscalations } = await import('./HomeEscalations')
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => { root.render(<QueryClientProvider client={qc}><HomeEscalations /></QueryClientProvider>) })
}
const until = async (text: string) => {
  await vi.waitFor(async () => {
    await act(async () => { await new Promise((r) => setTimeout(r, 10)) })
    expect(container.textContent).toContain(text)
  }, 4000)
}

// The first import of the list takes seconds on a busy machine; done here, it does not count against a test.
beforeAll(async () => { await import('./EscalationsCockpit') }, 30_000)
beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  chunk.missing = false
  chunk.tries = 0
  authFetch.mockReset().mockImplementation(async (url: unknown) => feed(String(url).includes('pending') ? [card()] : []))
  container = document.createElement('div'); document.body.appendChild(container); root = createRoot(container)
})
afterEach(() => { act(() => root.unmount()); container.remove() })

describe('the escalations list on Home', () => {
  it('shows the waiting card once the list is downloaded, and no placeholder after it', async () => {
    await mount()
    await until('ENC-ESC-800')
    expect(container.querySelector('.home-route__queue-wait')).toBeNull()
  })

  it('a list that cannot be downloaded is tried twice, then says so with a Reload; Home stays up', async () => {
    chunk.missing = true
    await mount()
    await until('The escalations did not load.')
    expect(chunk.tries).toBeGreaterThanOrEqual(2)
    expect(container.querySelector('[role="alert"] button')?.textContent).toContain('Reload')
  })
})
