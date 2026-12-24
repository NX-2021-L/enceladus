import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { GateCard } from '@io-kit/gates'

/**
 * ENC-TSK-T66-0G: io ends a delivery lease from the escalation page. The cockpit runs on a mocked kit
 * source and a mocked signed-in fetch (authFetch records every request the page makes).
 */
const { authFetch } = vi.hoisted(() => ({ authFetch: vi.fn() }))
vi.mock('../auth/authClient', () => ({
  auth: {
    authFetch: (...a: unknown[]) => authFetch(...a),
    getSession: () => ({ status: 'authenticated' }),
    stepUp: vi.fn(),
  },
}))
vi.mock('../auth/useCan', () => ({ useCanExecute: () => true, useAuthSession: () => ({}) }))
vi.mock('../api/projects', async () => {
  const actual = await vi.importActual<typeof import('../api/projects')>('../api/projects')
  return { ...actual, fetchProjectsList: vi.fn().mockResolvedValue([]) }
})

import { EscalationsRoute } from './EscalationsRoute'
import './DeliveryLeasePanel' // the page loads it on demand; loaded here so a test does not wait for the first import
import { formatLeaseTime, leaseRepoOf, leaseState } from './deliveryLease'
import { useFeedBufferStore } from '../store/feedBufferStore'

const FX = JSON.parse(readFileSync('node_modules/@io-kit/gates/fixtures/list-star.json', 'utf8')) as Record<string, unknown>
const RESP = (FX as { response: Record<string, unknown> }).response
const TPL = (RESP.escalations as Record<string, unknown>[])[0]!
const NOW = Date.now()
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
const REPO = 'NX-2021-L/enceladus'
const SESSION = 'ENC-SES-1AB'
const base = (o: Record<string, unknown>) => {
  const c: Record<string, unknown> = { ...TPL }
  for (const k of ['candidates', 'proposedCalls', 'decision', 'diff', 'decision_log', 'decision_log_head', 'decision_log_valid', 'snoozedUntil']) c[k] = undefined
  return Object.assign(c, o)
}
const decision = (d: string) => ({ decision: d, decider: 'io', decidedAt: iso(NOW - 3600_000), auth_method: 'interactive_human', auth_time: iso(NOW - 3600_000), assurance: 'interactive_human' })
const EV = [{ label: 'Target record', ref: 'ENC-TSK-T66-0A' }]
const leaseCard = (id: string, o: Record<string, unknown> = {}) => base({
  id, project_id: 'enceladus', kind: 'reconciliation', family: 'decision', risk: 'medium', state: 'decided',
  title: 'Grant a delivery lease', subject: { record_id: 'ENC-TSK-T66-0A', project: 'enceladus', version: '3' },
  etag: `"${id}"`, createdAt: iso(NOW - 7200_000), expiresAt: iso(NOW + 3600_000), requiredAuth: 'interactive_human',
  decision: decision('approve'), evidence: EV,
  mutation_type: 'delivery_lease', target_record_id: 'ENC-TSK-T66-0A', payload: { repo: REPO, session_id: SESSION, ttl_days: 7 },
  ...o,
})
const APPROVED = leaseCard('ENC-ESC-700')

const lease = (o: Record<string, unknown> = {}) => ({
  repo: REPO, session_id: SESSION, approved_at: iso(NOW - 3600_000), granted_at: iso(NOW - 3500_000),
  deadline: iso(NOW + 5 * 86400_000), ttl_days: 7, escalation_id: 'ENC-ESC-700', lease_seq: 1, merge_when_green: false, approved_by: 'io',
  ...o,
})

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const listBody = (cards: unknown[]) => {
  const b: Record<string, unknown> = { ...RESP, escalations: cards }
  for (const k of Object.keys(b)) if (/cursor/i.test(k)) delete b[k]
  return b
}

interface Scenario {
  cards?: unknown[]
  /** The public read of the lease (GET without session_id). */
  lease?: unknown
  /** The check for the lease's own session (GET with session_id). */
  check?: Record<string, unknown>
  readStatus?: number
  revoke?: () => Response
}
function serve(s: Scenario) {
  authFetch.mockImplementation(async (url: unknown, init?: RequestInit) => {
    const u = String(url)
    const method = init?.method ?? 'GET'
    if (u.startsWith('/coordination/delivery-leases/revoke')) return (s.revoke ?? (() => json({ repo: REPO, lease: lease({ revoked_at: iso(Date.now()), revoked_by: 'io' }) })))()
    if (u.startsWith('/coordination/delivery-leases')) {
      if (s.readStatus && s.readStatus !== 200) return json({ success: false, error: 'boom', error_envelope: { code: 'INTERNAL_ERROR', message: 'The lease table could not be read.' } }, s.readStatus)
      if (u.includes('session_id=')) return json({ repo: REPO, session_id: SESSION, allowed: true, reason: 'ok', lease: s.lease, ...(s.check ?? {}) })
      return json({ repo: REPO, lease: s.lease ?? null })
    }
    if (method === 'GET' && u.includes('/coordination/escalations?')) return json(listBody(u.includes('pending') ? [] : (s.cards ?? [APPROVED])))
    return json({ success: true })
  })
}
const leaseCalls = () => authFetch.mock.calls.filter((c) => String(c[0]).startsWith('/coordination/delivery-leases'))
const reads = () => leaseCalls().filter((c) => (c[1]?.method ?? 'GET') === 'GET')
const revokes = () => authFetch.mock.calls.filter((c) => String(c[0]).startsWith('/coordination/delivery-leases/revoke'))

let container: HTMLDivElement
let root: Root
const flush = async () => { for (let i = 0; i < 6; i++) await act(async () => { await new Promise((r) => setTimeout(r, 10)) }) }
const mount = async (node: React.ReactNode) => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => { root.render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>) })
  await flush()
}
const click = async (el: Element | undefined) => { expect(el).toBeTruthy(); await act(async () => { (el as HTMLElement).click() }); await flush() }
const byText = (sel: string, text: string) => [...document.body.querySelectorAll(sel)].find((b) => b.textContent?.trim() === text)
const panel = () => container.querySelector('[data-testid="delivery-lease"]')
const text = () => panel()?.textContent ?? ''

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  authFetch.mockReset()
  window.history.replaceState(null, '', '/escalations/ENC-ESC-700')
  useFeedBufferStore.getState().clear()
  container = document.createElement('div'); document.body.appendChild(container); root = createRoot(container)
})
afterEach(() => { act(() => root.unmount()); container.remove(); window.history.replaceState(null, '', '/') })

describe('an approved delivery_lease card: an active lease', () => {
  it('says in words that it is active, for which session and when it ends, with one End button', async () => {
    const l = lease()
    serve({ lease: l })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(panel()?.getAttribute('data-lease-state')).toBe('active')
    expect(text()).toContain('Active.')
    expect(text()).toContain(SESSION)
    expect(text()).toContain(REPO)
    expect(text()).toContain(formatLeaseTime(l.deadline))
    expect(text()).toContain('may not merge without asking you')
    const buttons = [...panel()!.querySelectorAll('button')].map((b) => b.textContent?.trim())
    expect(buttons).toEqual(['End this permission'])
  })

  it('says so when io allowed merges on green', async () => {
    serve({ lease: lease({ merge_when_green: true }) })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(text()).toContain('may merge pull requests when all checks pass')
    expect(text()).toContain('Production is never included')
  })

  it('reads through the signed-in fetch with no doubled /api/v1 prefix and no token handling', async () => {
    serve({ lease: lease() })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    const urls = reads().map((c) => String(c[0]))
    expect(urls[0]).toBe(`/coordination/delivery-leases?repo=${encodeURIComponent(REPO)}`)
    expect(urls[1]).toBe(`/coordination/delivery-leases?repo=${encodeURIComponent(REPO)}&session_id=${SESSION}`)
    for (const c of leaseCalls()) {
      expect(String(c[0])).not.toContain('/api/v1')
      expect((c[1] as RequestInit).credentials).toBe('include')
      const headers = new Headers((c[1] as RequestInit).headers)
      expect(headers.has('Authorization')).toBe(false)
    }
  })

  it('sends nothing until the confirm step: the first click only asks, Keep it cancels', async () => {
    serve({ lease: lease() })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(revokes().length).toBe(0)
    await click(byText('button', 'End this permission'))
    expect(revokes().length).toBe(0)
    expect(container.querySelector('[data-testid="delivery-lease-confirm"]')).toBeTruthy()
    expect(text()).toContain('cannot be turned back on')
    await click(byText('button', 'Keep it'))
    expect(revokes().length).toBe(0)
    expect(container.querySelector('[data-testid="delivery-lease-confirm"]')).toBeNull()
    expect(byText('button', 'End this permission')).toBeTruthy()
  })

  it('confirming sends one POST with only the repo, then shows the lease as ended with no button', async () => {
    serve({ lease: lease() })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    await click(byText('button', 'End this permission'))
    await click(byText('button', 'Yes, end it'))
    expect(revokes().length).toBe(1)
    const [url, init] = revokes()[0] as [string, RequestInit]
    expect(url).toBe('/coordination/delivery-leases/revoke')
    expect(init.method).toBe('POST')
    expect(JSON.parse(String(init.body))).toEqual({ repo: REPO })
    expect(panel()?.getAttribute('data-lease-state')).toBe('ended')
    expect(text()).toContain('Ended.')
    expect([...panel()!.querySelectorAll('button')].length).toBe(0)
  })

  it('a refused revoke shows the server words, leaves the lease as read and offers the button again', async () => {
    const words = 'Ending a delivery lease requires an interactive human Cognito ID token for an identity on the approver allowlist.'
    serve({
      lease: lease(),
      revoke: () => json({ success: false, error: words, error_envelope: { code: 'DELIVERY_LEASE_REVOKER_REQUIRED', message: words } }, 403),
    })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    await click(byText('button', 'End this permission'))
    await click(byText('button', 'Yes, end it'))
    expect(revokes().length).toBe(1)
    expect(text()).toContain('The permission was not ended')
    expect(text()).toContain(words)
    expect(panel()?.getAttribute('data-lease-state')).toBe('active')
    expect(byText('button', 'End this permission')).toBeTruthy()
    expect(text()).not.toContain('Ended.')
  })
})

describe('an approved delivery_lease card: no active lease', () => {
  it('ended: io ended it; no button', async () => {
    const l = lease({ revoked_at: iso(NOW - 600_000), revoked_by: 'io' })
    serve({ lease: l })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(panel()?.getAttribute('data-lease-state')).toBe('ended')
    expect(text()).toContain('Ended.')
    expect(text()).toContain(formatLeaseTime(l.revoked_at))
    expect([...panel()!.querySelectorAll('button')].length).toBe(0)
    expect(reads().length).toBe(1) // an ended lease needs no check of its session
  })

  it('expired: the deadline passed; nothing to end', async () => {
    const l = lease({ deadline: iso(NOW - 3600_000) })
    serve({ lease: l })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(panel()?.getAttribute('data-lease-state')).toBe('expired')
    expect(text()).toContain('Expired.')
    expect(text()).toContain('nothing to end')
    expect([...panel()!.querySelectorAll('button')].length).toBe(0)
  })

  it('ended with its session: the server says the session retired; nothing to end', async () => {
    serve({ lease: lease(), check: { allowed: false, reason: 'session_retired' } })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(panel()?.getAttribute('data-lease-state')).toBe('session_ended')
    expect(text()).toContain('Ended with the session.')
    expect([...panel()!.querySelectorAll('button')].length).toBe(0)
  })

  it('no lease on the repo: says so, no button', async () => {
    serve({ lease: null })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(panel()?.getAttribute('data-lease-state')).toBe('none')
    expect(text()).toContain('No session holds a permission on this repo now.')
    expect([...panel()!.querySelectorAll('button')].length).toBe(0)
  })

  it('a lease that cannot be read says so and offers Try again; it never offers End', async () => {
    serve({ lease: lease(), readStatus: 500 })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(text()).toContain('Could not read the permission')
    expect(text()).toContain('The lease table could not be read.')
    expect(byText('button', 'End this permission')).toBeUndefined()
    expect(byText('button', 'Try again')).toBeTruthy()
  })
})

describe('which cards show it', () => {
  it('a card that was replaced shows the repo\'s current lease and says it came from another card', async () => {
    serve({ lease: lease({ escalation_id: 'ENC-ESC-799', session_id: 'ENC-SES-2CD' }) })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(text()).toContain('ENC-SES-2CD')
    expect(container.querySelector('[data-testid="delivery-lease-replaced"]')?.textContent).toContain('ENC-ESC-799')
    expect(byText('button', 'End this permission')).toBeTruthy()
  })

  it('the card that made the current lease carries no replaced line', async () => {
    serve({ lease: lease() })
    await mount(<EscalationsRoute escalationId="ENC-ESC-700" />)
    expect(container.querySelector('[data-testid="delivery-lease-replaced"]')).toBeNull()
  })

  it('never for another kind of card: no panel and no lease request', async () => {
    const other = base({
      id: 'ENC-ESC-701', project_id: 'enceladus', kind: 'escalation', family: 'decision', risk: 'low', state: 'decided',
      title: 'Apply status change', subject: { record_id: 'ENC-TSK-1', project: 'enceladus', version: '1' }, etag: '"e701"',
      createdAt: iso(NOW - 7200_000), expiresAt: iso(NOW + 3600_000), decision: decision('approve'), evidence: EV,
      mutation_type: 'direct_state_override', target_record_id: 'ENC-TSK-1', payload: { repo: REPO, target_status: 'closed' },
    })
    serve({ cards: [other], lease: lease() })
    window.history.replaceState(null, '', '/escalations/ENC-ESC-701')
    await mount(<EscalationsRoute escalationId="ENC-ESC-701" />)
    expect(container.querySelector('[data-testid="escalation-focus"]')).toBeTruthy()
    expect(panel()).toBeNull()
    expect(leaseCalls().length).toBe(0)
  })

  it('never for a delivery_lease card io denied', async () => {
    serve({ cards: [leaseCard('ENC-ESC-702', { decision: decision('deny') })], lease: lease() })
    await mount(<EscalationsRoute escalationId="ENC-ESC-702" />)
    expect(container.querySelector('[data-testid="escalation-focus"]')).toBeTruthy()
    expect(panel()).toBeNull()
    expect(leaseCalls().length).toBe(0)
  })

  it('never for a delivery_lease card still waiting for io', async () => {
    const pending = leaseCard('ENC-ESC-703', { state: 'pending', decision: undefined })
    authFetch.mockImplementation(async (url: unknown) =>
      String(url).includes('/coordination/escalations?') ? json(listBody(String(url).includes('pending') ? [pending] : [])) : json({ success: true }))
    await mount(<EscalationsRoute escalationId="ENC-ESC-703" />)
    expect(container.querySelector('[data-testid="escalation-focus"]')).toBeTruthy()
    expect(panel()).toBeNull()
    expect(leaseCalls().length).toBe(0)
  })

  it('the escalations list page (no card in focus) makes no lease request', async () => {
    serve({ lease: lease() })
    window.history.replaceState(null, '', '/escalations')
    await mount(<EscalationsRoute />)
    expect(panel()).toBeNull()
    expect(leaseCalls().length).toBe(0)
  })
})

describe('deliveryLease helpers', () => {
  const card = (o: Record<string, unknown>) => ({ ...APPROVED, ...o }) as unknown as GateCard

  it('reads the repo from the payload, from a JSON string payload, or from the card diff, and refuses a malformed one', () => {
    expect(leaseRepoOf(card({}))).toBe(REPO)
    expect(leaseRepoOf(card({ payload: JSON.stringify({ repo: REPO }) }))).toBe(REPO)
    expect(leaseRepoOf(card({ payload: undefined, diff: { after: { delivery_lease: { repo: REPO } } } }))).toBe(REPO)
    expect(leaseRepoOf(card({ payload: { repo: 'not a repo' } }))).toBeNull()
    expect(leaseRepoOf(card({ payload: {} }))).toBeNull()
    expect(leaseRepoOf(card({ mutation_type: 'recipe_version' }))).toBeNull()
  })

  it('states: none, active, ended, expired, session ended; an unreadable deadline reads as expired', () => {
    const at = NOW
    expect(leaseState({ lease: null, sessionLive: true }, at)).toBe('none')
    expect(leaseState({ lease: lease(), sessionLive: true }, at)).toBe('active')
    expect(leaseState({ lease: lease({ revoked_at: iso(at) }), sessionLive: true }, at)).toBe('ended')
    expect(leaseState({ lease: lease({ deadline: iso(at - 1000) }), sessionLive: true }, at)).toBe('expired')
    expect(leaseState({ lease: lease({ deadline: 'soon' }), sessionLive: true }, at)).toBe('expired')
    expect(leaseState({ lease: lease(), sessionLive: false }, at)).toBe('session_ended')
  })
})
