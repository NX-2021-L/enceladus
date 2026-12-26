import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { callHashFor, type GateCard } from '@io-kit/gates'

/** DVP-TSK-A20: the restored cockpit on a mocked kit source (authFetch records the hub requests). */
const { authFetch, stepUp } = vi.hoisted(() => ({ authFetch: vi.fn(), stepUp: vi.fn() }))
vi.mock('../auth/authClient', () => ({
  auth: {
    authFetch: (...a: unknown[]) => authFetch(...a),
    getSession: () => ({ status: 'authenticated' }),
    stepUp: (...a: unknown[]) => stepUp(...a),
  },
}))
// The list on Home links to the page; nothing here runs inside a router.
vi.mock('@tanstack/react-router', async (importActual) => ({
  ...(await importActual<typeof import('@tanstack/react-router')>()),
  Link: ({ to, search, children }: { to: string; search?: Record<string, string>; children: React.ReactNode }) => (
    <a href={search ? `${to}?${new URLSearchParams(search)}` : to}>{children}</a>
  ),
}))
vi.mock('../auth/useCan', () => ({ useCanExecute: () => true, useAuthSession: () => ({}) }))
vi.mock('../api/projects', async () => {
  const actual = await vi.importActual<typeof import('../api/projects')>('../api/projects')
  return { ...actual, fetchProjectsList: vi.fn().mockResolvedValue([]) }
})

import { EscalationsRoute } from './EscalationsRoute'
import { EscalationsCockpit } from './EscalationsCockpit'
import { gateFetch } from './GateInboxPanel'
import { useFeedBufferStore } from '../store/feedBufferStore'
import { usePhoneShellStore } from '../shell/phoneShell'

const FX = JSON.parse(readFileSync('node_modules/@io-kit/gates/fixtures/list-star.json', 'utf8')) as Record<string, unknown>
// The kit fixture wraps the hub body: { note, provenance, response: { escalations: [...], ... } }
const RESP = (FX as { response: Record<string, unknown> }).response
const TPL = (RESP.escalations as Record<string, unknown>[])[0]!
const EV = [{ label: 'Target record', ref: 'DVP-TSK-1' }]
const NOW = Date.now()
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
const base = (o: Record<string, unknown>) => {
  const c: Record<string, unknown> = { ...TPL }
  for (const k of ['candidates', 'proposedCalls', 'decision', 'diff', 'decision_log', 'decision_log_head', 'decision_log_valid', 'snoozedUntil']) c[k] = undefined
  return Object.assign(c, o)
}
const decision = (d: string) => ({ decision: d, decider: 'io', decidedAt: iso(NOW - 3600_000), auth_method: 'interactive_human', auth_time: iso(NOW - 3600_000), assurance: 'interactive_human' })
const PENDING = [
  base({ id: 'DVP-ESC-100', project_id: 'devops', kind: 'escalation', family: 'decision', risk: 'medium', state: 'pending', title: 'Apply status change', subject: { record_id: 'DVP-TSK-1', project: 'devops', version: '3' }, etag: '"e100"', createdAt: iso(NOW - 7200_000), expiresAt: iso(NOW + 5 * 3600_000), requiredAuth: 'interactive_human', evidence: EV }),
  base({ id: 'TC-200', project_id: 'enceladus', kind: 'tool_call', family: 'decision', risk: 'low', state: 'pending', title: 'Deploy lambda', subject: { record_id: 'ENC-TSK-2', project: 'enceladus', version: '1' }, etag: '"e200"', createdAt: iso(NOW - 600_000), expiresAt: iso(NOW + 9 * 3600_000), requiredAuth: 'interactive_human', evidence: EV }),
  base({ id: 'DVP-ESC-300', project_id: 'devops', kind: 'escalation', family: 'decision', risk: 'high', state: 'pending', title: 'Rotate key', subject: { record_id: 'DVP-TSK-3', project: 'devops', version: '2' }, etag: '"e300"', createdAt: iso(NOW - 1800_000), expiresAt: iso(NOW + 8 * 3600_000), requiredAuth: 'step_up', evidence: EV }),
]
const TERMINAL = [
  base({ id: 'DVP-ESC-001', project_id: 'devops', kind: 'escalation', family: 'decision', risk: 'low', state: 'decided', title: 'Old approved', subject: { record_id: 'DVP-TSK-9', project: 'devops', version: '1' }, etag: '"e1"', createdAt: iso(NOW - 86400_000), expiresAt: iso(NOW + 3600_000), decision: decision('approve'), evidence: EV }),
  base({ id: 'DVP-ESC-002', project_id: 'devops', kind: 'escalation', family: 'decision', risk: 'low', state: 'decided', title: 'Old denied', subject: { record_id: 'DVP-TSK-8', project: 'devops', version: '1' }, etag: '"e2"', createdAt: iso(NOW - 86400_000), expiresAt: iso(NOW + 3600_000), decision: decision('deny'), evidence: EV }),
]
const listBody = (cards: unknown[]) => {
  const b: Record<string, unknown> = { ...RESP, escalations: cards }
  for (const k of Object.keys(b)) if (/cursor/i.test(k)) delete b[k]
  return JSON.stringify(b)
}
const json = (body: string, status = 200) => new Response(body, { status, headers: { 'Content-Type': 'application/json' } })
const defaultImpl = async (url: unknown, init?: RequestInit) => {
  if ((init?.method ?? 'GET') === 'POST') return json(JSON.stringify({ success: true, decision: { decision: 'approve', hash: 'abc123' } }))
  return json(listBody(String(url).includes('pending') ? PENDING : TERMINAL))
}

let container: HTMLDivElement
let root: Root
// react-query notifies on a macrotask, so the flush must yield to real timers (not only microtasks)
const flush = async () => { for (let i = 0; i < 6; i++) await act(async () => { await new Promise((r) => setTimeout(r, 10)) }) }
const mount = async (node: React.ReactNode) => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => { root.render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>) })
  await flush()
}
const listCalls = () => authFetch.mock.calls.filter((c) => (c[1]?.method ?? 'GET') === 'GET' && String(c[0]).includes('/coordination/escalations?'))
const posts = () => authFetch.mock.calls.filter((c) => c[1]?.method === 'POST')
const click = async (el: Element | undefined) => { expect(el).toBeTruthy(); await act(async () => { (el as HTMLElement).click() }); await flush() }
const byText = (sel: string, text: string) => [...document.body.querySelectorAll(sel)].find((b) => b.textContent?.trim() === text)
const tab = (t: string) => [...document.body.querySelectorAll('[role="tab"], button, a')].find((b) => b.textContent?.trim().startsWith(t))
const openRow = (id: string) => click(byText('button.ev2-esc__idlink', id))
const typeNote = async (v: string) => {
  const ta = document.body.querySelector('textarea[aria-label="Guidance note"]') as HTMLTextAreaElement
  await act(async () => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(ta, v); ta.dispatchEvent(new Event('input', { bubbles: true })) })
}

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  authFetch.mockReset(); stepUp.mockReset()
  authFetch.mockImplementation(defaultImpl)
  stepUp.mockResolvedValue({ method: 'cognito_max_age', auth_time: 1760000000 })
  window.history.replaceState(null, '', '/escalations')
  useFeedBufferStore.getState().clear()
  container = document.createElement('div'); document.body.appendChild(container); root = createRoot(container)
})
afterEach(() => { act(() => root.unmount()); container.remove(); window.history.replaceState(null, '', '/') })

describe('gateFetch', () => {
  it('asks the hub for derived kinds, strips the kit prefix and drops the placeholder bearer', async () => {
    await gateFetch('/api/v1/coordination/escalations?project_id=*', { method: 'GET', headers: { Authorization: 'Bearer session-held-by-auth-client' } })
    const [url, init] = authFetch.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('include_derived=true')
    expect(url.startsWith('/coordination/escalations?')).toBe(true)
    expect(new Headers(init.headers).has('Authorization')).toBe(false)
    expect(init.credentials).toBe('include')
    await gateFetch('/api/v1/coordination/escalations/devops/DVP-ESC-011/approve', { method: 'POST', body: '{}' })
    expect(authFetch.mock.calls[1][0]).toBe('/coordination/escalations/devops/DVP-ESC-011/approve')
  })
})

describe('restored cockpit layout on the hub data', () => {
  it('renders PageHeader, tabs, StackedTable rows with a kind badge, for every project, from ONE all-projects feed', async () => {
    await mount(<EscalationsRoute />)
    expect(container.querySelectorAll('h1').length).toBe(1)
    expect(container.textContent).toContain('Escalations')
    expect(container.textContent).toContain('3 pending')
    for (const label of ['Pending', 'Approved', 'Denied', 'All']) expect(container.textContent).toContain(label)
    expect(container.textContent).toContain('DVP-ESC-100')
    expect(container.textContent).toContain('TC-200')
    expect(container.textContent).toContain('tool call')
    expect(container.textContent).toContain('enceladus')
    expect(container.textContent).toContain('devops')
    const calls = listCalls()
    expect(calls.length).toBe(2) // pending+snoozed, and the terminal block: no per-project fan-out
    for (const c of calls) expect(String(c[0])).toContain('project_id=*')
    expect(container.querySelector('[data-testid="gate-inbox-panel"]')).toBeNull()
  })

  it('shows no pending number while the list loads or after a failed first read, and 0 only when the list is empty', async () => {
    let answer: (r: Response) => void = () => {}
    authFetch.mockImplementation((url: unknown) =>
      String(url).includes('pending') ? new Promise<Response>((r) => { answer = r }) : Promise.resolve(json(listBody(TERMINAL))))
    await mount(<EscalationsRoute />)
    expect(container.textContent).toContain('Loading escalations')
    expect(container.querySelector('h1')?.textContent).not.toMatch(/\d/)
    await act(async () => { answer(json(listBody([]))) })
    await flush()
    expect(container.querySelector('h1')?.textContent).toContain('0 pending')

    act(() => root.unmount())
    root = createRoot(container)
    authFetch.mockImplementation(async () => { throw new TypeError('Failed to fetch') })
    await mount(<EscalationsRoute />)
    expect(container.querySelector('h1')?.textContent).toContain('Escalations')
    expect(container.querySelector('h1')?.textContent).not.toMatch(/\d/)
  })

  it('never says that nothing waits, or that an escalation does not exist, when the read failed', async () => {
    authFetch.mockImplementation(async () => { throw new TypeError('Failed to fetch') })
    await mount(<EscalationsRoute />)
    expect(container.textContent).toContain('Could not load the escalation queue')
    expect(container.querySelector('tbody')?.textContent).toContain('The escalations did not load.')
    expect(container.textContent).not.toContain('Nothing awaiting your decision')
    await click(byText('button', 'Approved') ?? byText('[role="tab"]', 'Approved'))
    expect(container.textContent).not.toContain('No escalations in this bucket')

    act(() => root.unmount())
    root = createRoot(container)
    await mount(<EscalationsCockpit compact />)
    expect(container.querySelector('tbody')?.textContent).toContain('The escalations did not load.')
    expect(container.textContent).not.toContain('Nothing awaiting your decision')

    act(() => root.unmount())
    root = createRoot(container)
    await mount(<EscalationsCockpit focusId="DVP-ESC-100" />)
    expect(container.textContent).toContain('Could not load the escalation queue')
    expect(container.textContent).not.toContain('was not found')
  })

  it('says which part is missing when only the recent decisions failed: pending is still known to be empty', async () => {
    authFetch.mockImplementation(async (url: unknown) => {
      if (String(url).includes('pending')) return json(listBody([]))
      throw new TypeError('Failed to fetch')
    })
    await mount(<EscalationsRoute />)
    expect(container.textContent).toContain('Recent decisions did not load')
    expect(container.querySelector('tbody')?.textContent).toContain('Nothing awaiting your decision.')
    await click(byText('button', 'Approved') ?? byText('[role="tab"]', 'Approved'))
    expect(container.querySelector('tbody')?.textContent).toContain('The recent decisions did not load.')

    act(() => root.unmount())
    root = createRoot(container)
    await mount(<EscalationsCockpit focusId="DVP-ESC-001" />)
    expect(container.textContent).not.toContain('was not found')
  })

  it('?escalations=legacy is inert: the pre-kit renderer is gone and the current cockpit renders (DVP-TSK-B34)', async () => {
    window.history.replaceState(null, '', '/escalations?escalations=legacy')
    expect(window.location.search).toBe('?escalations=legacy')
    await mount(<EscalationsRoute />)
    // identical to the default render: ONE PageHeader, the cockpit tabs and rows, the hub's all-projects feed
    expect(container.querySelectorAll('h1').length).toBe(1)
    expect(container.textContent).toContain('3 pending')
    for (const label of ['Pending', 'Approved', 'Denied', 'All']) expect(container.textContent).toContain(label)
    expect(container.textContent).toContain('DVP-ESC-100')
    expect(container.textContent).toContain('TC-200')
    expect(container.querySelector('button.ev2-esc__idlink')).toBeTruthy()
    // the copy button must not make an id break at its hyphens: each id cell stays on one line
    expect(container.querySelector<HTMLElement>('button.ev2-esc__idlink')!.parentElement!.style.whiteSpace).toBe('nowrap')
    for (const id of ['DVP-ESC-100', 'TC-200']) expect(container.querySelector(`td [data-copy-id="${id}"]`)?.closest('[style*="nowrap"]')).toBeTruthy()
    // "Requested by" can be a long name: it may wrap, or a phone cuts it off at the edge of the card
    const requester = container.querySelector('td [data-copy-id="ENC-SES-02F"]')
    expect(requester).toBeTruthy()
    expect(requester!.closest('[style*="nowrap"]')).toBeNull()
    expect(container.querySelector('[data-testid="gate-inbox-panel"]')).toBeNull()
    // no pre-kit per-project fan-out or ESC-only reader: only the two all-projects hub list calls
    expect(authFetch.mock.calls.length).toBe(2)
    for (const c of listCalls()) expect(String(c[0])).toContain('project_id=*')
    expect(listCalls().length).toBe(2)
  })

  it('shows terminal rows under the Approved and Denied tabs', async () => {
    await mount(<EscalationsRoute />)
    await click(tab('Approved'))
    expect(container.textContent).toContain('DVP-ESC-001')
    expect(container.textContent).not.toContain('DVP-ESC-002')
    await click(tab('Denied'))
    expect(container.textContent).toContain('DVP-ESC-002')
  })
})

describe('decide through the kit path', () => {
  it('approve sends If-Match, Idempotency-Key and shows the receipt inline', async () => {
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-100')
    // the evidence list names records too: each has its copy button
    expect(document.body.querySelector('li code [data-copy-id="DVP-TSK-1"]')).toBeTruthy()
    await click(byText('button', 'Approve & apply'))
    const p = posts()
    expect(p.length).toBe(1)
    expect(String(p[0][0])).toBe('/coordination/escalations/devops/DVP-ESC-100/approve')
    const h = new Headers((p[0][1] as RequestInit).headers)
    expect(h.get('If-Match')).toBeTruthy()
    expect(h.get('Idempotency-Key')).toBeTruthy()
    expect(stepUp).not.toHaveBeenCalled()
    expect(document.body.querySelector('[data-testid="decide-receipt"]')?.textContent).toContain('abc123')
  })

  it('deny needs a note and posts to the deny route', async () => {
    await mount(<EscalationsRoute />)
    await openRow('TC-200')
    expect((byText('button', 'Deny') as HTMLButtonElement).disabled).toBe(true)
    await typeNote('not now')
    await click(byText('button', 'Deny with guidance'))
    expect(String(posts()[0][0])).toBe('/coordination/escalations/enceladus/TC-200/deny')
    expect(String((posts()[0][1] as RequestInit).body)).toContain('not now')
  })

  it('a high-risk card is decided with the session alone: no step-up prompt, no proof (ES-R7)', async () => {
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-300')
    expect(document.body.querySelector('[data-testid="step-up-required"]')).toBeNull()
    await click(byText('button', 'Approve & apply'))
    expect(stepUp).not.toHaveBeenCalled()
    expect(String((posts()[0][1] as RequestInit).body)).not.toContain('cognito_max_age')
  })

  it('a 412 without a re-rendered card refreshes the queue and reports the refusal', async () => {
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) =>
      (init?.method ?? 'GET') === 'POST' ? json(JSON.stringify({ error: 'card_changed', reason: 'card_changed' }), 412) : defaultImpl(url, init))
    await mount(<EscalationsRoute />)
    const before = listCalls().length
    await openRow('DVP-ESC-100')
    await click(byText('button', 'Approve & apply'))
    expect(listCalls().length).toBeGreaterThan(before)
    expect(document.body.textContent).toContain('Decision was not recorded')
    expect(document.body.textContent).not.toContain('Card changed')   // ENC-TSK-R50 AC5
  })

  it('refreshes in place when an escalation record event arrives (realtime)', async () => {
    await mount(<EscalationsRoute />)
    const before = listCalls().length
    await act(async () => {
      useFeedBufferStore.getState().bufferEvent({ eventId: 'e1', recordId: 'DVP-ESC-009', record_type: 'escalation', action: 'created', actorType: 'agent', actorId: 'a', summary: 'new', cursor: 77, channels: [] })
    })
    await flush()
    expect(listCalls().length).toBeGreaterThan(before)
  })
})

describe('live subject token and informational drift (ENC-TSK-R50, ENC-ISS-864)', () => {
  const FRESH = { ...PENDING[0], subject: { record_id: 'DVP-TSK-1', project: 'devops', version: '4' }, etag: '"e100b"' }

  it('a 412 subject_changed swaps in the re-rendered card, keeps the modal open, and the second approve succeeds', async () => {
    let written = false
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) => {
      if ((init?.method ?? 'GET') === 'POST') {
        if (!written) {
          written = true
          return json(JSON.stringify({ error: 'The subject record changed since it was rendered; no call was made.', reason: 'subject_changed', subject_version: '4', card: FRESH }), 412)
        }
        return defaultImpl(url, init)
      }
      // after the write the hub renders the record's new sync_version
      if (String(url).includes('pending')) return json(listBody(written ? [FRESH, ...PENDING.slice(1)] : PENDING))
      return defaultImpl(url, init)
    })
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-100')
    await click(byText('button', 'Approve & apply'))
    expect(document.body.textContent).toContain('The record changed since you opened this card (version 3 to 4). Review the change and approve again.')
    expect(document.body.textContent).not.toContain('Card changed')
    await click(byText('button', 'Approve & apply'))   // the modal stayed open on the fresh card
    const p = posts()
    expect(p.length).toBe(2)
    expect(String((p[0][1] as RequestInit).body)).toContain('"subjectVersion":"3"')
    expect(String((p[1][1] as RequestInit).body)).toContain('"subjectVersion":"4"')
    expect(new Headers((p[1][1] as RequestInit).headers).get('If-Match')).toBe('"e100b"')
    expect(document.body.querySelector('[data-testid="decide-receipt"]')?.textContent).toContain('abc123')
  })

  it('filing-time drift is information: the card says so and Approve stays enabled', async () => {
    const DRIFTED = base({
      ...PENDING[0], id: 'DVP-ESC-024', etag: '"e024"',
      diff: { before: { status: 'merged-main' }, after: { status: 'closed' }, renderedAt: iso(NOW), drift: false,
              filed_against: { expected_version: '15715', current_sync_version: '18', current_updated_at: iso(NOW), changed: true } },
    })
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) =>
      (init?.method ?? 'GET') === 'GET' && String(url).includes('pending') ? json(listBody([DRIFTED])) : defaultImpl(url, init))
    await mount(<EscalationsRoute />)
    expect(container.textContent).toContain('changed since filed')
    await openRow('DVP-ESC-024')
    expect(document.body.textContent).toContain('Filed against version 15715; the record is now at version 18')
    expect(document.body.textContent).not.toContain('Re-render before clearing')
    const approve = byText('button', 'Approve & apply') as HTMLButtonElement
    expect(approve.disabled).toBe(false)
    await click(approve)
    expect(posts().length).toBe(1)
  })

  it('Requested by falls back to the record requested_by session', async () => {
    const LEGACY = base({ ...PENDING[0], id: 'DVP-ESC-025', etag: '"e025"', requestedBy: undefined, requested_by: { session_id: 'ENC-SES-0NN' } })
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) =>
      (init?.method ?? 'GET') === 'GET' && String(url).includes('pending') ? json(listBody([LEGACY])) : defaultImpl(url, init))
    await mount(<EscalationsRoute />)
    expect(container.textContent).toContain('ENC-SES-0NN')
  })
})

describe('callHash on every approve (ENC-TSK-R51, ENC-ISS-865)', () => {
  // Shared vector: coordination_api test_escalation_strict_callhash_r51.py pins the same sha256
  // for _gate_call_hash(_escalation_call_basis(item, None)), so either side drifting fails CI.
  const VECTOR = 'ada322f0433f968cd545b270ff17e1760fdeb98c5a4f65dfa9350fc92b02aec4'
  const STRICT = base({
    ...PENDING[0], id: 'DVP-ESC-030', kind: 'reconciliation', family: 'decision', etag: '"e030"',
    mutation_type: 'direct_state_override', target_record_id: 'ENC-TSK-X01', payload: { target_status: 'closed' },
  })

  it('the kit hashes the legacy mutation triple exactly as the hub does', async () => {
    expect(await callHashFor({ mutation_type: 'direct_state_override', target_record_id: 'ENC-TSK-X01', payload: { target_status: 'closed' } } as unknown as GateCard)).toBe(VECTOR)
  })

  it('approving a strict kind=reconciliation mutation card posts the legacy-triple callHash', async () => {
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) =>
      (init?.method ?? 'GET') === 'GET' && String(url).includes('pending') ? json(listBody([STRICT])) : defaultImpl(url, init))
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-030')
    await click(byText('button', 'Approve & apply'))
    expect(String((posts()[0][1] as RequestInit).body)).toContain(`"callHash":"${VECTOR}"`)
  })

  it('a non-strict legacy card carries its callHash too, and a deny carries none', async () => {
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-100')
    await click(byText('button', 'Approve & apply'))
    expect(String((posts()[0][1] as RequestInit).body)).toContain(`"callHash":"${await callHashFor(PENDING[0] as unknown as GateCard)}"`)
    await openRow('TC-200')
    await typeNote('not now')
    await click(byText('button', 'Deny with guidance'))
    expect(String((posts()[1][1] as RequestInit).body)).not.toContain('callHash')
  })

  it('a 428 precondition refusal says the escalation could not be approved and why', async () => {
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) =>
      (init?.method ?? 'GET') === 'POST'
        ? json(JSON.stringify({ success: false, error: 'callHash is required to approve this escalation.', reason: 'precondition_required' }), 428)
        : defaultImpl(url, init))
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-100')
    await click(byText('button', 'Approve & apply'))
    expect(document.body.textContent).toContain('This escalation could not be approved')
    expect(document.body.textContent).toContain('callHash is required to approve this escalation.')
    expect(document.body.textContent).not.toContain('Decision was not recorded')
  })
})

describe('producer cards with JSON-string gate fields (DVP-TSK-B30)', () => {
  // DVP-ESC-011..015 as the hub served them before B30: proposedCalls is the stored JSON string.
  const CALL = {
    capability: 'recipe.publish', mcpTool: 'recipe_publish_request', method: 'POST',
    path: '/api/v1/tracker/devops/recipe/DVP-REC-001/apply', args: { version: '1.0.0', target: 'published' },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true }, callHash: 'bbd05bc3',
  }
  const RECIPE = base({ id: 'DVP-ESC-011', project_id: 'devops', kind: 'acceptance', family: 'decision', risk: 'medium', state: 'pending', title: 'Publish recipe governance-arc (DVP-REC-001@1.0.0)', subject: { record_id: 'DVP-REC-001', project: 'devops', version: '1.0.0' }, etag: '"e011"', createdAt: iso(NOW - 600_000), expiresAt: iso(NOW + 5 * 86400_000), requiredAuth: 'interactive_human', evidence: EV, proposedCalls: JSON.stringify([CALL]) })

  it('opens the card and approves with the hash of the call, not the legacy triple', async () => {
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) =>
      (init?.method ?? 'GET') === 'GET' && String(url).includes('pending') ? json(listBody([RECIPE])) : defaultImpl(url, init))
    await mount(<EscalationsRoute />)
    await openRow('DVP-ESC-011')
    expect(document.body.textContent).toContain('Proposed call')
    await click(byText('button', 'Approve & apply'))
    const expected = await callHashFor({ ...RECIPE, proposedCalls: [CALL] } as unknown as GateCard)
    expect(String((posts()[0][1] as RequestInit).body)).toContain(expected)
  })
})

describe('home requires-io slot', () => {
  it('renders the same rows, pending only, without a second PageHeader', async () => {
    await mount(<EscalationsCockpit compact />)
    expect(container.querySelectorAll('h1').length).toBe(0)
    expect(container.textContent).toContain('DVP-ESC-100')
    expect(listCalls().length).toBe(1)
    expect(String(listCalls()[0][0])).toContain('project_id=*')
  })
})

describe('push deep link (DVP-TSK-A24)', () => {
  it('/escalations/ESC-1 opens that escalation with Approve/Deny rendered first', async () => {
    await mount(<EscalationsRoute escalationId="DVP-ESC-100" />)
    const focus = container.querySelector('[data-testid="escalation-focus"]')
    expect(focus).toBeTruthy()
    expect(focus!.textContent).toContain('DVP-ESC-100')
    expect(byText('[data-testid="escalation-focus"] button', 'Approve')).toBeTruthy()
    expect(focus!.querySelector('textarea[aria-label="Guidance note"]')).toBeTruthy()
    expect(byText('[data-testid="escalation-focus"] button', 'Deny')).toBeTruthy()
    // the focus panel precedes the queue in document order, so it is above the fold on a phone
    expect(container.querySelector('[data-testid="escalation-focus"]')!.compareDocumentPosition(container.querySelector('table, [role="tablist"]')!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    await click(byText('[data-testid="escalation-focus"] button', 'Approve'))
    expect(posts().length).toBe(1)
  })
  it('on phones the decision is in the bubble, and Deny asks for its note in a sheet (ENC-TSK-U41)', async () => {
    const bar = document.createElement('div')
    document.body.appendChild(bar)
    usePhoneShellStore.setState({ actionsInBubble: true, detailSlots: { bar, panel: document.createElement('div') } })
    try {
      await mount(<EscalationsRoute escalationId="DVP-ESC-100" />)
      const inBar = (text: string) => [...bar.querySelectorAll('button')].find((b) => b.textContent === text)
      expect(inBar('Approve')).toBeTruthy()
      // never two of the same decision, and no note box, on the page itself
      expect(byText('[data-testid="escalation-focus"] button', 'Approve')).toBeUndefined()
      expect(byText('[data-testid="escalation-focus"] button', 'Deny')).toBeUndefined()
      expect(document.body.querySelector('textarea[aria-label="Guidance note"]')).toBeNull()
      await click(inBar('Deny'))
      expect(posts().length).toBe(0)
      const send = () => byText('[role="dialog"] button', 'Deny') as HTMLButtonElement
      expect(send().disabled).toBe(true)
      await typeNote('Wait for the new page')
      expect(send().disabled).toBe(false)
      await click(send())
      expect(posts().length).toBe(1)
      expect(String(posts()[0]![0])).toMatch(/DVP-ESC-100\/deny$/)
      expect(String(posts()[0]![1]!.body)).toContain('Wait for the new page')
      expect(document.body.querySelector('[role="dialog"]')).toBeNull()
    } finally {
      usePhoneShellStore.setState({ actionsInBubble: false, detailSlots: null })
      bar.remove()
    }
  })
  it('an unknown id says so', async () => {
    await mount(<EscalationsRoute escalationId="NOPE-1" />)
    expect(container.textContent).toContain('NOPE-1 was not found')
  })
})

describe('bulk decide on the Pending tab (ENC-TSK-T44, DOC-DB9467D97540 §6, §8)', () => {
  // Table order is soonest expiry first (403, 402, 401); the batch must still run in createdAt order (401, 402, 403).
  // 401 and 402 change the same target record (D-06).
  const mk = (id: string, o: Record<string, unknown>) => base({
    id, project_id: 'enceladus', kind: 'escalation', family: 'decision', risk: 'high', state: 'pending', title: `Close for ${id}`,
    requiredAuth: 'interactive_human', evidence: EV, ...o,
  })
  const B401 = mk('ENC-ESC-401', { subject: { record_id: 'ENC-TSK-50', project: 'enceladus', version: '7' }, etag: '"e401"', createdAt: iso(NOW - 3 * 3600_000), expiresAt: iso(NOW + 9 * 3600_000) })
  const B402 = mk('ENC-ESC-402', { subject: { record_id: 'ENC-TSK-50', project: 'enceladus', version: '7' }, etag: '"e402"', createdAt: iso(NOW - 2 * 3600_000), expiresAt: iso(NOW + 8 * 3600_000), risk: 'critical' })
  const B403 = mk('ENC-ESC-403', { subject: { record_id: 'ENC-TSK-51', project: 'enceladus', version: '2' }, etag: '"e403"', createdAt: iso(NOW - 1 * 3600_000), expiresAt: iso(NOW + 5 * 3600_000), risk: 'medium' })
  const BULK = [B401, B402, B403]
  const CALL = {
    capability: 'tracker.set_status', method: 'PATCH', path: '/api/v1/tracker/enceladus/task/ENC-TSK-50', args: { status: 'closed' },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }, ifMatch: '7', callHash: 'c401'.padEnd(64, '0'),
  }

  /** A hub that lists `cards` as pending until each is decided; `onPost` may answer a POST instead. */
  function hub(cards: Record<string, unknown>[], onPost?: (id: string, init: RequestInit) => Response | undefined) {
    const decided = new Set<string>()
    let live = [...cards]
    authFetch.mockImplementation(async (url: unknown, init?: RequestInit) => {
      const u = String(url)
      if ((init?.method ?? 'GET') === 'POST') {
        const id = u.split('/').slice(-2)[0]!
        const answered = onPost?.(id, init!)
        if (answered) {
          const body = await answered.clone().json().catch(() => ({})) as { card?: Record<string, unknown> }
          if (body.card) live = live.map((c) => (c.id === id ? body.card! : c))
          return answered
        }
        decided.add(id)
        return json(JSON.stringify({ success: true, decision: { decision: u.endsWith('/deny') ? 'deny' : 'approve', hash: `r-${id}` } }))
      }
      return json(listBody(u.includes('pending') ? live.filter((c) => !decided.has(String(c.id))) : TERMINAL))
    })
    return decided
  }
  const rowEl = (id: string) => [...container.querySelectorAll('tbody tr')].find((tr) => tr.textContent?.includes(id))
  const selectRow = async (id: string) => click(rowEl(id)?.querySelector('td.ev2-table__sel span') ?? undefined)
  const selectAll = async () => click(container.querySelector('thead th.ev2-table__sel span') ?? undefined)
  const postIds = () => posts().map((p) => String(p[0]).split('/').slice(-2).join('/'))
  const setText = async (label: string, v: string) => {
    const ta = document.body.querySelector(`textarea[aria-label="${label}"]`) as HTMLTextAreaElement
    expect(ta).toBeTruthy()
    await act(async () => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(ta, v); ta.dispatchEvent(new Event('input', { bubbles: true })) })
  }
  const button = (text: string) => byText('button', text) as HTMLButtonElement | undefined
  const results = () => document.body.querySelector('[data-testid="bulk-results"]')?.textContent ?? ''

  it('select 3 pending, Approve (3), confirm: 3 decide calls in createdAt order, 3 success flashes, rows leave Pending', async () => {
    hub(BULK)
    await mount(<EscalationsRoute />)
    for (const id of ['ENC-ESC-403', 'ENC-ESC-401', 'ENC-ESC-402']) await selectRow(id)
    await click(button('Approve (3)'))
    // the confirm modal lists critical and high first (D-01) and says each is its own request
    const review = [...document.body.querySelectorAll('[data-testid="bulk-item"]')].map((el) => el.getAttribute('data-key'))
    expect(review).toEqual(['enceladus/ENC-ESC-402', 'enceladus/ENC-ESC-401', 'enceladus/ENC-ESC-403'])
    expect(document.body.textContent).toContain('Each escalation is decided on its own, with its own request.')
    await click(button('Approve & apply each'))
    expect(postIds()).toEqual(['ENC-ESC-401/approve', 'ENC-ESC-402/approve', 'ENC-ESC-403/approve'])
    for (const p of posts()) {
      const h = new Headers((p[1] as RequestInit).headers)
      expect(h.get('If-Match')).toBeTruthy()
      expect(h.get('Idempotency-Key')).toBeTruthy()
      expect(String((p[1] as RequestInit).body)).toContain('"callHash"')
    }
    expect(new Set(posts().map((p) => new Headers((p[1] as RequestInit).headers).get('Idempotency-Key'))).size).toBe(3)
    for (const id of ['ENC-ESC-401', 'ENC-ESC-402', 'ENC-ESC-403']) expect(results()).toContain(`Approved ${id}`)
    // compact: one line per escalation, the receipt collapsed (io's gamma test on a phone)
    expect(document.body.querySelectorAll('[data-testid="bulk-results"] details:not([open])').length).toBe(3)
    expect(document.body.querySelector('[data-testid="bulk-results"] details summary')?.textContent).toBe('Show receipt')
    expect(results()).toContain('r-ENC-ESC-401')
    expect(document.body.querySelectorAll('[data-testid="bulk-results"] .ev2-flash--success').length).toBe(3)
    const pendingTable = container.querySelector('tbody')?.textContent ?? ''
    for (const id of ['ENC-ESC-401', 'ENC-ESC-402', 'ENC-ESC-403']) expect(pendingTable).not.toContain(id)
    expect(pendingTable).toContain('Nothing awaiting your decision.')
  })

  it('one 412 subject_changed: that row stays with the fresh card and a warning flash; the others succeed', async () => {
    const FRESH = { ...B402, subject: { record_id: 'ENC-TSK-50', project: 'enceladus', version: '8' }, etag: '"e402b"' }
    let refused = false
    hub(BULK, (id) => {
      if (id !== 'ENC-ESC-402' || refused) return undefined
      refused = true
      return json(JSON.stringify({ error: 'The subject record changed since it was rendered; no call was made.', reason: 'subject_changed', subject_version: '8', card: FRESH }), 412)
    })
    await mount(<EscalationsRoute />)
    await selectAll()
    await click(button('Approve (3)'))
    await click(button('Approve & apply each'))
    expect(postIds()).toEqual(['ENC-ESC-401/approve', 'ENC-ESC-402/approve', 'ENC-ESC-403/approve'])
    expect(document.body.querySelectorAll('[data-testid="bulk-results"] .ev2-flash--success').length).toBe(2)
    expect(document.body.querySelectorAll('[data-testid="bulk-results"] .ev2-flash--warning').length).toBe(1)
    expect(results()).toContain('Conflict: ENC-ESC-402 stays in Pending for a second look')
    expect(results()).toContain('The record changed. ')
    expect(results()).toContain('version 7 to 8')
    expect(rowEl('ENC-ESC-402')).toBeTruthy()
    expect(rowEl('ENC-ESC-401')).toBeUndefined()
    // the row carries the fresh card: a second approve goes out against its new etag and subject version
    await openRow('ENC-ESC-402')
    await click(button('Approve & apply'))
    const last = posts().at(-1)!
    expect(new Headers((last[1] as RequestInit).headers).get('If-Match')).toBe('"e402b"')
    expect(String((last[1] as RequestInit).body)).toContain('"subjectVersion":"8"')
  })

  it('Deny is disabled until every selected item has a note; copy-to-all fills the rest and each stays editable', async () => {
    hub(BULK)
    await mount(<EscalationsRoute />)
    await selectRow('ENC-ESC-401')
    await selectRow('ENC-ESC-403')
    await click(button('Deny (2)'))
    expect(button('Deny each')?.disabled).toBe(true)
    await setText('Guidance note for ENC-ESC-401', 'wrong target, file against ENC-TSK-52')
    expect(button('Deny each')?.disabled).toBe(true)
    const copy = [...document.body.querySelectorAll('[data-testid="bulk-item"]')].find((el) => el.getAttribute('data-key') === 'enceladus/ENC-ESC-401')!
    await click([...copy.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Copy this note to all'))
    expect((document.body.querySelector('textarea[aria-label="Guidance note for ENC-ESC-403"]') as HTMLTextAreaElement).value).toBe('wrong target, file against ENC-TSK-52')
    await setText('Guidance note for ENC-ESC-403', 'not now, wait for the deploy')
    expect(button('Deny each')?.disabled).toBe(false)
    await click(button('Deny each'))
    expect(postIds()).toEqual(['ENC-ESC-401/deny', 'ENC-ESC-403/deny'])
    expect(String((posts()[0][1] as RequestInit).body)).toContain('wrong target, file against ENC-TSK-52')
    expect(String((posts()[1][1] as RequestInit).body)).toContain('not now, wait for the deploy')
    expect(String((posts()[0][1] as RequestInit).body)).not.toContain('callHash')
    expect(results()).toContain('Denied ENC-ESC-401')
  })

  it('a candidate card cannot be selected, and the toolbar says why', async () => {
    const CAND = mk('ENC-ESC-404', { subject: { record_id: 'ENC-TSK-53', project: 'enceladus', version: '1' }, etag: '"e404"', createdAt: iso(NOW - 600_000), expiresAt: iso(NOW + 3600_000), candidates: [{ id: 'k1', label: 'Keep ENC-TSK-53' }, { id: 'k2', label: 'Keep ENC-TSK-54' }] })
    hub([B401, CAND])
    await mount(<EscalationsRoute />)
    await selectRow('ENC-ESC-404')
    expect(rowEl('ENC-ESC-404')?.className).not.toContain('ev2-table__row--sel')
    expect(button('Approve')?.disabled).toBe(true)
    expect(container.querySelector('[data-testid="bulk-dropped"]')?.textContent).toContain('1 row needs the single-card flow (candidates, acknowledge-only, derived, destructive or step-up)')
    await selectRow('ENC-ESC-401')
    expect(button('Approve (1)')).toBeTruthy()
  })

  it('a destructiveHint call, a DELETE call, an irreversible blast radius or requiredAuth step_up cannot be selected', async () => {
    const at = (id: string, mins: number, o: Record<string, unknown>) => mk(id, { subject: { record_id: `ENC-TSK-${mins}`, project: 'enceladus', version: '1' }, etag: `"${id}"`, createdAt: iso(NOW - mins * 60_000), expiresAt: iso(NOW + mins * 60_000), ...o })
    const cards = [
      at('ENC-ESC-501', 10, { proposedCalls: [{ ...CALL, annotations: { ...CALL.annotations, destructiveHint: true } }] }),
      at('ENC-ESC-502', 20, { proposedCalls: [{ ...CALL, method: 'DELETE' }] }),
      at('ENC-ESC-503', 30, { blastRadius: { irreversible: true, records: 1 } }),
      at('ENC-ESC-504', 40, { requiredAuth: 'step_up' }),
      at('ENC-ESC-505', 50, {}),
    ]
    hub(cards)
    await mount(<EscalationsRoute />)
    await selectAll()
    expect(button('Approve (1)')).toBeTruthy()
    expect(button('Deny (1)')).toBeTruthy()
    expect(container.querySelector('[data-testid="bulk-dropped"]')?.textContent).toContain('4 rows need the single-card flow')
    for (const id of ['ENC-ESC-501', 'ENC-ESC-502', 'ENC-ESC-503', 'ENC-ESC-504']) expect(rowEl(id)?.className).not.toContain('ev2-table__row--sel')
    expect(rowEl('ENC-ESC-505')?.className).toContain('ev2-table__row--sel')
  })

  it('expanding an item in the confirm modal shows its proposed call or its diff', async () => {
    const WITH_CALL = { ...B401, proposedCalls: [CALL] }
    const WITH_DIFF = { ...B403, diff: { before: { status: 'merged-main' }, after: { status: 'deploy-success' }, renderedAt: iso(NOW), drift: false } }
    hub([WITH_CALL, WITH_DIFF])
    await mount(<EscalationsRoute />)
    await selectAll()
    await click(button('Approve (2)'))
    expect(document.body.querySelector('[data-testid="bulk-preview"]')).toBeNull()
    const items = [...document.body.querySelectorAll('[data-testid="bulk-item"]')]
    for (const item of items) await click([...item.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Show what is applied'))
    const previews = [...document.body.querySelectorAll('[data-testid="bulk-preview"]')].map((p) => p.textContent ?? '')
    expect(previews.length).toBe(2)
    expect(previews.join(' ')).toContain('/api/v1/tracker/enceladus/task/ENC-TSK-50')
    expect(previews.join(' ')).toContain('deploy-success')
  })

  it('derived cards (a paused GitHub approval DRV-PA, a stale lock DRV-SL) are never decided in bulk: the deploy is not in Pending, the lock is counted', async () => {
    // As the hub serves them with include_derived=true: built at read time, no stored record, so decide would 404.
    const DRV_PA = base({
      id: 'DRV-PA-50954482892', item_id: 'DRV-PA-50954482892', project_id: 'enceladus', kind: 'tool_call', family: 'decision', risk: 'high', state: 'pending',
      derived: true, source: 'github_actions', title: 'Paused approval: Deploy UI (ui-v2 PWA)', etag: '"drvpa"', requiredAuth: 'interactive_human',
      subject: { record_id: 'https://github.com/NX-2021-L/enceladus/actions/runs/50954482892', project: 'enceladus', version: 'bf5440fe' },
      createdAt: iso(NOW - 900_000), expiresAt: iso(NOW + 3600_000), evidence: EV,
    })
    const DRV_SL = base({
      id: 'DRV-SL-ENC-TSK-77', item_id: 'DRV-SL-ENC-TSK-77', project_id: 'enceladus', kind: 'stale_lock', family: 'decision', risk: 'low', state: 'pending',
      derived: true, source: 'stale_checkout_monitor', title: 'Stale lock on ENC-TSK-77', etag: '"drvsl"',
      subject: { record_id: 'ENC-TSK-77', project: '', version: '' }, createdAt: iso(NOW - 60_000), expiresAt: iso(NOW + 7200_000), evidence: EV,
    })
    hub([B401, DRV_PA, DRV_SL])
    await mount(<EscalationsRoute />)
    expect(rowEl('DRV-PA-50954482892')).toBeUndefined()
    await selectAll()
    expect(button('Approve (1)')).toBeTruthy()
    expect(rowEl('DRV-SL-ENC-TSK-77')?.className).not.toContain('ev2-table__row--sel')
    expect(container.querySelector('[data-testid="bulk-dropped"]')?.textContent).toContain('1 row needs the single-card flow')
    await click(button('Approve (1)'))
    await click(button('Approve & apply each'))
    expect(postIds()).toEqual(['ENC-ESC-401/approve'])
  })

  describe('a target that is a GitHub run (ENC-TSK-U77)', () => {
    const RUN = 'https://github.com/NX-2021-L/enceladus/actions/runs/50954482892'
    const target = (record_id: string, o: Record<string, unknown> = {}) => base({
      id: 'DRV-PA-1', item_id: 'DRV-PA-1', project_id: 'enceladus', kind: 'tool_call', family: 'decision', risk: 'high', state: 'pending',
      derived: true, title: 'Paused approval', etag: '"drvpa"', requiredAuth: 'interactive_human',
      subject: { record_id, project: 'enceladus', version: 'bf5440fe' }, createdAt: iso(NOW - 900_000), expiresAt: iso(NOW + 3600_000), evidence: EV, ...o,
    })
    const runLinks = () => [...document.body.querySelectorAll<HTMLAnchorElement>('a.ev2-esc__runlink')]

    it('waiting: opens the run to approve it, in a new tab, with a copy button and without the long address', async () => {
      hub([target(RUN)])
      await mount(<EscalationsRoute />)
      await click(tab('Deploys'))
      const [link] = runLinks()
      expect(link?.textContent).toBe('Approve in GitHub')
      expect([link?.href, link?.target, link?.rel]).toEqual([RUN, '_blank', 'noopener noreferrer'])
      expect(rowEl('DRV-PA-1')?.querySelector(`[aria-label="Copy ${RUN}"]`)).toBeTruthy()
      expect(rowEl('DRV-PA-1')?.textContent).not.toContain('https://')
      await click(byText('button.ev2-esc__idlink', 'DRV-PA-1'))
      expect(runLinks().map((a) => a.textContent)).toEqual(['Approve in GitHub', 'Approve in GitHub'])
    })

    it('decided, or another kind of card: only opens the run', async () => {
      hub([target(RUN, { kind: 'escalation' })])
      await mount(<EscalationsRoute />)
      await click(tab('Deploys'))
      expect(runLinks().map((a) => a.textContent)).toEqual(['Open in GitHub'])
      act(() => root.unmount()); root = createRoot(container)
      const decided = target(RUN, { state: 'decided', decision: decision('approve') })
      authFetch.mockImplementation(async (url: unknown) => json(listBody(String(url).includes('pending') ? [] : [decided])))
      await mount(<EscalationsRoute />)
      await click(tab('Approved'))
      expect(runLinks().map((a) => a.textContent)).toEqual(['Open in GitHub'])
    })

    it.each([
      'ENC-TSK-50',
      RUN.replace('https:', 'http:'),
      RUN.replace('github.com', 'github.com.example.org'),
      RUN.replace('https://', 'https://user@'),
      `${RUN}/job/1`,
      `${RUN}?pr=1`,
      `${RUN}\n`,
      ` ${RUN}`,
      RUN.replace('/runs/', '/workflows/'),
    ])('is not made of %j', async (value) => {
      hub([target(value)])
      await mount(<EscalationsRoute />)
      await click(tab('Deploys'))
      expect(rowEl('DRV-PA-1')).toBeTruthy()
      expect(runLinks()).toEqual([])
      expect(rowEl('DRV-PA-1')?.textContent).toContain(value.trim())
    })
  })

  it('the bulk controls live on the Pending tab, not beside decided escalations', async () => {
    hub(BULK)
    await mount(<EscalationsRoute />)
    expect(container.querySelector('[data-testid="bulk-bar"]')).toBeTruthy()
    for (const name of ['Deploys', 'Approved', 'Denied', 'All']) {
      await click(tab(name))
      expect(container.querySelector('[data-testid="bulk-bar"]')).toBeNull()
      expect(container.querySelector('th.ev2-table__sel')).toBeNull()
    }
  })

  describe('several at once on Home, and deploys apart (ENC-TSK-V26)', () => {
    const deploy = (n: number) => base({
      id: `DRV-PA-${n}`, item_id: `DRV-PA-${n}`, project_id: 'enceladus', kind: 'tool_call', family: 'decision', risk: 'high', state: 'pending',
      derived: true, source: 'github_actions', title: 'Paused approval: Deploy UI', etag: '"d"', requiredAuth: 'interactive_human',
      subject: { record_id: `https://github.com/NX-2021-L/enceladus/actions/runs/${n}`, project: 'enceladus', version: 'b' },
      createdAt: iso(NOW - 900_000), expiresAt: iso(NOW + 3600_000), evidence: EV,
    })
    const tabText = (name: string) => tab(name)?.textContent?.replace(/\s/g, '')

    it('Home: select two, approve them, and only those two are sent', async () => {
      hub(BULK)
      await mount(<EscalationsCockpit compact />)
      await selectRow('ENC-ESC-401')
      await selectRow('ENC-ESC-403')
      await click(button('Approve (2)'))
      await click(button('Approve & apply each'))
      expect(postIds()).toEqual(['ENC-ESC-401/approve', 'ENC-ESC-403/approve'])
      expect(results()).toContain('Approved ENC-ESC-401')
      expect(rowEl('ENC-ESC-402')).toBeTruthy()
      expect(rowEl('ENC-ESC-401')).toBeUndefined()
    })

    it('Home: deny needs a note for each', async () => {
      hub(BULK)
      await mount(<EscalationsCockpit compact />)
      await selectRow('ENC-ESC-401')
      await selectRow('ENC-ESC-402')
      await click(button('Deny (2)'))
      expect(button('Deny each')!.disabled).toBe(true)
      await setText('Guidance note for ENC-ESC-401', 'too early')
      expect(button('Deny each')!.disabled).toBe(true)
      await setText('Guidance note for ENC-ESC-402', 'not this one')
      await click(button('Deny each'))
      expect(postIds()).toEqual(['ENC-ESC-401/deny', 'ENC-ESC-402/deny'])
    })

    it('Home shows eight at most; select all takes those eight, and the rest are one tap away', async () => {
      const ten = Array.from({ length: 10 }, (_, i) => mk(`ENC-ESC-5${i}0`, {
        subject: { record_id: `ENC-TSK-6${i}`, project: 'enceladus', version: '1' }, etag: `"x${i}"`,
        createdAt: iso(NOW - 3600_000), expiresAt: iso(NOW + (i + 1) * 3600_000),
      }))
      hub(ten)
      await mount(<EscalationsCockpit compact />)
      await selectAll()
      expect(button('Approve (8)')).toBeTruthy()
      expect(byText('a', '2 more to decide')?.getAttribute('href')).toBe('/escalations')
      await selectAll()
      expect(button('Approve')!.disabled).toBe(true)
    })

    it('Home: a waiting deploy is one line with a link to its tab, not a card', async () => {
      hub([deploy(11), deploy(12)])
      await mount(<EscalationsCockpit compact />)
      expect(container.textContent).toContain('Nothing awaiting your decision.')
      expect(rowEl('DRV-PA-11')).toBeUndefined()
      expect(container.querySelector('[data-testid="bulk-bar"]')).toBeNull()
      expect(byText('a', '2 deploys wait for your approval in GitHub')?.getAttribute('href')).toBe('/escalations?tab=deploys')
    })

    it('the page: deploys have a tab and a count of their own, and ?tab=deploys opens it', async () => {
      hub([B401, deploy(11)])
      await mount(<EscalationsRoute />)
      expect(tabText('Pending')).toBe('Pending1')
      expect(tabText('Deploys')).toBe('Deploys1')
      expect(container.textContent).toContain('1 pending')
      expect(rowEl('DRV-PA-11')).toBeUndefined()
      await click(tab('Deploys'))
      expect(rowEl('DRV-PA-11')).toBeTruthy()
      expect(rowEl('ENC-ESC-401')).toBeUndefined()
      act(() => root.unmount()); root = createRoot(container)
      window.history.replaceState(null, '', '/escalations?tab=deploys')
      try {
        await mount(<EscalationsRoute />)
        expect(rowEl('DRV-PA-11')).toBeTruthy()
      } finally { window.history.replaceState(null, '', '/') }
    })

    describe('on a phone', () => {
      let bar: HTMLElement
      const inBar = (text: string) => [...bar.querySelectorAll('button')].find((b) => b.textContent === text)
      beforeEach(() => {
        vi.stubGlobal('matchMedia', (q: string) => ({ matches: q === '(max-width: 48rem)', addEventListener: () => {}, removeEventListener: () => {} }))
        bar = document.createElement('div')
        document.body.appendChild(bar)
        usePhoneShellStore.setState({ detailSlots: { bar, panel: document.createElement('div') } })
      })
      afterEach(() => {
        vi.unstubAllGlobals()
        bar.remove()
        usePhoneShellStore.setState({ detailSlots: null, selecting: false })
      })

      it.each([['Home', true], ['the page', false]])('%s: the bubble holds Deny and Approve only while something is selected', async (_name, compact) => {
        hub(BULK)
        await mount(<EscalationsCockpit compact={compact} />)
        expect(bar.childElementCount).toBe(0)
        expect(usePhoneShellStore.getState().selecting).toBe(false)
        await selectRow('ENC-ESC-402')
        expect(usePhoneShellStore.getState().selecting).toBe(true)
        expect(bar.textContent).toContain('1 selected')
        await click(button('Select all (3)'))
        expect(bar.textContent).toContain('3 selected')
        await click(button('Select none'))
        expect(usePhoneShellStore.getState().selecting).toBe(false)
        await selectRow('ENC-ESC-401')
        await selectRow('ENC-ESC-403')
        await click(inBar('Approve'))
        await click(button('Approve & apply each'))
        expect(postIds()).toEqual(['ENC-ESC-401/approve', 'ENC-ESC-403/approve'])
        expect(usePhoneShellStore.getState().selecting).toBe(false)
        expect(bar.childElementCount).toBe(0)
      })

      it('the cross clears the selection; leaving the page gives the bubble back', async () => {
        hub(BULK)
        await mount(<EscalationsCockpit compact />)
        await selectRow('ENC-ESC-401')
        await click(bar.querySelector('[aria-label="Clear the selection"]')!)
        expect(container.querySelector('.ev2-table__row--sel')).toBeNull()
        await selectRow('ENC-ESC-401')
        act(() => root.unmount()); root = createRoot(container)
        expect(usePhoneShellStore.getState().selecting).toBe(false)
      })

      it('without a bubble the page keeps the buttons itself', async () => {
        usePhoneShellStore.setState({ detailSlots: null })
        hub(BULK)
        await mount(<EscalationsCockpit compact />)
        await selectRow('ENC-ESC-401')
        expect(button('Approve (1)')).toBeTruthy()
      })
    })
  })
})
