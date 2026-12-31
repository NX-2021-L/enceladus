/** ENC-TSK-U25-0G: the review screen against mocked responses in the shapes of DOC-55C8B13918F7 section 9. */
// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from '@tanstack/react-router'

vi.mock('../auth/useCan', () => ({ useCanExecute: () => true }))
import { ProposalReviewRoute } from './ProposalReviewRoute'
import { RequiresIoQueue, draftValid } from './RequiresIoQueue'
import { decideProposal, toProposal } from '../api/components'
import { claimLines, needsClaims, uncheckedReason } from './ownershipRules'

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const REPO = 'NX-2021-L/enceladus'
const REF = 'cprop-0123456789'
const BASE = { proposal_ref: REF, record_kind: 'proposal', proposal_status: 'pending', version: 1, project_id: 'enceladus', category: 'lambda' }
const MANIFEST = {
  ...BASE, proposal_type: 'manifest', repo: REPO, display_name: 'enceladus manifest',
  changes: [
    { action: 'create', component_id: 'comp-new', ownership_claims: [`${REPO}:tools/*`], display_name: 'Loose tools' },
    { action: 'set_claims', component_id: 'comp-old', ownership_claims: [`${REPO}:backend/**`] },
  ],
  review: {
    files_total: 100, newly_owned_count: 3, released_count: 0, unowned_after: 40, conflicts: [], warnings: [], existence: 'checked',
    newly_owned: [{ component_id: 'comp-new', count: 2, sample: [] }, { component_id: 'comp-old', count: 1, sample: [] }],
  },
}
const CONFLICTED = {
  ...BASE, display_name: 'Widget', suggested_component_id: 'comp-widget', ownership_claims: [`${REPO}:a/**`],
  requested_minimum_transition_type: 'code_only',
  review: {
    newly_owned_count: 1, existence: 'not_checked', existence_reason: 'the repository is excluded',
    conflicts: [{ claim: `${REPO}:a/**`, component_id: 'comp-widget', conflicts_with: { component_id: 'comp-holder', claim: `${REPO}:a/x.py` } }],
  },
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

let host: HTMLDivElement | undefined
let root: Root | undefined
afterEach(async () => { await act(async () => root?.unmount()); host?.remove(); vi.unstubAllGlobals() })

const settle = () => act(async () => { await new Promise((x) => setTimeout(x, 30)) })
async function mount(Comp: () => React.ReactElement | null, path: string, pattern: string) {
  const r0 = createRootRoute()
  const r = createRoute({ getParentRoute: () => r0, path: pattern, component: Comp })
  const router = createRouter({ routeTree: r0.addChildren([r]), history: createMemoryHistory({ initialEntries: [path] }) })
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  await act(async () => root!.render(<RouterProvider router={router} />))
  await settle()
}
const review = () => mount(() => <ProposalReviewRoute />, `/component-registry/proposals/${REF}`, '/component-registry/proposals/$ref')
const buttons = (label: string) => [...host!.querySelectorAll('button')].filter((b) => b.textContent === label)
const click = async (el: Element) => { await act(async () => { (el as HTMLElement).click() }); await settle() }

describe('review screen', () => {
  it('puts conflicts first, turns Approve off and says why, and says the files were not checked', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal: CONFLICTED })))
    await review()
    const text = host!.textContent!
    expect(text).toContain('comp-holder')
    expect(text).toContain(`${REPO}:a/x.py`)
    expect(text).toContain('Approve is off because')
    expect(text).toContain('not checked against the files of the repository: the repository is excluded')
    expect(text.indexOf('comp-holder')).toBeLessThan(text.indexOf('The files were not read'))
    expect(buttons('Approve')[0]!.disabled).toBe(true)
    expect(buttons('Reject')[0]!.disabled).toBe(false)
  })

  it('marks a planned claim before the decision, folded and open, and only that one (ENC-TSK-U28-0T)', async () => {
    const [create, set] = MANIFEST.changes
    const planned = `${REPO}:new/**`
    const proposal = {
      ...MANIFEST,
      changes: [{ ...create, ownership_claims: [`${REPO}:tools/*`, planned], planned_claims: [planned] }, set],
      review: { ...MANIFEST.review, planned_claims: [{ component_id: 'comp-new', claim: planned }],
        warnings: [{ code: 'CLAIM_PLANNED', message: `'${planned}' is planned: it matches no file yet` }] },
    }
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal })))
    await review()
    expect(host!.textContent).toContain('is planned: it matches no file yet')
    const [first, second] = [...host!.querySelectorAll('details')]
    expect(first!.textContent).toContain('2 claims · 1 planned')
    expect(second!.textContent).not.toContain('planned')
    await act(async () => { first!.open = true; first!.dispatchEvent(new Event('toggle')) })
    await settle()
    expect([...first!.querySelectorAll('li')].map((l) => l.textContent)).toEqual([`${REPO}:tools/*`, `${planned} Planned, no file yet`])
  })

  it('marks a planned claim of a single proposal on the review page and in the list (ENC-TSK-U28-0T)', async () => {
    const planned = `${REPO}:a/**`
    const single = { ...CONFLICTED, planned_claims: [planned], review: { newly_owned_count: 0, conflicts: [], existence: 'checked',
      planned_claims: [{ component_id: 'comp-widget', claim: planned }] } }
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal: single, proposals: [single] })))
    await review()
    expect(host!.textContent).toContain(`${planned} Planned, no file yet`)
    await act(async () => root?.unmount()); host?.remove()
    await mount(() => <RequiresIoQueue />, '/', '/')
    expect(host!.textContent).toContain('1 planned claim, no file yet')
  })

  it('shows a repository manifest as one decision, folded, with files on demand and paged', async () => {
    const f = vi.fn(async (url: string) => {
      if (!url.includes('kind=ownership')) return json({ success: true, proposal: MANIFEST })
      const second = url.includes('cursor=c1')
      return json({ success: true, files: [{ path: second ? 'tools/b.py' : 'tools/a.py', component_id: 'comp-new' }], count: 2, next_cursor: second ? null : 'c1' })
    })
    vi.stubGlobal('fetch', f)
    await review()
    expect(buttons('Approve')).toHaveLength(1)
    expect(host!.textContent).toContain('Files owned after60')
    expect(host!.textContent).toContain('Files unowned after40')
    expect(host!.textContent).toContain('Creates 1 component')
    expect(host!.textContent).toContain('Changes the claims of 1 component')
    expect(host!.textContent).not.toContain(`${REPO}:tools/*`)

    const item = host!.querySelector('details')!
    await act(async () => { item.open = true; item.dispatchEvent(new Event('toggle')) })
    expect(host!.textContent).toContain(`${REPO}:tools/*`)
    await click(buttons('Show 2 files')[0]!)
    expect(f.mock.calls.at(-1)![0]).toContain(`proposal_ref=${REF}&component_id=comp-new`)
    await click(buttons('Show more files')[0]!)
    expect(host!.textContent).toContain('tools/a.py')
    expect(host!.textContent).toContain('tools/b.py')
    expect(buttons('Show more files')).toHaveLength(0)
  })

  it('approves a manifest with an empty body and lists what was applied', async () => {
    const f = vi.fn(async (_url: string, init?: RequestInit) => (init?.method === 'POST'
      ? json({ success: true, proposal_status: 'approved', repo: REPO, components: [{ component_id: 'comp-new', action: 'create' }] })
      : json({ success: true, proposal: MANIFEST })))
    vi.stubGlobal('fetch', f)
    await review()
    await click(buttons('Approve')[0]!)
    await click(buttons('Approve')[1]!)
    const post = f.mock.calls.find((c) => c[1]?.method === 'POST')!
    expect(post[0]).toMatch(new RegExp(`${REF}/approve$`))
    expect(post[1]!.body).toBe('{}')
    expect((post[1]!.headers as Record<string, string>)['If-Match']).toBe('1')
    expect(host!.textContent).toContain('Applied to 1 component')
  })

  it('shows every message of a refusal and reads the proposal again', async () => {
    let reads = 0
    const f = vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === 'POST') return json({ success: false, error: 'first', problems: [{ message: 'claim A overlaps' }, { message: 'claim B matches no file' }] }, 409)
      reads += 1
      return json({ success: true, proposal: MANIFEST })
    })
    vi.stubGlobal('fetch', f)
    await review()
    await click(buttons('Approve')[0]!)
    await click(buttons('Approve')[1]!)
    expect([...host!.querySelectorAll('li')].map((l) => l.textContent)).toEqual(expect.arrayContaining(['claim A overlaps', 'claim B matches no file']))
    expect(reads).toBe(2)
  })

  it('renders an older proposal with no claims and asks for them before approving a code component', async () => {
    const old = { ...BASE, display_name: 'Old', suggested_component_id: 'comp-old-one', source_paths: ['a/b'] }
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal: old })))
    await review()
    expect(host!.textContent).toContain('No claims.')
    await click(buttons('Approve')[0]!)
    expect(host!.querySelector('textarea[aria-label="Claims"]')).not.toBeNull()
    expect(buttons('Approve')[1]!.disabled).toBe(true)
  })
})

describe('claims a manifest replaces (contract section 13.2)', () => {
  const A = `${REPO}:a/**`, B = `${REPO}:b/**`, C = `${REPO}:c/**`
  async function open(after: string[], claims_before?: Record<string, string[]>) {
    const proposal = {
      ...MANIFEST, changes: [{ action: 'set_claims', component_id: 'comp-old', ownership_claims: after }],
      review: { ...MANIFEST.review, ...(claims_before ? { claims_before } : {}) },
    }
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal })))
    await review()
    const item = host!.querySelector('details')!
    const folded = item.querySelector('summary')!.textContent!
    await act(async () => { item.open = true; item.dispatchEvent(new Event('toggle')) })
    return { folded, body: item.querySelector('.ev2-own__changebody')! }
  }
  const headings = (el: Element) => [...el.querySelectorAll('h3')].map((h) => h.textContent)
  const listed = (el: Element, label: string) => [...el.querySelectorAll(`ul[aria-label="${label}"] li`)].map((l) => l.textContent)

  it('shows lost, then gained, then kept, in words', async () => {
    const { body } = await open([B, C], { 'comp-old': [A, B.replace('NX-2021-L', 'nx-2021-l')] })
    expect(headings(body)).toEqual(['Loses 1 claim', 'Gains 1 claim', 'Keeps 1 claim'])
    expect(listed(body, 'Loses claims')).toEqual([A])
    expect(listed(body, 'Gains claims')).toEqual([C])
    expect(listed(body, 'Keeps claims')).toEqual([B])
  })
  it('counts lost and gained in the folded line', async () => {
    const { folded } = await open([C], { 'comp-old': [A, B] })
    expect(folded).toContain('2 claims lost · 1 gained')
    expect(folded).not.toContain('Left with no claims')
  })
  it('says in the folded line that a component is left with no claims', async () => {
    const { folded, body } = await open([], { 'comp-old': [A] })
    expect(folded).toContain('1 claim lost · 0 gained')
    expect(folded).toContain('Left with no claims')
    expect(listed(body, 'Loses claims')).toEqual([A])
  })
  it('keeps the plain list and says so when the current claims were not sent', async () => {
    const { folded, body } = await open([B])
    expect(folded).toContain('1 claim ·')
    expect(folded).not.toContain('lost')
    expect(listed(body, 'Claims')).toEqual([B])
    expect(body.textContent).toContain('The current claims were not sent')
  })
})

describe('queue', () => {
  it('does not approve a manifest from the list and links to its review', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposals: [MANIFEST] })))
    await mount(() => <RequiresIoQueue />, '/component-registry', '/component-registry')
    expect(host!.querySelector('a')!.getAttribute('href')).toBe(`/component-registry/proposals/${REF}`)
    await click(host!.querySelector('td.ev2-table__sel span')!)
    expect(host!.textContent).toContain('approved on its own review page')
    expect(buttons('Approve (1)')[0]!.disabled).toBe(true)
    expect(buttons('Reject (1)')[0]!.disabled).toBe(false)
  })
})

describe('required checks (ENC-TSK-U84)', () => {
  const CHECK = `${REPO}:.github/workflows/ci.yml`
  const single = (r: object) => ({ ...BASE, display_name: 'Widget', ownership_claims: [`${REPO}:a/**`], requested_minimum_transition_type: 'code_only', ...r })
  async function show(proposal: object) {
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal })))
    await review()
  }
  const listed = () => [...host!.querySelectorAll('ul[aria-label="Required checks"] li')].map((l) => l.textContent)

  it('lists the checks a proposal names', async () => {
    await show(single({ required_checks: [CHECK] }))
    expect(listed()).toEqual([CHECK])
  })
  it('says when a proposal names none', async () => {
    await show(single({}))
    expect(listed()).toEqual([])
    expect(host!.textContent).toContain('No required checks.')
  })
  it('shows them on a component a manifest creates', async () => {
    await show({ ...MANIFEST, changes: [{ ...MANIFEST.changes[0], required_checks: [CHECK] }] })
    const item = host!.querySelector('details')!
    await act(async () => { item.open = true; item.dispatchEvent(new Event('toggle')) })
    expect(listed()).toEqual([CHECK])
  })
  it('shows them in the queue row', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposals: [single({ required_checks: [CHECK] })] })))
    await mount(() => <RequiresIoQueue />, '/component-registry', '/component-registry')
    const group = (l: string) => [...host!.querySelectorAll(`[role="group"][aria-label="${l}"] .ev2-queue__path`)].map((e) => e.textContent)
    expect(group('Claims')).toEqual([`${REPO}:a/**`])
    expect(group('Required checks')).toEqual([CHECK])
  })
  it('puts each workflow on its own line, with no comma, breakable only after / or :', async () => {
    const second = `${REPO}:.github/workflows/secrets-guardrail.yml`
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposals: [single({ required_checks: [CHECK, second] })] })))
    await mount(() => <RequiresIoQueue />, '/component-registry', '/component-registry')
    const lines = [...host!.querySelectorAll('[aria-label="Required checks"] .ev2-queue__path')]
    expect(lines.map((e) => e.textContent)).toEqual([CHECK, second])
    const parts = [...lines[1]!.querySelectorAll('span')].map((e) => e.textContent!)
    expect(parts.at(-1)).toBe('secrets-guardrail.yml')
    expect(parts.slice(0, -1).every((x) => /[/:]$/.test(x))).toBe(true)
  })
  it('renders no pill for an empty category', async () => {
    await show(single({ category: '' }))
    expect([...host!.querySelectorAll('.enc-tag')].filter((e) => !e.textContent)).toEqual([])
  })
  it('renders no pill for an empty category in the queue row', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposals: [single({ category: '' })] })))
    await mount(() => <RequiresIoQueue />, '/component-registry', '/component-registry')
    expect([...host!.querySelectorAll('.enc-tag')].filter((e) => !e.textContent)).toEqual([])
  })
})

describe('rules', () => {
  it('reads claims, the class rule and the unchecked state', () => {
    expect(claimLines(' a/b:x y \n\n a/b:z ')).toEqual(['a/b:x y', 'a/b:z'])
    const p = toProposal({ ...BASE, display_name: 'x' })
    expect([needsClaims(p, 'code'), needsClaims(p, 'documentation'), needsClaims(p, 'external_deploy')]).toEqual([true, false, false])
    expect(needsClaims(toProposal(MANIFEST), 'code')).toBe(false)
    expect(draftValid('approve', { id: 'comp-a', floor: 'code', reason: '' }, p)).toBe(false)
    expect(draftValid('approve', { id: 'comp-a', floor: 'code', reason: '', claims: 'a/b:c' }, p)).toBe(true)
    expect(uncheckedReason({ existence: { status: 'not_checked', reason: 'r' } })).toBe('r')
    expect(uncheckedReason({ existence: 'checked' })).toBeNull()
  })
  it('sends typed claims with a single approval', async () => {
    const f = vi.fn(async () => json({ approved_component_id: 'comp-a' }))
    vi.stubGlobal('fetch', f)
    await decideProposal(toProposal({ ...BASE, display_name: 'x' }), 'approve', { verdict: 'approve', component_id: 'comp-a', required_transition_type: 'code', ownership_claims: ['a/b:c'] })
    expect(JSON.parse((f.mock.calls[0] as unknown as [string, RequestInit])[1].body as string).ownership_claims).toEqual(['a/b:c'])
  })
})

describe('a repository that is never read', () => {
  const NOT_KNOWN = 'The files were not read, so the number of files is not known.'
  const PARTIAL = 'The file counts cover only the repositories that were read.'
  const unread = {
    commit: null, commits: {}, existence: 'not_checked', existence_reason: 'excluded by rule', conflicts: [], warnings: [],
    files_total: 0, newly_owned_count: 0, newly_owned: [], released_count: 0, unowned_after: 0,
  }
  const serve = (proposal: unknown) => vi.stubGlobal('fetch', vi.fn(async () => json({ success: true, proposal })))
  const single = (r: object) => ({ ...BASE, display_name: 'Widget', ownership_claims: [`${REPO}:a/**`], review: r })
  const noCounts = () => {
    const text = host!.textContent!
    for (const label of ['Files owned after', 'Files unowned after', 'Newly owned files', 'Released files', 'newly owned file']) expect(text).not.toContain(label)
    expect([...host!.querySelectorAll('button')].some((b) => /^Show \d/.test(b.textContent!))).toBe(false)
    expect(text.split(NOT_KNOWN)).toHaveLength(2)
  }

  it('shows no file count on a single proposal', async () => {
    serve(single(unread))
    await review()
    noCounts()
    expect(host!.textContent).toContain(`${REPO}:a/**`)
  })

  it('shows no file count on a manifest and still shows what its claims lose and gain', async () => {
    serve({ ...MANIFEST, review: { ...unread, claims_before: { 'comp-old': [`${REPO}:old/**`] } } })
    await review()
    for (const item of host!.querySelectorAll('details')) await act(async () => { item.open = true; item.dispatchEvent(new Event('toggle')) })
    noCounts()
    expect(host!.textContent).toContain('1 claim lost · 1 gained')
    expect(host!.textContent).toContain('Loses 1 claim')
    expect(host!.textContent).toContain('Gains 1 claim')
  })

  it('keeps the counts when another repository was read, and says what they cover', async () => {
    serve(single({ ...unread, commits: { [REPO]: 'abc123' }, files_total: 9, newly_owned_count: 4, released_count: 1 }))
    await review()
    expect(host!.textContent).toContain(PARTIAL)
    expect(host!.textContent).not.toContain(NOT_KNOWN)
    expect(host!.textContent).toContain('Newly owned files4')
    expect(host!.textContent).toContain('Released files1')
    expect(buttons('Show 4 files')).toHaveLength(1)
  })
})
