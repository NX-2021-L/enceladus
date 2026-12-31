import { act, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { GateCard } from '@io-kit/gates'

/** ENC-TSK-U94: the phone pages of a record, an escalation and the Plans list, against the boards E5, E6 and E8. */
vi.mock('@tanstack/react-query', () => ({
  useQuery: () => ({ data: [] }),
  useMutation: () => ({ mutate: vi.fn(), isPending: false }),
  useQueryClient: () => ({ invalidateQueries: vi.fn() }),
}))
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, className, to }: { children: ReactNode; className?: string; to: string }) => <a href={to} className={className}>{children}</a>,
  useNavigate: () => vi.fn(),
}))
vi.mock('../api/projectRegistry', () => ({ projectRegistryQueryOptions: {}, inferRecordNavigation: () => null, resolveProjectFromRecordId: () => null }))
vi.mock('../hooks/useRecordMutation', () => ({ useRecordMutation: () => ({ mutate: vi.fn(), isPending: false }) }))
vi.mock('../search/corpusSource', () => ({ getEnceladusCorpusStore: () => ({ rows: () => [] }) }))

import { TaskPrimitive } from '../primitives/TaskPrimitive'
import { PlansList } from '../plans/PlansList'
import { PhoneEscalation } from './PhoneEscalation'
import { toEscalationRows } from './escalationRows'
import { askedOf, effectsOf, requestLines } from './escalationPlain'
import { entryTime, phoneTime, shortAge } from '../utils/phoneTime'

const NOW = new Date(2026, 11, 24, 12, 0).getTime()
const at = (h: number, m: number, day = 24) => new Date(2026, 11, day, h, m).toISOString()
const original = window.matchMedia
let phone = true
let container: HTMLDivElement
let root: Root
const show = (node: ReactNode) => act(() => root.render(node))
const headings = () => [...container.querySelectorAll('h2')].map((h) => h.textContent)
const press = (text: string) => act(() => [...container.querySelectorAll('button')].find((b) => b.textContent?.startsWith(text))!.click())

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  phone = true
  window.matchMedia = ((query: string) => ({
    matches: query.includes('max-width') === phone, media: query, addEventListener: () => {}, removeEventListener: () => {},
  })) as unknown as typeof window.matchMedia
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
})
afterEach(() => {
  act(() => root.unmount())
  container.remove()
  window.matchMedia = original
})

const TASK = {
  task_id: 'ENC-TSK-1', project_id: 'sample', title: 'Read the buoy once an hour', description: 'The buoy changes slowly.', status: 'in-progress',
  priority: 'P1', assigned_to: null, components: ['comp-buoy'], transition_type: 'github_pr_deploy', checked_out_by: 'ENC-SES-0K2',
  checkout_state: 'checked_out', active_agent_session: true, active_agent_session_id: 'ENC-SES-0K2', parent: 'ENC-PLN-14',
  updated_at: at(9, 14), created_at: at(8, 0), checklist_total: 0, checklist_done: 0,
  related_task_ids: ['ENC-TSK-2'], related_issue_ids: [], related_feature_ids: [],
  acceptance_criteria: [
    { description: 'One reading an hour', evidence: 'Seen on the chart', evidence_acceptance: true },
    { description: 'A missed reading is filled', evidence: '', evidence_acceptance: false },
  ],
  history: Array.from({ length: 7 }, (_, i) => ({ timestamp: at(9, i), status: 'open', description: `Entry ${i}` })),
} as never

describe('board E5: a record', () => {
  it('reads in one column in the order drawn, with nothing of the old card and tabs', () => {
    show(<TaskPrimitive record={TASK} />)
    expect(container.querySelector('.ev2-pp__idline')!.textContent).toContain('TaskENC-TSK-1')
    expect(container.querySelector('h1')!.textContent).toBe('Read the buoy once an hour')
    expect(headings()).toEqual(['Description', 'Acceptance criteria', 'Worklog', 'Linked records', 'Details', 'Edit metadata'])
    expect([...container.querySelectorAll('dt')].map((d) => d.textContent)).toEqual(['Project', 'Updated', 'Checked out by', 'Part of'])
    expect(container.querySelector('[role="tab"], .ev2-rdh__head')).toBeNull()
    expect(container.querySelector('.ev2-pp__pills')!.textContent).toContain('Checked out')
    expect(container.querySelector('.ev2-pp__pills')!.textContent).not.toContain('Active')
    // every id keeps its copy button (ENC-FTR-151)
    for (const id of ['ENC-TSK-1', 'ENC-SES-0K2', 'ENC-PLN-14']) expect(container.querySelector(`[aria-label*="${id}"]`), id).toBeTruthy()
  })

  it('opens what the board leaves out on a tap, and the whole worklog on request', () => {
    show(<TaskPrimitive record={TASK} />)
    expect(container.textContent).not.toContain('ENC-TSK-2')
    press('Linked records')
    expect(container.textContent).toContain('ENC-TSK-2')
    expect(container.textContent).not.toContain('comp-buoy')
    press('Details')
    expect(container.textContent).toContain('comp-buoy')
    expect(container.textContent).toContain('github_pr_deploy')
    expect(container.querySelectorAll('.ev2-pp__log > li')).toHaveLength(5)
    expect(container.querySelector('.ev2-pp__log > li')!.textContent).toContain('Entry 6')
    press('Show all 7')
    expect(container.querySelectorAll('.ev2-pp__log > li')).toHaveLength(7)
  })

  it('names a worklog entry only by a status it carries', () => {
    const entry = (status: string) => ({ timestamp: at(8, 0), status, description: `Said by ${status}` })
    show(<TaskPrimitive record={{ ...TASK, history: [entry('worklog'), entry('in-progress')] } as never} />)
    const tops = [...container.querySelectorAll('.ev2-pp__logtop')].map((e) => e.textContent!.toLowerCase())
    expect(tops[0]).toContain('in progress')
    expect(tops[1]).not.toContain('worklog')
  })

  it('shows no empty Description heading when the task has none', () => {
    show(<TaskPrimitive record={{ ...TASK, description: ' ' }} />)
    expect(headings()).not.toContain('Description')
    expect(headings()).toContain('Acceptance criteria')
  })

  it('keeps the card and its tabs on wide screens', () => {
    phone = false
    show(<TaskPrimitive record={TASK} />)
    expect(container.querySelector('.ev2-pp')).toBeNull()
    expect(container.querySelector('.ev2-rdh__head')!.textContent).toContain('comp-buoy')
    expect(container.querySelector('.ev2-rdh__body')!.textContent).toContain('Unassigned')
    expect(container.textContent).toContain('Checked Out')
  })
})

const card = (o: Record<string, unknown>) => ({
  id: 'ENC-ESC-26', project_id: 'harbor', kind: 'escalation', family: 'decision', risk: 'high', state: 'pending', title: 'Turn off the old timetable',
  subject: { record_id: 'ENC-ISS-118', version: '1' }, evidence: [], requestedBy: 'ENC-SES-0K2', etag: 'e', onExpire: 'deny',
  createdAt: at(8, 0), expiresAt: at(9, 0, 25), justification: 'Two timetables disagree.', ...o,
}) as unknown as GateCard

describe('board E6: an escalation', () => {
  it('shows what is asked, what will happen, the reason and four facts; the exact request opens on a tap', () => {
    const [row] = toEscalationRows([card({ mutation_type: 'direct_state_override', payload: { target_status: 'closed' } })], NOW)
    show(<PhoneEscalation row={row!} candidateId={undefined} onCandidate={() => {}} disabled={false}><p>full data</p></PhoneEscalation>)
    expect(container.querySelector('h1')!.textContent).toBe('Turn off the old timetable')
    expect(container.querySelector('.ev2-pp__pills')!.textContent).toMatch(/pending/i)
    expect(headings()).toEqual(['What is asked', 'What will happen', 'Reason', 'Exact request'])
    expect([...container.querySelectorAll('dt')].map((d) => d.textContent)).toEqual(['Asked by', 'About', 'Project', 'Runs out'])
    expect(container.textContent).not.toContain('full data')
    press('Exact request')
    expect(container.textContent).toContain('full data')
    expect(container.textContent).toContain('"target_status": "closed"')
  })

  it('says it in plain sentences read from the card, and never hides that there is more or that it is final', () => {
    expect(askedOf(card({ mutation_type: 'direct_state_override', payload: { target_status: 'closed' } }))).toBe('Set ENC-ISS-118 to closed.')
    expect(askedOf(card({ mutation_type: 'some_new_kind' }))).toBe('Apply some new kind to ENC-ISS-118.')
    expect(askedOf(card({ why: { summary: 'Switch it off.' } }))).toBe('Switch it off.')
    expect(askedOf(card({ kind: 'tool_call', subject: { record_id: 'https://github.com/a/b/actions/runs/1', version: '' } }))).toBe('Let a run that waits at GitHub continue.')
    const lines = effectsOf(card({
      payload: { repo: 'a/b', nested: { x: 1 } }, blastRadius: { records: 1, stacks: [], irreversible: true },
    }), NOW)
    expect(lines).toEqual([
      'The repo is set to a/b.', 'More is listed in the exact request below.', '1 record changes.', 'This cannot be undone.', 'Without an answer it is denied tomorrow at 9:00.',
    ])
    const does = (mutation_type: string, payload: Record<string, unknown>) =>
      effectsOf(card({ mutation_type, payload, blastRadius: undefined, expiresAt: undefined }), NOW)
    expect(does('direct_state_override', { target_status: 'merged-main', field_values: { priority: 'P1' }, reason_code: 'x1' })).toEqual([
      'ENC-ISS-118 is set to merged main, without the usual steps and proofs before it.', 'Its priority is set to P1.', 'The reason code is set to x1.',
    ])
    expect(does('direct_state_override', { target_status: 'closed', field_values: { components: ['a'] } })).toContain('More is listed in the exact request below.')
    expect(does('deploy_arc_change', { new_deploy_arc_type: 'no_code' })).toEqual(['From then on ENC-ISS-118 is closed by the rules of no_code.'])
    expect(does('deploy_arc_change', { new_deploy_arc_type: 'no_code', current_deploy_arc_type: 'code_only' })).toEqual([
      'From then on ENC-ISS-118 is closed by the rules of no_code, no longer by those of code_only.',
    ])
    expect(does('delivery_lease', { repo: 'a/b', session_id: 'ENC-SES-1AB' })).toEqual([
      'ENC-SES-1AB may deliver to a/b for at most 7 days from your approval. It ends sooner when the session ends or stands idle.',
      'It may not merge without asking you.',
    ])
    expect(does('delivery_lease', { repo: 'a/b', session_id: 'ENC-SES-1AB', ttl_days: 1, merge_when_green: true })).toEqual([
      'ENC-SES-1AB may deliver to a/b for at most 1 day from your approval. It ends sooner when the session ends or stands idle.',
      'It may merge when all checks pass, without asking you each time. Never into production.',
    ])
    expect(does('repo_add', { repo: 'a/b' })).toEqual([
      'The private repository a/b is created if it does not exist. One that exists is registered as it is.',
      'The request says it is not tied to other people: agents may read all its code, also what is already there, and open and update pull requests.',
      'Merges there happen only on your word.', 'A new repository starts without branch rules or a deploy gate.',
    ])
    expect(does('repo_add', { repo: 'a/b', private: false, tied_to_other_people: true, description: 'Tide tables' })).toEqual([
      'The public repository a/b is created if it does not exist. One that exists is registered as it is.',
      'Anyone on the internet can read it.',
      'The request says it is tied to other people: agents may open and update pull requests there, but not read its code.',
      'Merges there happen only on your word.', 'A new repository starts without branch rules or a deploy gate.', 'A new one is described as: Tide tables',
    ])
    expect(does('repo_add', { repo: 'a/b', grant_write: true })).toEqual([
      'Agents may open and update pull requests in a/b. It is already registered on this project.',
      'Nothing changes on GitHub, and nothing else about the repository changes here.',
      'Merges there happen only on your word.',
    ])
  })

  it('says what the hub reads now, when it knows it', () => {
    const lines = (mutation_type: string, payload: Record<string, unknown>, before: Record<string, unknown>) =>
      requestLines(card({ mutation_type, payload, diff: { before, after: {}, renderedAt: at(8, 0), drift: false } })).lines
    expect(lines('deploy_arc_change', { new_deploy_arc_type: 'no_code', current_deploy_arc_type: 'code_only' }, { transition_type: 'web_deploy' })).toEqual([
      'From then on ENC-ISS-118 is closed by the rules of no_code, no longer by those of web_deploy.', 'The request names code_only as its rules today.',
    ])
    expect(lines('delivery_lease', { repo: 'a/b', session_id: 'ENC-SES-1AB' }, { delivery_lease: { session_id: 'ENC-SES-0ZZ' } })).toContain('ENC-SES-0ZZ was given this last. A yes ends that.')
    const held = (deadline: string) => lines('delivery_lease', { repo: 'a/b', session_id: 'ENC-SES-1AB' }, { delivery_lease: { session_id: 'ENC-SES-0ZZ', deadline } })
    expect(held('2999-01-01T00:00:00Z')).toHaveLength(3)
    expect(held('2020-01-01T00:00:00Z')).toHaveLength(2)
    expect(lines('delivery_lease', { repo: 'a/b', session_id: 'ENC-SES-1AB' }, { delivery_lease: null })).toHaveLength(2)
  })

  // A yes is given on these sentences: a field they claim to say must change them when it changes.
  it.each([
    ['direct_state_override', { target_status: 'closed', field_values: { priority: 'P1' } }, { target_status: 'open', field_values: { priority: 'P2' } }],
    ['deploy_arc_change', { new_deploy_arc_type: 'no_code', current_deploy_arc_type: 'code_only' }, { new_deploy_arc_type: 'web_deploy', current_deploy_arc_type: 'lambda_deploy' }],
    ['delivery_lease', { repo: 'a/b', session_id: 'ENC-SES-1AB', ttl_days: 3, merge_when_green: false }, { repo: 'a/c', session_id: 'ENC-SES-2AB', ttl_days: 4, merge_when_green: true }],
    ['repo_add', { repo: 'a/b', private: true, tied_to_other_people: false, description: 'x1' }, { repo: 'a/c', private: false, tied_to_other_people: true, description: 'x2' }],
    ['repo_add', { repo: 'a/b', grant_write: true }, { repo: 'a/c', grant_write: false }],
  ] as [string, Record<string, unknown>, Record<string, unknown>][])('%s: every field counted as said is in a sentence', (mutation_type, payload, other) => {
    const said = (p: Record<string, unknown>) => requestLines(card({ mutation_type, payload: p }))
    const { lines, known } = said(payload)
    expect([...known].sort()).toEqual(Object.keys(payload).sort())
    for (const field of known) expect(said({ ...payload, [field]: other[field] }).lines, field).not.toEqual(lines)
  })
})

describe('board E8: Plans', () => {
  it('is one row per plan with how many of its tasks are closed, and links to the plan', () => {
    const corpus = [
      { item_id: 'ENC-PLN-14', record_type: 'plan', project_id: 'sample', title: 'One source', status: 'incomplete', objectives_set: ['ENC-TSK-1', 'ENC-TSK-2'], created_at: at(1, 0), updated_at: at(11, 19) },
      { item_id: 'ENC-TSK-1', record_type: 'task', project_id: 'sample', title: 'A', status: 'closed' },
      { item_id: 'ENC-TSK-2', record_type: 'task', project_id: 'sample', title: 'B', status: 'open' },
    ]
    show(<PlansList corpus={corpus as never} now={NOW} loading={false} error={null} project="" onProjectChange={() => {}} />)
    const row = container.querySelector('a.ev2-pls__row')!
    expect(row.getAttribute('href')).toBe('/sample/plan/ENC-PLN-14')
    expect(row.textContent).toContain('1 of 2')
    expect(row.querySelector('.ev2-rc__feed-time')!.textContent).toBe('41m')
    expect(row.querySelector('[role="progressbar"]')!.getAttribute('aria-label')).toBe('1 of 2 tasks closed')
    expect(container.querySelector('.pl-legend')).toBeNull()
  })

  it('ENC-TSK-V19: a superseded task counts as finished, and the name of the bar says so', () => {
    const corpus = [
      { item_id: 'ENC-PLN-14', record_type: 'plan', project_id: 'sample', title: 'A sample plan', status: 'complete', objectives_set: ['ENC-TSK-1', 'ENC-TSK-2'], created_at: at(9, 0) },
      { item_id: 'ENC-TSK-1', record_type: 'task', project_id: 'sample', title: 'A', status: 'closed' },
      { item_id: 'ENC-TSK-2', record_type: 'task', project_id: 'sample', title: 'B', status: 'superseded' },
    ]
    show(<PlansList corpus={corpus as never} now={NOW} loading={false} error={null} project="" onProjectChange={() => {}} />)
    const bar = container.querySelector('[role="progressbar"]')!
    expect([bar.getAttribute('aria-label'), bar.getAttribute('aria-valuenow'), (bar.firstElementChild as HTMLElement).style.width]).toEqual(['2 of 2 tasks finished, 1 superseded', '2', '100%'])
    expect(container.querySelector('.ev2-pls__count')!.textContent).toBe('2 of 2')
  })

  it('stands newest first by the age it shows', () => {
    const plan = (n: number, created_at: string, updated_at?: string) => ({ item_id: `ENC-PLN-${n}`, record_type: 'plan', project_id: 'sample', title: `Plan ${n}`, status: 'started', objectives_set: [], created_at, updated_at })
    const corpus = [plan(1, at(1, 0), at(11, 19)), plan(2, at(3, 0), at(4, 0)), plan(3, at(9, 0))]
    show(<PlansList corpus={corpus as never} now={NOW} loading={false} error={null} project="" onProjectChange={() => {}} />)
    expect([...container.querySelectorAll('.ev2-rc__feed-title')].map((e) => e.textContent)).toEqual(['Plan 1', 'Plan 3', 'Plan 2'])
  })
})

it('phone times are short and in words for the days around today', () => {
  expect([phoneTime(at(9, 14), NOW), phoneTime(at(9, 0, 25), NOW), phoneTime(at(7, 5, 23), NOW), phoneTime(at(7, 5, 20), NOW)]).toEqual(['Today, 9:14', 'Tomorrow, 9:00', 'Yesterday, 7:05', 'Dec 20, 7:05'])
  expect([phoneTime(null), phoneTime('x'), entryTime(at(9, 14), NOW)]).toEqual(['', '', '9:14'])
  expect([shortAge(at(11, 19), NOW), shortAge(at(7, 0), NOW), shortAge(at(7, 0, 20), NOW)]).toEqual(['41m', '5h', '4d'])
})
