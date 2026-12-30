/** ENC-TSK-U28-0G: the scope check card against responses in the shapes of component_ownership_api.py. */
// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

const gate = vi.hoisted(() => ({ can: true }))
vi.mock('../auth/useCan', () => ({ useCanExecute: () => gate.can }))
import { ScopeCheckCard } from './ScopeCheckCard'
import { filesProblem, modeText, sameFiles, savedText, trimFiles } from './scopeCheck'
import type { ScopeSettings } from '../api/components'

;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const LOCK = { path: 'pnpm-lock.yaml', rule: 'Every dependency change rewrites it' }
const row = (o: Partial<ScopeSettings>): ScopeSettings => ({
  repo: 'acme/app', mode: 'observe', stage: 'A', version: 0, companions: [], companions_version: 0, ...o,
})
const STORED = [row({ repo: '*' }), row({}), row({ repo: 'acme/kit', mode: 'enforce', stage: 'B', version: 3, companions: [LOCK], companions_version: 2 })]
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

let host: HTMLDivElement
let root: Root
let qc: QueryClient
/** Reads answer with `stored`; a write answers with what `onWrite` returns. */
let stored: ScopeSettings[]
let onWrite: (url: string, body: Record<string, unknown>) => Response
const f = vi.fn(async (url: string, init?: RequestInit) =>
  init?.method === 'PATCH' ? onWrite(url, JSON.parse(String(init.body))) : json({ success: true, repos: stored, count: stored.length }))

beforeEach(() => {
  gate.can = true
  stored = STORED
  onWrite = () => json({ error: 'unexpected write' }, 500)
  f.mockClear()
  vi.stubGlobal('fetch', f)
})
afterEach(async () => { await act(async () => root?.unmount()); host?.remove(); vi.unstubAllGlobals() })

const settle = () => act(async () => { await new Promise((x) => setTimeout(x, 25)) })
async function mount(openCard = true) {
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  qc = new QueryClient()
  await act(async () => root.render(<QueryClientProvider client={qc}><ScopeCheckCard /></QueryClientProvider>))
  if (openCard) await toggle()
}
async function toggle() {
  const d = host.querySelector('details')!
  await act(async () => { d.open = true; d.dispatchEvent(new Event('toggle')) })
  await settle()
}
const byName = (name: string) => [...host.querySelectorAll('button')].find((b) => (b.getAttribute('aria-label') ?? b.textContent) === name)
const click = async (name: string) => { const b = byName(name); if (!b) throw new Error(`no button ${name}`); await act(async () => b.click()); await settle() }
const choose = async (value: string) => { await act(async () => { host.querySelector<HTMLInputElement>(`input[type=radio][value=${value}]`)!.click() }) }
async function type(label: string, value: string) {
  const el = host.querySelector<HTMLInputElement>(`input[aria-label="${label}"]`)!
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
  })
}
const writes = () => f.mock.calls.filter((c) => c[1]?.method === 'PATCH')
const rowText = (repo: string) => [...host.querySelectorAll('li.ev2-scope__row')].find((li) => li.textContent!.includes(repo))?.textContent
const dialog = () => host.querySelector('[role=dialog]')

describe('reading', () => {
  it('reads nothing until it is opened, then shows every repository from one read', async () => {
    await mount(false)
    expect(f).not.toHaveBeenCalled()
    await toggle()
    expect(f).toHaveBeenCalledTimes(1)
    expect(f.mock.calls[0]![0]).toMatch(/\/coordination\/components\?kind=scope$/)
    expect(rowText('Components named on a task')).toContain('Logs only, in every project')
    expect(rowText('acme/app')).toContain('Logs only, stage A, 0 shared files')
    expect(rowText('acme/kit')).toContain('Refuses, stage B, 1 shared file')
  })

  it.each([
    ['a failed read', () => json({ success: false, error: 'Failed to read the scope settings: boom' }, 500), 'Request failed (500)'],
    ['a server without the read', () => json({ success: true, components: [], count: 0 }), 'does not offer the scope check settings yet'],
  ])('shows an error and no mode for %s', async (_name, answer, text) => {
    vi.stubGlobal('fetch', vi.fn(async () => answer()))
    await mount()
    expect(host.textContent).toContain('Could not load the settings')
    expect(host.textContent).toContain(text)
    expect(host.querySelectorAll('li.ev2-scope__row')).toHaveLength(0)
    expect(host.textContent).not.toContain('Logs only')
  })

  it('takes the list away when a later read fails', async () => {
    await mount()
    vi.stubGlobal('fetch', vi.fn(async () => json({}, 500)))
    await act(async () => { await qc.invalidateQueries() })
    await settle()
    expect(host.querySelectorAll('li.ev2-scope__row')).toHaveLength(0)
    expect(host.textContent).toContain('What is stored now is not known')
  })

  it('is read only without the permission', async () => {
    gate.can = false
    await mount()
    expect(rowText('acme/kit')).toContain('Refuses')
    expect(host.querySelectorAll('button')).toHaveLength(0)
    expect(host.textContent).toContain('needs execute permission')
  })
})

describe('the mode', () => {
  it('says what will be refused, then sends one write with the version it read', async () => {
    onWrite = (_u, b) => { stored = [row({ mode: 'enforce', version: 1 })]; return json({ success: true, ...b, version: 1 }) }
    await mount()
    await click('Change acme/app')
    expect(byName('Save')!.disabled).toBe(true)
    expect(dialog()!.textContent).not.toContain('can be stopped')
    await choose('enforce')
    expect(dialog()!.textContent).toContain('refused when it changes a file of another component.')
    expect(dialog()!.textContent).toContain('No shared files are set.')
    // Said before the stage choice, so it is seen on a phone without scrolling.
    expect(dialog()!.textContent!.indexOf('No shared files are set.')).toBeLessThan(dialog()!.textContent!.indexOf('Files without an owner'))
    await choose('B')
    expect(dialog()!.textContent).toContain('or a file without an owner')
    await choose('A')
    await click('Start refusing')
    expect(writes()).toHaveLength(1)
    const [url, init] = writes()[0]!
    expect(url).toMatch(/\/coordination\/components\/scope-mode$/)
    expect((init!.headers as Record<string, string>)['If-Match']).toBe('0')
    expect(JSON.parse(String(init!.body))).toEqual({ repo: 'acme/app', mode: 'enforce', stage: 'A' })
    expect(dialog()).toBeNull()
    expect(rowText('acme/app')).toContain('Saved. acme/app: refuses, stage A.')
    expect(rowText('acme/app')).toContain('Refuses')
  })

  it('goes back to logging without a warning', async () => {
    onWrite = (_u, b) => json({ success: true, ...b, version: 4 })
    await mount()
    await click('Change acme/kit')
    await choose('observe')
    expect(dialog()!.querySelectorAll('[role=status]')).toHaveLength(0)
    await click('Log only')
    expect((writes()[0]![1]!.headers as Record<string, string>)['If-Match']).toBe('3')
    expect(JSON.parse(String(writes()[0]![1]!.body))).toEqual({ repo: 'acme/kit', mode: 'observe', stage: 'B' })
  })

  it('does not write over a change made meanwhile and shows what is stored now', async () => {
    onWrite = () => { stored = [row({ mode: 'off', version: 5 })]; return json({ success: false, error: 'The scope mode changed', version: 5 }, 412) }
    await mount()
    await click('Change acme/app')
    await choose('enforce')
    await click('Start refusing')
    expect(writes()).toHaveLength(1)
    expect(rowText('acme/app')).toContain('Not saved. acme/app was changed after you opened it.')
    expect(rowText('acme/app')).toContain('Off')
  })

  it('keeps the version of the moment the dialog was opened', async () => {
    onWrite = () => json({ error: 'changed' }, 412)
    await mount()
    await click('Change acme/app')
    stored = [row({ mode: 'off', version: 9 })]
    await act(async () => { await qc.invalidateQueries() })
    await settle()
    await choose('enforce')
    await click('Start refusing')
    expect((writes()[0]![1]!.headers as Record<string, string>)['If-Match']).toBe('0')
  })

  it('keeps the dialog open and says why when the server refuses', async () => {
    onWrite = () => json({ success: false, error: 'Only io may decide' }, 403)
    await mount()
    await click('Change acme/app')
    await choose('off')
    await click('Turn off')
    expect(dialog()!.textContent).toContain('Only io may decide')
    expect(host.querySelector<HTMLInputElement>('input[value=off]')!.checked).toBe(true)
  })

  it('has no stage and no shared files for the row without a repository', async () => {
    await mount()
    expect(byName('Shared files of *')).toBeUndefined()
    await click('Change Components named on a task')
    expect(host.querySelectorAll('input[name=scope-stage]')).toHaveLength(0)
    await choose('enforce')
    expect(dialog()!.textContent).toContain('a component that is not registered')
    expect(dialog()!.textContent).not.toContain('frees the tasks')
    expect(dialog()!.textContent).not.toContain('No shared files are set.')
  })
})

describe('the shared files', () => {
  it('adds a file to the stored ones and sends the version of the list', async () => {
    onWrite = (_u, b) => json({ success: true, repo: b.repo, version: 3, entries: b.entries })
    await mount()
    await click('Shared files of acme/kit')
    expect(byName('Save 1 file')!.disabled).toBe(true)
    await click('Add a file')
    await type('File 2', ' tools/base.json ')
    expect(host.textContent).toContain('Each file needs a reason.')
    expect(byName('Save 2 files')!.disabled).toBe(true)
    await type('Reason for file 2', 'CI writes it')
    await click('Save 2 files')
    const [url, init] = writes()[0]!
    expect(url).toMatch(/\/coordination\/components\/companion-list$/)
    expect((init!.headers as Record<string, string>)['If-Match']).toBe('2')
    expect(JSON.parse(String(init!.body))).toEqual({ repo: 'acme/kit', entries: [LOCK, { path: 'tools/base.json', rule: 'CI writes it' }] })
    expect(host.textContent).toContain('Saved. acme/kit has 2 shared files.')
  })

  it('can empty the list', async () => {
    onWrite = (_u, b) => json({ success: true, repo: b.repo, version: 3, entries: [] })
    await mount()
    await click('Shared files of acme/kit')
    await click('Remove file 1')
    await click('Save 0 files')
    expect(JSON.parse(String(writes()[0]![1]!.body)).entries).toEqual([])
  })

  it('shows every problem the server names and keeps what was typed', async () => {
    onWrite = () => json({ error: 'first (and 1 more; see problems)', problems: [{ message: 'a/** is not one exact file' }, { message: 'b is listed twice' }] }, 422)
    await mount()
    await click('Shared files of acme/app')
    await type('File 1', 'a/**')
    await type('Reason for file 1', 'why')
    await click('Save 1 file')
    expect(dialog()!.textContent).toContain('a/** is not one exact file')
    expect(dialog()!.textContent).toContain('b is listed twice')
    expect(host.querySelector<HTMLInputElement>('input[aria-label="File 1"]')!.value).toBe('a/**')
  })
})

describe('rules', () => {
  it('names an unknown mode as it is, and never as logging', () => {
    expect(modeText(row({ mode: 'later' as never }))).toBe('later, stage A, 0 shared files')
    expect(modeText(row({ mode: 'off' }))).toBe('Off, 0 shared files')
    expect(savedText(row({ repo: '*', mode: 'enforce' }))).toBe('Saved. Components named on a task: refuses.')
  })
  it('compares and checks file lists', () => {
    expect(trimFiles([{ path: ' ', rule: '' }, { path: ' a ', rule: ' b ' }])).toEqual([{ path: 'a', rule: 'b' }])
    expect(filesProblem([{ path: '', rule: 'b' }])).toBe('Each entry needs a file.')
    expect(filesProblem([])).toBeNull()
    expect(sameFiles([LOCK, { path: 'a', rule: 'b' }], [{ path: 'a', rule: 'b' }, LOCK])).toBe(true)
    expect(sameFiles([LOCK], [{ ...LOCK, rule: 'other' }])).toBe(false)
  })
})
