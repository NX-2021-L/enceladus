import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { BubbleMenu, type BubbleMenuProps } from './BubbleMenu'
import { loadOrFallback, reloadToLatest, usePhoneShellStore } from './phoneShell'
import { PhoneSearchBar, chosenFor, withChosen } from '../search/PhoneSearchBar'
import type { Query } from '@io-kit/search'
import { isDetailPath } from './PhoneBubble'

/** ENC-TSK-U41: the phone's bottom bubble. */
let host: HTMLDivElement
let root: Root
const spies = { onMenu: vi.fn(), onNavigate: vi.fn(), onBack: vi.fn() }

const base: BubbleMenuProps = {
  pathname: '/plans',
  markSrc: 'mark.svg',
  places: [
    { href: '/feed', label: 'Feed', icon: <i /> },
    { href: '/plans', label: 'Plans', icon: <i /> },
    { href: '/escalations', label: 'Escalations', icon: <i />, count: 3 },
  ],
  activeHref: '/plans',
  detail: false,
  menuOpen: false,
  ...spies,
  suggest: (text) => [{ id: 'a', title: `Found ${text}`, recordId: 'ENC-TSK-1', kind: 'task', href: '/enceladus/task/ENC-TSK-1' }],
  recents: () => [],
  onSearched: vi.fn(),
  searchHref: (text) => `/feed?q=${encodeURIComponent(text)}`,
}
const show = (props: Partial<BubbleMenuProps> = {}) => act(() => root.render(<BubbleMenu {...base} {...props} />))
const button = (name: string) => host.querySelector<HTMLButtonElement>(`button[aria-label="${name}"]`)!
const click = (el: Element) => act(() => (el as HTMLElement).click())
const type = (value: string) =>
  act(() => {
    const input = host.querySelector('input')!
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  Object.values(spies).forEach((spy) => spy.mockReset())
  host = document.createElement('div')
  document.body.appendChild(host)
  root = createRoot(host)
})
afterEach(() => {
  act(() => root.unmount())
  host.remove()
  usePhoneShellStore.setState({ pageSearch: null, activeFilters: 0, detailSlots: null, selecting: false })
})

describe('selection form (ENC-TSK-V26)', () => {
  it('gives its place to the selection, and takes it back; a record page and the open menu keep theirs', () => {
    show()
    act(() => usePhoneShellStore.getState().setSelecting(true))
    expect(host.querySelector('nav')).toBeNull()
    expect(host.querySelector('[role="toolbar"]')).toBeTruthy()
    expect(usePhoneShellStore.getState().detailSlots).not.toBeNull()
    show({ detail: true, pathname: '/x/y' })
    expect(button('Back')).toBeTruthy()
    show({ menuOpen: true })
    expect(button('Close menu')).toBeTruthy()
    show()
    act(() => usePhoneShellStore.getState().setSelecting(false))
    expect(button('Feed')).toBeTruthy()
    expect(usePhoneShellStore.getState().detailSlots).toBeNull()
  })
})

describe('home form', () => {
  it('holds five controls; only the open place shows its name; the waiting count is read out', () => {
    show()
    expect(host.querySelectorAll('nav button')).toHaveLength(5)
    expect([...host.querySelectorAll('.ev2-bubble__name')].map((el) => el.textContent)).toEqual(['Plans'])
    expect(button('Plans')).toHaveAttribute('aria-current', 'page')
    expect(button('Escalations, 3 waiting').textContent).toBe('3')
  })
  it('opens the menu and the places', () => {
    show()
    click(button('Menu'))
    expect(spies.onMenu).toHaveBeenCalledTimes(1)
    click(button('Feed'))
    expect(spies.onNavigate).toHaveBeenCalledWith('/feed')
  })
})

describe('search', () => {
  it('puts the cursor in the field inside the tap, and close gives the bubble back', () => {
    show()
    // No act(): iOS needs the focus made before the click handler returns.
    button('Search').click()
    expect(document.activeElement).toBe(host.querySelector('input'))
    click(button('Close search'))
    expect(host.querySelector('input')).toBeNull()
    expect(document.activeElement).toBe(button('Search'))
  })
  it('suggests as io types, opens a row, and hands the text to the feed', () => {
    show()
    click(button('Search'))
    type('glass & bubbles')
    const rows = [...host.querySelectorAll<HTMLButtonElement>('.ev2-dock__row')]
    expect(rows.map((row) => row.querySelector('.ev2-dock__title')!.textContent)).toEqual(['Found glass & bubbles', 'See all results'])
    click(rows[1]!)
    expect(spies.onNavigate).toHaveBeenCalledWith('/feed?q=glass%20%26%20bubbles')
    expect(host.querySelector('input')).toBeNull()
  })
  it('shows the last searches before anything is typed, and runs the one that is pressed', () => {
    const onSearched = vi.fn()
    show({ recents: () => ['tide table', 'ENC-TSK-1'], onSearched })
    click(button('Search'))
    const rows = [...host.querySelectorAll<HTMLButtonElement>('.ev2-dock__recent')]
    expect(rows.map((row) => row.querySelector('.ev2-dock__recenttext')!.textContent)).toEqual(['tide table', 'ENC-TSK-1'])
    expect(rows[1]!.querySelector('.ev2-copy')).not.toBeNull()
    click(rows[0]!)
    expect(spies.onNavigate).toHaveBeenCalledWith('/feed?q=tide%20table')
    expect(onSearched).toHaveBeenCalledWith('tide table')
  })
  it('closes when the dimmed page behind the last searches is pressed', () => {
    show({ recents: () => ['tide table'] })
    click(button('Search'))
    click(host.querySelector('.ev2-dock__scrim')!)
    expect(host.querySelector('input')).toBeNull()
  })
  it("uses the page's own field where there is one, and steps aside while it is open", () => {
    const open = vi.fn()
    usePhoneShellStore.setState({ pageSearch: { open, isOpen: false }, activeFilters: 2 })
    show()
    click(button('Search, 2 active'))
    expect(open).toHaveBeenCalledTimes(1)
    act(() => usePhoneShellStore.setState({ pageSearch: { open, isOpen: true } }))
    expect(host.innerHTML).toBe('')
  })
})

describe('detail form', () => {
  it('has back instead of the menu, and offers its slots to the page', () => {
    show({ detail: true, pathname: '/enceladus/task/ENC-TSK-1' })
    click(button('Back'))
    expect(spies.onBack).toHaveBeenCalledTimes(1)
    expect(usePhoneShellStore.getState().detailSlots?.bar).toBe(host.querySelector('.ev2-bubble__slot'))
    // While search covers the bubble the page still knows its actions live there, so it never shows its own bar behind.
    click(button('Search'))
    expect(usePhoneShellStore.getState()).toMatchObject({ detailSlots: null, actionsInBubble: true })
    show()
    expect(usePhoneShellStore.getState()).toMatchObject({ detailSlots: null, actionsInBubble: false })
  })
  it('is one level below a place', () => {
    for (const path of ['/enceladus/task/ENC-TSK-1', '/document/DOC-1', '/escalations/ENC-ESC-1']) expect(isDetailPath(path)).toBe(true)
    for (const path of ['/', '/feed', '/settings', '/settings/notifications']) expect(isDetailPath(path)).toBe(false)
  })
})

describe('filters and sort on a search page', () => {
  const rows = ['task', 'task', 'issue'].map((type, i) => ({
    id: `R-${i}`, type, title: `Row ${i}`, fields: { record_type: type, project_id: 'alpha', priority: `P${i}` },
  }))
  const properties = [
    { key: 'record_type', label: 'Record type', type: 'enum' as const },
    { key: 'project_id', label: 'Project', type: 'enum' as const },
    { key: 'status', label: 'Status', type: 'enum' as const },
    { key: 'priority', label: 'Priority', type: 'enum' as const },
  ]
  const onQueryChange = vi.fn()
  const onSortChange = vi.fn()
  const bar = (query: Query, isOpen = true) =>
    act(() =>
      root.render(
        <PhoneSearchBar
          search={{ isOpen, close: vi.fn(), rows, sortOptions: [{ id: 'updated', label: 'Updated' }, { id: 'title', label: 'Title' }], sortId: 'updated', onSortChange }}
          field={<input />}
          filter={{ properties, query, onQueryChange }}
        />,
      ),
    )
  const dialog = () => document.querySelector('[role="dialog"]')!
  const inDialog = (text: string) => [...dialog().querySelectorAll('button')].find((b) => b.textContent === text)!
  const none: Query = { operation: 'and', tokens: [] }
  beforeEach(() => {
    onQueryChange.mockReset()
    onSortChange.mockReset()
  })

  it('changes one property and keeps everything else in the query', () => {
    const kept = [{ operator: ':' as const, value: 'tide' }, { propertyKey: 'status', operator: '!=' as const, value: 'closed' }]
    const one = withChosen({ operation: 'and', tokens: kept }, 'status', ['open'])
    expect(one.tokens).toEqual([...kept, { propertyKey: 'status', operator: '=', value: 'open' }])
    const two = withChosen(one, 'status', ['open', 'blocked'])
    expect(chosenFor(two, 'status')).toEqual(['open', 'blocked'])
    expect(withChosen(two, 'status', []).tokens).toEqual(kept)
    // a link carries several values as one comma list
    expect(chosenFor({ operation: 'and', tokens: [{ propertyKey: 'status', operator: '=', value: 'open,blocked' }] }, 'status')).toEqual(['open', 'blocked'])
  })
  it('offers what the collection holds, leaves out what it lacks, and sorts from the same sheet', () => {
    bar(none)
    click(button('Filters and sort'))
    expect([...dialog().querySelectorAll('[role="group"]')].map((el) => el.getAttribute('aria-label'))).toEqual(['Record type', 'Project', 'Priority', 'Sort by'])
    click(inDialog('Task'))
    expect(onQueryChange).toHaveBeenLastCalledWith({ operation: 'and', tokens: [{ propertyKey: 'record_type', operator: '=', value: 'task' }] })
    act(() => {
      const sort = dialog().querySelector<HTMLSelectElement>('select[aria-label="Sort by"]')!
      sort.value = 'title'
      sort.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(onSortChange).toHaveBeenCalledWith('title')
  })
  it('shows the last searches only while the field shows and is empty', () => {
    localStorage.setItem('enceladus-ui-v2:recent-searches', '["tide table"]')
    const recents = () => document.querySelectorAll('.ev2-dock__recent')
    bar(none, false)
    expect(recents()).toHaveLength(0)
    bar(none)
    expect(recents()).toHaveLength(1)
    bar(withChosen(none, 'priority', ['P1']))
    expect(recents()).toHaveLength(0)
    localStorage.clear()
  })
  it('says how many filters are on and how many records are left', () => {
    usePhoneShellStore.setState({ resultCount: 24 })
    bar(withChosen(withChosen(none, 'record_type', ['task', 'issue']), 'priority', ['P1']))
    expect(host.textContent).toContain('3 filters on')
    expect(host.textContent).toContain('24 results')
    bar({ operation: 'and', tokens: [{ operator: ':', value: 'tide table' }] })
    expect(host.textContent).toContain('“tide table”')
  })
})

describe('when the bubble cannot be downloaded', () => {
  it('tries once more, then shows the stand-in instead of taking the page down', async () => {
    const once = vi.fn().mockRejectedValueOnce(new Error('offline')).mockResolvedValue('bubble')
    expect(await loadOrFallback(once, 'stand-in')).toEqual({ default: 'bubble' })
    expect(once).toHaveBeenCalledTimes(2)
    const never = vi.fn().mockRejectedValue(new Error('gone'))
    expect(await loadOrFallback(never, 'stand-in')).toEqual({ default: 'stand-in' })
    expect(never).toHaveBeenCalledTimes(2)
  })
})

describe('reloading out of an old cached version', () => {
  const withWorker = (registration: unknown) => {
    const container = Object.assign(new EventTarget(), { getRegistration: () => Promise.resolve(registration) })
    Object.defineProperty(navigator, 'serviceWorker', { value: container, configurable: true })
    return container
  }
  afterEach(() => Reflect.deleteProperty(navigator, 'serviceWorker'))

  it('lets the waiting worker take over before it reloads', async () => {
    const order: string[] = []
    const waiting = Object.assign(new EventTarget(), {
      state: 'installed',
      postMessage: (message: { type: string }) => {
        order.push(message.type)
        container.dispatchEvent(new Event('controllerchange'))
      },
    })
    const container = withWorker({ waiting, update: () => Promise.resolve() })
    await reloadToLatest(() => order.push('reload'))
    expect(order).toEqual(['SKIP_WAITING', 'reload'])
  })
  it('reloads all the same without a worker, offline, or when the worker never answers', async () => {
    const reload = vi.fn()
    await reloadToLatest(reload)
    withWorker({ waiting: null, installing: null, update: () => Promise.reject(new Error('offline')) })
    await reloadToLatest(reload)
    withWorker({ waiting: Object.assign(new EventTarget(), { state: 'installed', postMessage: () => {} }), update: () => Promise.resolve() })
    await reloadToLatest(reload, 5)
    expect(reload).toHaveBeenCalledTimes(3)
  })
})

describe('desktop is untouched (io, 2026-12-24)', () => {
  const read = (rel: string) => readFileSync(resolve(__dirname, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')
  /** The stylesheet with every block limited to phone width taken out. */
  const outsidePhones = (css: string) => css.replace(/@media \(max-width: 48rem\)[^{]*\{(?:[^{}]*\{[^{}]*\})*\s*\}/g, '')
  const selectors = (css: string) =>
    [...css.matchAll(/([^{}@;]+)\{[^{}]*\}/g)].map(([, selector]) => selector!.trim()).filter((selector) => !selector.startsWith('('))
  it('glass.css restyles nothing above 48rem: only its own tokens and class exist there', () => {
    const wide = outsidePhones(read('glass.css'))
    expect(wide).not.toMatch(/io-sheet|ev2-btn|ev2-input/)
    expect([...new Set(selectors(wide))].sort()).toEqual(['.ev2-glass', ':root'])
    for (const [, body] of wide.matchAll(/:root\s*\{([^{}]*)\}/g)) {
      for (const [, name] of body!.matchAll(/(--[\w-]+)\s*:/g)) expect(name).toMatch(/^--ev2-(glass|bubble|sheet|field)-/)
    }
  })
  it('the shared stylesheets use the glass tokens only inside a phone block', () => {
    for (const file of ['shell.css', '../search/searchSplit.css', '../components/recordDetailHub.css', '../components/recordCard.css', '../routes/escalations.css']) {
      expect(outsidePhones(read(file)), file).not.toMatch(/--ev2-(glass|bubble|sheet|field)-/)
    }
  })
  it('the bubble is mounted on phones only, and the top bar everywhere else', () => {
    const shell = read('AppShell.tsx')
    expect(shell).toMatch(/\{phone \? null : <TopNavigation/)
    expect(shell).toMatch(/\{phone \? \(\s*<Suspense fallback=\{null\}>\s*<PhoneBubble/)
  })
})

describe('glass', () => {
  const glass = readFileSync(resolve(__dirname, 'glass.css'), 'utf8')
  it('is solid without blur support, with reduced transparency and with more contrast', () => {
    const solid = /--ev2-glass-fill:\s*var\(--surface-raised\)/
    expect(glass.split('@supports not')[1]?.split('@media')[0]).toMatch(solid)
    expect(glass.split('(prefers-reduced-transparency: reduce), (prefers-contrast: more)')[1]?.split('.ev2-glass')[0]).toMatch(solid)
  })
  it('gives phone controls 44px through the tokens the components read', () => {
    const phone = glass.split('@media (max-width: 48rem) {')[1] ?? ''
    for (const token of ['--control-h', '--v2-control-height', '--v2-control-height-sm']) expect(phone).toContain(`${token}: 2.75rem;`)
  })
})
