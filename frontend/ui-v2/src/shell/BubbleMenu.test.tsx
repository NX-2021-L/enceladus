import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { BubbleMenu, type BubbleMenuProps } from './BubbleMenu'
import { usePhoneShellStore } from './phoneShell'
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
  usePhoneShellStore.setState({ pageSearch: null, activeFilters: 0, detailSlots: null })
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
    show()
    expect(usePhoneShellStore.getState().detailSlots).toBeNull()
  })
  it('is one level below a place', () => {
    for (const path of ['/enceladus/task/ENC-TSK-1', '/document/DOC-1', '/escalations/ENC-ESC-1']) expect(isDetailPath(path)).toBe(true)
    for (const path of ['/', '/feed', '/settings', '/settings/notifications']) expect(isDetailPath(path)).toBe(false)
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
    for (const file of ['shell.css', '../search/searchSplit.css', '../components/recordDetailHub.css']) {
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
