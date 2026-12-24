import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { RecordCard } from './RecordCard'
import { RecordId } from './RecordId'
import { RecordLink } from './RecordLink'

vi.mock('@tanstack/react-query', () => ({ useQuery: () => ({ data: [] }) }))
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, className }: { children: unknown; className?: string }) => (
    <a href="/t" className={className}>
      {children as never}
    </a>
  ),
}))
vi.mock('../api/projectRegistry', () => ({ projectRegistryQueryOptions: {} }))
vi.mock('../routes/recordLink', () => ({
  resolveRecordTarget: (id: string) => (id.startsWith('ENC-') ? { to: '/t', params: {} } : null),
}))

/** ENC-TSK-R80-0H / ENC-FTR-151 AC-5 and ENC-TSK-U54 -- the shared RecordLink has a copy button by default. */
describe('RecordLink copy button', () => {
  let container: HTMLDivElement
  let root: Root
  const writeText = vi.fn().mockResolvedValue(undefined)

  beforeEach(() => {
    ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    writeText.mockClear()
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
  })
  afterEach(() => {
    act(() => root.unmount())
    container.remove()
  })

  it('leaves the button out only when a call site says why', () => {
    act(() => root.render(<RecordLink id="ENC-TSK-1" noCopy="the reason" />))
    expect(container.querySelector('[aria-label^="Copy"]')).toBeNull()
  })

  it('renders a sibling copy button right of the link that copies the bare id, even with custom children', async () => {
    act(() => root.render(<RecordLink id="ENC-TSK-1">See task</RecordLink>))
    const link = container.querySelector('a') as HTMLAnchorElement
    const btn = container.querySelector('[aria-label="Copy ENC-TSK-1"]') as HTMLButtonElement
    expect(btn.tagName).toBe('BUTTON')
    expect(link.contains(btn)).toBe(false)
    expect(link.nextElementSibling).toBe(btn)
    await act(async () => {
      btn.click()
    })
    expect(writeText).toHaveBeenCalledWith('ENC-TSK-1')
  })

  it('also copies when the id cannot be resolved to a link (plain span)', () => {
    act(() => root.render(<RecordLink id="NOPE-1" />))
    expect(container.querySelector('a')).toBeNull()
    expect(container.querySelector('[aria-label="Copy NOPE-1"]')).not.toBeNull()
  })

  it('RecordId shows the button by default and leaves it out only with a reason', () => {
    act(() => root.render(<><RecordId id="ENC-TSK-1" /><RecordId id="ENC-TSK-2" noCopy="the reason" /></>))
    expect([...container.querySelectorAll('[aria-label^="Copy"]')].map((b) => b.getAttribute('aria-label'))).toEqual(['Copy ENC-TSK-1'])
  })

  it('a phone feed row is a link: its one copy button is a span, and copying does not follow the link', async () => {
    act(() => root.render(<RecordCard recordId="ENC-TSK-1" recordType="task" title="A row" variant="feed" href="/t" />))
    const copies = container.querySelectorAll<HTMLElement>('[aria-label="Copy ENC-TSK-1"]')
    expect([...copies].map((c) => c.tagName)).toEqual(['SPAN'])
    expect(copies[0].closest('a')).not.toBeNull()
    const click = new MouseEvent('click', { bubbles: true, cancelable: true })
    await act(async () => {
      copies[0].dispatchEvent(click)
    })
    expect(writeText).toHaveBeenCalledWith('ENC-TSK-1')
    expect(click.defaultPrevented).toBe(true)
  })

  it('a desktop feed row is a button: its one copy button is a span, and copying does not select the row', async () => {
    const onSelect = vi.fn()
    act(() => root.render(<RecordCard recordId="ENC-TSK-1" recordType="task" title="A row" variant="feed" onSelect={onSelect} />))
    const copies = container.querySelectorAll<HTMLElement>('[aria-label="Copy ENC-TSK-1"]')
    expect([...copies].map((c) => c.tagName)).toEqual(['SPAN'])
    await act(async () => {
      copies[0].click()
    })
    expect(writeText).toHaveBeenCalledWith('ENC-TSK-1')
    expect(onSelect).not.toHaveBeenCalled()
  })
})
