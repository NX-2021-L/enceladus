import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { GateCard } from '@io-kit/gates'

const { fetchCockpitFeed } = vi.hoisted(() => ({ fetchCockpitFeed: vi.fn() }))
vi.mock('../routes/escalationCockpit', () => ({ fetchCockpitFeed }))

import { useWaitingCount } from './PhoneBubble'

/** ENC-ISS-A19: the phone bubble's Escalations count never outlives the feed it was read from. */
const COUNT_KEY = ['escalation-cockpit', 'waiting-count']
const PAGE_KEY = ['escalation-cockpit', false]
const card = (id: string) =>
  ({ id, project_id: 'enceladus', kind: 'tool_call', risk: 'low', state: 'pending', title: id, evidence: [], subject: { record_id: 'ENC-TSK-1', project: 'enceladus', version: '1' } }) as unknown as GateCard
const feed = (n: number) => ({ cards: Array.from({ length: n }, (_, i) => card(`C-${i}`)), terminalError: null })

let host: HTMLDivElement
let root: Root
let client: QueryClient
const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 20)) })
function Probe({ pathname }: { pathname: string }) {
  return <b>{String(useWaitingCount(pathname))}</b>
}
const show = async (pathname = '/plans') => {
  await act(async () => root.render(<QueryClientProvider client={client}><Probe pathname={pathname} /></QueryClientProvider>))
  await flush()
}
const shown = () => host.textContent
const pageReads = (n: number) => act(async () => { await client.fetchQuery({ queryKey: PAGE_KEY, queryFn: async () => feed(n), staleTime: 0 }); await new Promise((r) => setTimeout(r, 20)) })
const setVisible = (state: 'visible' | 'hidden') => act(async () => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: state })
  document.dispatchEvent(new Event('visibilitychange'))
  await new Promise((r) => setTimeout(r, 20))
})

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  fetchCockpitFeed.mockReset().mockResolvedValue(feed(1))
  client = new QueryClient({ defaultOptions: { queries: { refetchOnWindowFocus: false, retry: false } } })
  host = document.createElement('div'); document.body.appendChild(host); root = createRoot(host)
})
afterEach(() => {
  act(() => root.unmount()); host.remove(); client.clear()
  delete (document as { visibilityState?: unknown }).visibilityState
})

describe('the Escalations count in the phone bubble', () => {
  it('counts what waits, a deploy waiting at GitHub included', async () => {
    await show()
    expect(shown()).toBe('1')
  })

  it('goes from 1 to 0 the moment the page reads 0, without a read of its own', async () => {
    await show()
    const reads = fetchCockpitFeed.mock.calls.length
    await pageReads(0)
    expect(shown()).toBe('0')
    await pageReads(3)
    expect(shown()).toBe('3')
    expect(fetchCockpitFeed.mock.calls.length).toBe(reads)
  })

  it('does not let its own older read overwrite what the page just read', async () => {
    await show()
    let finish!: (f: unknown) => void
    fetchCockpitFeed.mockReturnValueOnce(new Promise((r) => { finish = r }))
    await setVisible('visible')
    await pageReads(0)
    finish(feed(1))
    await flush()
    expect(shown()).toBe('0')
  })

  it('reads again when Escalations opens and when the app comes back, and not when it goes away', async () => {
    await show()
    expect(fetchCockpitFeed).toHaveBeenCalledTimes(1)
    fetchCockpitFeed.mockResolvedValue(feed(0))
    await show('/escalations')
    expect(fetchCockpitFeed).toHaveBeenCalledTimes(2)
    expect(shown()).toBe('0')
    await setVisible('hidden')
    expect(fetchCockpitFeed).toHaveBeenCalledTimes(2)
    fetchCockpitFeed.mockResolvedValue(feed(2))
    await setVisible('visible')
    expect(fetchCockpitFeed).toHaveBeenCalledTimes(3)
    expect(shown()).toBe('2')
  })

  it('hides the number after a failed read, its own or the page\'s, until one succeeds', async () => {
    await show()
    fetchCockpitFeed.mockRejectedValueOnce(new Error('offline'))
    await setVisible('visible')
    expect(shown()).toBe('undefined')
    await setVisible('visible')
    expect(shown()).toBe('1')
    await act(async () => { await client.fetchQuery({ queryKey: PAGE_KEY, queryFn: () => Promise.reject(new Error('500')) }).catch(() => {}); await new Promise((r) => setTimeout(r, 20)) })
    expect(shown()).toBe('undefined')
    await pageReads(0)
    expect(shown()).toBe('0')
  })

  it('does not show a number from the saved cache, and reads at once', async () => {
    let finish!: (f: unknown) => void
    fetchCockpitFeed.mockReturnValueOnce(new Promise((r) => { finish = r }))
    client.setQueryData(COUNT_KEY, 1, { updatedAt: performance.timeOrigin - 1000 })
    await show()
    expect(shown()).toBe('undefined')
    finish(feed(2))
    await flush()
    expect(shown()).toBe('2')
  })

  it('ignores one card swapped into the page\'s list, which is not a read', async () => {
    await show()
    act(() => { client.setQueryData(PAGE_KEY, feed(5)) })
    expect(shown()).toBe('1')
  })

  it('counts waiting deploys too, though the page lists them in a tab of their own (ENC-TSK-V26)', async () => {
    fetchCockpitFeed.mockResolvedValue({ cards: [card('C-1'), card('DRV-PA-1')], terminalError: null })
    await show()
    expect(shown()).toBe('2')
  })
})
