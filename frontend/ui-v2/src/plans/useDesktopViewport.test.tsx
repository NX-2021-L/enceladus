import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { DESKTOP_QUERY } from './lens/waveState'
import { useDesktopViewport } from './useDesktopViewport'

/** ENC-TSK-T53 (DOC-EF1B4457188F section 9.1): the route's matchMedia subscription on (min-width: 880px). */
let host: HTMLDivElement
let root: Root
const original = window.matchMedia
let matches = false
let listeners: (() => void)[] = []
const asked: string[] = []

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  matches = false
  listeners = []
  asked.length = 0
  window.matchMedia = ((q: string) => {
    asked.push(q)
    return {
      get matches() {
        return matches
      },
      media: q,
      addEventListener: (_: string, cb: () => void) => void listeners.push(cb),
      removeEventListener: (_: string, cb: () => void) => void (listeners = listeners.filter((l) => l !== cb)),
    }
  }) as unknown as typeof window.matchMedia
  host = document.createElement('div')
  document.body.appendChild(host)
  root = createRoot(host)
})
afterEach(() => {
  act(() => root.unmount())
  host.remove()
  window.matchMedia = original
})

function Probe() {
  return <span>{useDesktopViewport() ? 'desktop' : 'phone'}</span>
}

describe('useDesktopViewport', () => {
  it('asks for the 880 px query and reads it on the first render', () => {
    matches = true
    act(() => root.render(<Probe />))
    expect(DESKTOP_QUERY).toBe('(min-width: 55rem)') // 880 px at the 16 px root
    expect(asked).toContain(DESKTOP_QUERY)
    expect(host.textContent).toBe('desktop')
  })

  it('follows the viewport across 880 px and unsubscribes on unmount', () => {
    act(() => root.render(<Probe />))
    expect(host.textContent).toBe('phone')
    matches = true
    act(() => listeners.forEach((l) => l()))
    expect(host.textContent).toBe('desktop')
    matches = false
    act(() => listeners.forEach((l) => l()))
    expect(host.textContent).toBe('phone')
    act(() => root.unmount())
    expect(listeners).toHaveLength(0)
    root = createRoot(host)
  })

  it('reads as phone where there is no matchMedia', () => {
    window.matchMedia = undefined as unknown as typeof window.matchMedia
    act(() => root.render(<Probe />))
    expect(host.textContent).toBe('phone')
  })
})
