/**
 * ENC-TSK-T53 (DOC-EF1B4457188F section 9.1): is the viewport desktop, for the Plans page's collapse default.
 *
 * A matchMedia subscription on DESKTOP_QUERY, read by the route and passed into the lens as a boolean so
 * `expandedDefault` stays pure and testable. The first render already has the right answer (useSyncExternalStore reads
 * it synchronously), so a desktop page never paints the phone default and then flips its waves open.
 *
 * jsdom and engines without matchMedia read as phone: the rule that held before the ruling.
 */
import { useSyncExternalStore } from 'react'
import { DESKTOP_QUERY } from './lens/waveState'

const query = (): MediaQueryList | null => {
  try {
    return typeof window !== 'undefined' && typeof window.matchMedia === 'function' ? window.matchMedia(DESKTOP_QUERY) : null
  } catch {
    return null
  }
}

const subscribe = (onChange: () => void): (() => void) => {
  const mql = query()
  if (!mql) return () => {}
  if (typeof mql.addEventListener === 'function') {
    mql.addEventListener('change', onChange)
    return () => mql.removeEventListener('change', onChange)
  }
  // Safari before 14 has only the deprecated listener pair.
  if (typeof mql.addListener === 'function') {
    mql.addListener(onChange)
    return () => mql.removeListener(onChange)
  }
  return () => {}
}

const snapshot = (): boolean => query()?.matches === true

export function useDesktopViewport(): boolean {
  return useSyncExternalStore(subscribe, snapshot, () => false)
}
