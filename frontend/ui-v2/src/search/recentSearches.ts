/**
 * ENC-TSK-U94, board E3: the last texts typed into the phone's search, newest first. They stay on this device, because an
 * app opened from the home screen starts a new session each time, and logging out forgets them.
 */
const STORAGE_KEY = 'enceladus-ui-v2:recent-searches'
const KEPT = 4

export function recentSearches(): string[] {
  try {
    const kept: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '[]')
    return Array.isArray(kept) ? kept.filter((text): text is string => typeof text === 'string').slice(0, KEPT) : []
  } catch {
    return []
  }
}

export function rememberSearch(raw: string): void {
  const text = raw.trim()
  if (text.length < 2) return
  const others = recentSearches().filter((kept) => kept.toLowerCase() !== text.toLowerCase())
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify([text, ...others].slice(0, KEPT)))
  } catch {
    // Storage is off or full: the search itself still works.
  }
}

export function forgetSearches(): void {
  try {
    localStorage.removeItem(STORAGE_KEY)
  } catch {
    // Nothing was kept.
  }
}
