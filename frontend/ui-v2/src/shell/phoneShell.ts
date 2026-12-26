/**
 * ENC-TSK-U41: state shared by the phone's bottom bubble and the pages above it.
 *
 * The bubble is the ONE control surface on phones, so a page never stacks a second bar: a search page registers its
 * own field here (the bubble's magnifier opens it), and a record page renders its actions into the bubble's slots.
 */
import { useSyncExternalStore, type ReactNode } from 'react'
import { create } from 'zustand'

/** The shell's phone rules (shell.css) and the desktop query AppShell reads. */
const PHONE_QUERY = '(max-width: 48rem)'
const DESKTOP_QUERY = '(min-width: 48.0625rem)'

const media = (query: string): MediaQueryList | null =>
  typeof window !== 'undefined' && typeof window.matchMedia === 'function' ? window.matchMedia(query) : null

const subscribe = (onChange: () => void): (() => void) => {
  const list = media(PHONE_QUERY)
  if (typeof list?.addEventListener !== 'function') return () => {}
  list.addEventListener('change', onChange)
  return () => list.removeEventListener('change', onChange)
}

const snapshot = (): boolean => media(PHONE_QUERY)?.matches === true && media(DESKTOP_QUERY)?.matches !== true

/** False where matchMedia is missing or answers both ways: the desktop frame is the safe default. */
export function usePhoneShell(): boolean {
  return useSyncExternalStore(subscribe, snapshot, () => false)
}

export interface PageSearch {
  /** Shows the page's own search field at the bottom, with the cursor in it. Call it inside the tap. */
  open: () => void
  isOpen: boolean
}

export interface DetailSlots {
  /** Inside the bubble, between back and the magnifier. */
  bar: HTMLElement
  /** Directly above the bubble. */
  panel: HTMLElement
}

interface PhoneShellState {
  pageSearch: PageSearch | null
  setPageSearch: (search: PageSearch | null) => void
  /** Filters and typed text in force on the current search page; 0 elsewhere. */
  activeFilters: number
  setActiveFilters: (count: number) => void
  /** How many records the current search page shows. */
  resultCount: number
  setResultCount: (count: number) => void
  /** The bubble holds this page's actions, also while its search covers them: the page must not show its own. */
  actionsInBubble: boolean
  setActionsInBubble: (held: boolean) => void
  /** Rows of the page's list are selected: the bubble gives its place to what can be done with them. */
  selecting: boolean
  setSelecting: (selecting: boolean) => void
  detailSlots: DetailSlots | null
  setDetailSlots: (slots: DetailSlots | null) => void
  /** The menu's icons by address; empty until the bubble has loaded. */
  menuIcons: Record<string, ReactNode>
  setMenuIcons: (icons: Record<string, ReactNode>) => void
}

export const usePhoneShellStore = create<PhoneShellState>((set) => ({
  pageSearch: null,
  setPageSearch: (pageSearch) => set({ pageSearch }),
  activeFilters: 0,
  setActiveFilters: (activeFilters) => set({ activeFilters }),
  resultCount: 0,
  setResultCount: (resultCount) => set({ resultCount }),
  actionsInBubble: false,
  setActionsInBubble: (actionsInBubble) => set({ actionsInBubble }),
  selecting: false,
  setSelecting: (selecting) => set({ selecting }),
  detailSlots: null,
  setDetailSlots: (detailSlots) => set({ detailSlots }),
  menuIcons: {},
  setMenuIcons: (menuIcons) => set({ menuIcons }),
}))

/**
 * The bubble is its own download and the phone's only menu. A failed download is tried once more, then `fallback`
 * stands in: an import that rejects would otherwise take the whole page down with it.
 */
export async function loadOrFallback<T>(load: () => Promise<T>, fallback: T): Promise<{ default: T }> {
  try {
    return { default: await load().catch(load) }
  } catch {
    return { default: fallback }
  }
}

/**
 * Reload onto the newest release. A plain reload is answered by the old service worker with the old page, which asks for
 * the same missing file again, so a waiting worker takes over first. Offline changes are not touched.
 */
export async function reloadToLatest(reload: () => void = () => window.location.reload(), patience = 5000): Promise<void> {
  const workers = navigator.serviceWorker as ServiceWorkerContainer | undefined
  const takeOver = async () => {
    const registration = await workers?.getRegistration()
    if (!registration) return
    await registration.update().catch(() => undefined)
    const next = registration.waiting ?? registration.installing
    if (!next) return
    await new Promise<void>((done) => {
      workers?.addEventListener('controllerchange', () => done(), { once: true })
      const activate = () => {
        if (next.state === 'installed') next.postMessage({ type: 'SKIP_WAITING' })
      }
      next.addEventListener('statechange', activate)
      activate()
    })
  }
  await Promise.race([takeOver().catch(() => undefined), new Promise((done) => setTimeout(done, patience))])
  reload()
}

interface PasteBridge {
  webkit?: { messageHandlers?: { shellPaste?: { postMessage: (body: null) => Promise<unknown> } } }
}

/** The clipboard's text: the iPhone app's bridge when there is one, else the browser's own (it may ask first). */
export async function readClipboard(): Promise<string> {
  try {
    const native = (window as unknown as PasteBridge).webkit?.messageHandlers?.shellPaste
    const text = native ? await native.postMessage(null) : await navigator.clipboard.readText()
    return typeof text === 'string' ? text.trim() : ''
  } catch {
    return ''
  }
}

/** Puts text into an input React controls, as if it had been typed. */
export function typeInto(input: HTMLInputElement, text: string): void {
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
  set?.call(input, text)
  input.dispatchEvent(new Event('input', { bubbles: true }))
}
