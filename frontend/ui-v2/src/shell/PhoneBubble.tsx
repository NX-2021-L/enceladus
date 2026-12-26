import { useEffect, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  BookOpen, Boxes, FileText, Folder, History, House, KeyRound, ListTree, LogOut, Network, Rocket, Rows3, Scale,
  Settings, ShieldAlert, SquareTerminal,
} from 'lucide-react'
import type { IndexRow } from '@io-kit/search'
import type { ProjectSummary } from '../api/projects'
import type { CockpitFeed } from '../routes/escalationCockpit'
import { countByBucket, toEscalationRows } from '../routes/escalationRows'
import { feedRecordHref } from '../routes/feedRecordTypes'
import { useUiStore } from '../store/uiStore'
import { BubbleMenu, type BubbleSuggestion } from './BubbleMenu'
import { buildHeaderSuggestions } from './HeaderSearch'
import { usePhoneShellStore } from './phoneShell'
import enceladusMarkUrl from '../../../design-system-2/assets/logos/enceladus-mark.svg'

/** The menu's icons, by address. They load with the bubble, so the desktop never downloads them. */
const MENU_ICONS: Record<string, ReactNode> = Object.fromEntries(
  Object.entries({
    '/': House,
    '/projects': Folder,
    '/docs': FileText,
    '/skills': BookOpen,
    '/governance': Scale,
    '/changelog': History,
    '/coordination': Network,
    '/component-registry': Boxes,
    '/deployments': Rocket,
    '/access-tokens': KeyRound,
    '/terminal-sessions': SquareTerminal,
    '/settings': Settings,
    __logout__: LogOut,
  }).map(([href, Icon]) => [href, <Icon key={href} aria-hidden="true" />]),
)

const RECENTS_SHOWN = 5
const COUNT_REFRESH_MS = 5 * 60_000

/** ESCALATION_FEED_KEY, written out: importing it would pull in the gate client, which is large. */
const FEED_KEY = 'escalation-cockpit'
const COUNT_KEY = [FEED_KEY, 'waiting-count']

/** Everything that waits for io: the Escalations page's Pending and Deploys tabs together. */
const pendingOf = (feed: CockpitFeed): number => {
  const counts = countByBucket(toEscalationRows(feed.cards))
  return counts.pending + counts.deploys
}

async function fetchWaitingCount(): Promise<number> {
  const { fetchCockpitFeed } = await import('../routes/escalationCockpit')
  return pendingOf(await fetchCockpitFeed(true))
}

/**
 * How many cards wait for a decision, or undefined when that is not known right now.
 *
 * The feed asks GitHub on every read, so this polls slowly and otherwise follows the reads others make: a page or pane
 * that loads the feed sets this count to its own. A number is shown only while the newest read, whoever made it,
 * succeeded in this page load; one restored from the saved cache, or older than a failed read, is not.
 */
export function useWaitingCount(pathname: string): number | undefined {
  const client = useQueryClient()
  const [lastReadFailed, setLastReadFailed] = useState(false)
  const { data, dataUpdatedAt, isError } = useQuery({
    queryKey: COUNT_KEY,
    queryFn: fetchWaitingCount,
    staleTime: COUNT_REFRESH_MS,
    refetchInterval: COUNT_REFRESH_MS,
    refetchOnMount: 'always',
    // Offline the read must fail and hide the number, not wait and keep it.
    networkMode: 'always',
    retry: false,
  })

  useEffect(
    () =>
      client.getQueryCache().subscribe((event) => {
        if (event.type !== 'updated' || event.query.queryKey[0] !== FEED_KEY) return
        const { action } = event
        if (action.type === 'error') setLastReadFailed(true)
        // `manual` is a cache write (one card swapped in after a 412, or the line below), not a read.
        if (action.type !== 'success' || action.manual) return
        setLastReadFailed(false)
        if (typeof event.query.queryKey[1] !== 'boolean') return
        // This read is the newer one: drop a count still on its way, which would overwrite it.
        void client.cancelQueries({ queryKey: COUNT_KEY })
        client.setQueryData(COUNT_KEY, pendingOf(event.query.state.data as CockpitFeed))
      }),
    [client],
  )

  // Opening Escalations and coming back to the app read everything on screen again, so page and count agree.
  const onEscalations = pathname === '/escalations'
  useEffect(() => {
    if (onEscalations) void client.invalidateQueries({ queryKey: [FEED_KEY] })
  }, [client, onEscalations])
  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === 'visible') void client.invalidateQueries({ queryKey: [FEED_KEY] })
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => document.removeEventListener('visibilitychange', onVisible)
  }, [client])

  return isError || lastReadFailed || dataUpdatedAt < performance.timeOrigin ? undefined : data
}

/** One level below a place: a record, an escalation, a component, a recipe. */
export const isDetailPath = (pathname: string): boolean =>
  pathname !== '/settings/notifications' && pathname.split('/').filter(Boolean).length > 1

/** Enceladus's own wiring of the bubble: its places, its waiting count, its search. */
export function PhoneBubble({
  pathname,
  activeHref,
  rows,
  projects,
  onNavigate,
  onBack,
}: {
  pathname: string
  activeHref: string
  rows: readonly IndexRow[]
  projects: ProjectSummary[]
  onNavigate: (href: string) => void
  onBack: () => void
}) {
  const menuOpen = useUiStore((s) => s.sidebarOpen)
  const setMenuIcons = usePhoneShellStore((s) => s.setMenuIcons)
  useEffect(() => setMenuIcons(MENU_ICONS), [setMenuIcons])
  const toggleSidebar = useUiStore((s) => s.toggleSidebar)
  const recentItems = useUiStore((s) => s.recentItems)
  const waiting = useWaitingCount(pathname)
  const recents = (): BubbleSuggestion[] =>
    recentItems.slice(0, RECENTS_SHOWN).flatMap((item) => {
      const href = feedRecordHref(item.projectId, item.recordType, item.recordId)
      if (!href) return []
      return [{ id: item.recordId, title: item.title || item.recordId, recordId: item.recordId, kind: item.recordType, href }]
    })
  return (
    <BubbleMenu
      pathname={pathname}
      markSrc={enceladusMarkUrl}
      places={[
        { href: '/feed', label: 'Feed', icon: <Rows3 aria-hidden="true" /> },
        { href: '/plans', label: 'Plans', icon: <ListTree aria-hidden="true" /> },
        { href: '/escalations', label: 'Escalations', icon: <ShieldAlert aria-hidden="true" />, count: waiting },
      ]}
      activeHref={activeHref}
      detail={isDetailPath(pathname)}
      menuOpen={menuOpen}
      onMenu={toggleSidebar}
      onNavigate={onNavigate}
      onBack={onBack}
      suggest={(text) => buildHeaderSuggestions(text, rows, projects)}
      recents={recents}
      searchHref={(text) => `/feed?q=${encodeURIComponent(text)}`}
    />
  )
}
