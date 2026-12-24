import { useEffect, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  BookOpen, Boxes, FileText, Folder, History, House, KeyRound, ListTree, LogOut, Network, Rocket, Rows3, Scale,
  Settings, ShieldAlert, SquareTerminal,
} from 'lucide-react'
import type { IndexRow } from '@io-kit/search'
import type { ProjectSummary } from '../api/projects'
import { documentHref, recordHrefForType } from '../routes/recordLink'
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

/** Pending cards, counted exactly as the Escalations page counts them. Loaded on demand: the gate client is large. */
async function fetchWaitingCount(): Promise<number> {
  const [{ fetchCockpitFeed }, { countByBucket, toEscalationRows }] = await Promise.all([
    import('../routes/escalationCockpit'),
    import('../routes/escalationRows'),
  ])
  return countByBucket(toEscalationRows((await fetchCockpitFeed(true)).cards)).pending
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
  // The key starts like the cockpit's, so a decision there refreshes this count too.
  const { data: waiting } = useQuery({
    queryKey: ['escalation-cockpit', 'waiting-count'],
    queryFn: fetchWaitingCount,
    staleTime: COUNT_REFRESH_MS,
    refetchInterval: COUNT_REFRESH_MS,
    retry: false,
  })
  const recents = (): BubbleSuggestion[] =>
    recentItems.slice(0, RECENTS_SHOWN).map((item) => ({
      id: item.recordId,
      title: item.title || item.recordId,
      recordId: item.recordId,
      kind: item.recordType,
      href:
        item.recordType === 'document'
          ? documentHref(item.recordId)
          : recordHrefForType(item.projectId, item.recordType, item.recordId),
    }))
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
