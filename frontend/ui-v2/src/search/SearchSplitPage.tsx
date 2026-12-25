import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal, flushSync } from 'react-dom'
import { SplitPage } from '@io-kit/shell/react'
import {
  CollectionSearch,
  ControlsToggle,
  useControlsHidden,
  type CollectionHeaderProps,
  type CollectionSearchProps,
  type ControlsToggleProps,
  type FilterInputProps,
  type SearchUi,
} from '@io-kit/search-ui'
import { cloudscapeUi, useColorMode } from '@io-kit/search-ui/cloudscape'
import { PageHeader } from '../components/PageHeader'
import { usePhoneShell, usePhoneShellStore } from '../shell/phoneShell'
import { PhoneSearchBar, type PhoneSearch } from './PhoneSearchBar'
import './searchSplit.css'

// DVP-TSK-A09 (R16): /feed and /docs on the kit SplitPage. The page header spans every column and is the shared
// PageHeader; CollectionSearch's own header row is replaced by a portal into the SplitPage header slot, so the count
// ("Feed (5,573)") still comes from the search state while the header lives above both columns. Results scroll in
// their own region (scrollResults); the optional secondary pane is its own scroller (ScrollRegion in SplitPage).
//
// DVP-TSK-A12 (io): the tiny "hide toggles" / "show toggles" link sits in that same header, right after the muted
// count. The host owns its state (useControlsHidden, persisted per restoreKey) and renders the kit ControlsToggle
// itself, so CollectionSearch gets controlsToggle={false} (no second link) plus controlsHidden / controlsId, which
// keeps the link's aria-controls pointing at the real control block.
interface HeaderSlotValue {
  slot: HTMLElement | null
  toggle: ControlsToggleProps | null
}
const HeaderSlotContext = createContext<HeaderSlotValue>({ slot: null, toggle: null })

function PortalCollectionHeader({ title, count, refining, actions }: CollectionHeaderProps) {
  const { slot, toggle } = useContext(HeaderSlotContext)
  const setResultCount = usePhoneShellStore((s) => s.setResultCount)
  useEffect(() => setResultCount(count ?? 0), [count, setResultCount])
  if (!slot) return null
  const shown = count === undefined ? undefined : `${count.toLocaleString('en-US')}${refining ? ' · refining…' : ''}`
  return createPortal(
    <PageHeader title={title}
      {...(shown ? { count: shown } : {})}
      {...(toggle ? { meta: <ControlsToggle {...toggle} /> } : {})}
      {...(actions ? { actions } : {})}
    />,
    slot,
  )
}

// ENC-TSK-U41 (io): on phones the same control block is the bottom bubble. It is hidden until the bubble's magnifier
// opens it; the field then sits where the bubble was (PhoneSearchBar), and filters and sort open in one sheet.
const PhoneSearchContext = createContext<PhoneSearch | null>(null)

function PageFilterInput(props: FilterInputProps) {
  const phoneSearch = useContext(PhoneSearchContext)
  const setActiveFilters = usePhoneShellStore((s) => s.setActiveFilters)
  const [hasText, setHasText] = useState(false)
  const inline = props.variant !== 'editor'
  const active = props.query.tokens.length + (hasText ? 1 : 0)
  useEffect(() => {
    if (!inline) return
    setActiveFilters(active)
    return () => setActiveFilters(0)
  }, [inline, active, setActiveFilters])
  if (!inline) return <cloudscapeUi.FilterInput {...props} />

  const field = (
    <cloudscapeUi.FilterInput
      {...props}
      onDraftChange={(text) => {
        setHasText(text !== '')
        props.onDraftChange?.(text)
      }}
    />
  )
  return phoneSearch ? <PhoneSearchBar search={phoneSearch} field={field} filter={props} /> : field
}

const PAGE_UI: SearchUi = { ...cloudscapeUi, CollectionHeader: PortalCollectionHeader, FilterInput: PageFilterInput }

export interface SearchSplitPageProps {
  search: Omit<
    CollectionSearchProps,
    'ui' | 'scrollResults' | 'actions' | 'controlsToggle' | 'controlsHidden' | 'defaultControlsHidden' | 'onControlsHiddenChange' | 'controlsId'
  >
  /** Shown at the right of the page header. */
  actions?: ReactNode
  /** The second column (own scroller). Omit for a single-column page. */
  secondary?: ReactNode
  /** Rendered above the header (non-blocking notices). */
  above?: ReactNode
  single?: boolean
  className?: string
  engine?: string
}

export function SearchSplitPage({ search, actions, secondary, above, single, className, engine }: SearchSplitPageProps) {
  useColorMode('dark')
  const [slot, setSlot] = useState<HTMLElement | null>(null)
  const phone = usePhoneShell()
  const [phoneOpen, setPhoneOpen] = useState(search.autoFocus === true)
  const kept = useControlsHidden({ restoreKey: search.restoreKey })
  const controls = phone ? { ...kept, hidden: !phoneOpen, setHidden: (hidden: boolean) => setPhoneOpen(!hidden) } : kept
  const rootRef = useRef<HTMLDivElement>(null)
  const setPageSearch = usePhoneShellStore((s) => s.setPageSearch)
  useEffect(() => {
    if (!phone) return
    setPageSearch({
      isOpen: phoneOpen,
      // iOS opens the keyboard only for a focus made inside the tap, so the field must be on screen before this returns.
      open: () => {
        flushSync(() => setPhoneOpen(true))
        rootRef.current?.querySelector<HTMLInputElement>('.io-search__row1 input')?.focus({ preventScroll: true })
      },
    })
    return () => setPageSearch(null)
  }, [phone, phoneOpen, setPageSearch])
  const phoneSearch: PhoneSearch | null = phone
    ? {
        isOpen: phoneOpen,
        close: () => setPhoneOpen(false),
        rows: search.rows,
        sortOptions: search.sortOptions ?? [],
        sortId: search.sortId ?? '',
        onSortChange: (id) => search.onSortChange?.(id),
      }
    : null
  return (
    <div
      ref={rootRef}
      className={`ev2-fill${className ? ` ${className}` : ''}`}
      {...(engine ? { 'data-feed-engine': engine } : {})}
      {...(phone && phoneOpen ? { 'data-phone-search': 'open' } : {})}
    >
      {above}
      <PhoneSearchContext.Provider value={phoneSearch}>
      <HeaderSlotContext.Provider value={{ slot, toggle: phone ? null : controls.toggleProps }}>
        <SplitPage
          {...(single ? { className: 'ev2-split--single' } : {})}
          header={<div ref={setSlot} className="ev2-page-header-slot" />}
          scrollPrimary={false}
          primary={
            <CollectionSearch
              ui={PAGE_UI}
              {...search}
              {...(actions ? { actions } : {})}
              controlsToggle={false}
              controlsHidden={controls.hidden}
              onControlsHiddenChange={controls.setHidden}
              controlsId={controls.controlsId}
              scrollResults
            />
          }
          {...(secondary ? { secondary } : {})}
        />
      </HeaderSlotContext.Provider>
      </PhoneSearchContext.Provider>
    </div>
  )
}
