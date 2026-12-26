import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { flushSync } from 'react-dom'
import { ArrowLeft, Search, X } from 'lucide-react'
import { readClipboard, usePhoneShellStore } from './phoneShell'
import { RecentSearches } from './RecentSearches'
import './bubble.css'
import { RecordId } from '../components/RecordId'

/**
 * ENC-TSK-U41 (io, direction DOC-F85D2E86889F): the phone's one control surface, a glass bubble at the bottom.
 *
 *  - home:   menu mark, up to three places (the open one shows its name), magnifier
 *  - detail: back, the page's own copy and main actions (portaled into the slot), magnifier
 *  - select: what can be done with the selected rows of a list (portaled into the slot)
 *  - search: field, paste, close, with suggestions directly above
 *
 * It takes everything it shows as props, so it can move into @io-kit/shell unchanged for the other apps.
 */
export interface BubblePlace {
  href: string
  label: string
  icon: ReactNode
  /** Waiting items; 0 or undefined shows no badge. */
  count?: number | undefined
  countLabel?: string
}

export interface BubbleSuggestion {
  id: string
  title: string
  recordId?: string | undefined
  kind?: string | undefined
  href: string
}

export interface BubbleMenuProps {
  /** Changes on every navigation; search closes with it. */
  pathname: string
  markSrc: string
  places: BubblePlace[]
  activeHref: string
  detail: boolean
  menuOpen: boolean
  onMenu: () => void
  onNavigate: (href: string) => void
  onBack: () => void
  suggest: (text: string) => BubbleSuggestion[]
  /** The last texts searched for, newest first. */
  recents: () => string[]
  /** Called with the text once it led somewhere. */
  onSearched: (text: string) => void
  searchHref: (text: string) => string
}

export function BubbleMenu(props: BubbleMenuProps) {
  const { pathname, detail, menuOpen, onNavigate } = props
  const pageSearch = usePhoneShellStore((s) => s.pageSearch)
  const activeFilters = usePhoneShellStore((s) => s.activeFilters)
  const selecting = usePhoneShellStore((s) => s.selecting) && !detail && !menuOpen
  const setDetailSlots = usePhoneShellStore((s) => s.setDetailSlots)
  const setActionsInBubble = usePhoneShellStore((s) => s.setActionsInBubble)
  const [searchingAt, setSearchingAt] = useState<string | null>(null)
  const [text, setText] = useState('')
  const [bar, setBar] = useState<HTMLElement | null>(null)
  const [panel, setPanel] = useState<HTMLElement | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const magnifierRef = useRef<HTMLButtonElement>(null)
  const listId = useId()
  const searching = searchingAt === pathname

  useEffect(() => {
    setDetailSlots(bar && panel ? { bar, panel } : null)
    return () => setDetailSlots(null)
  }, [bar, panel, setDetailSlots])

  useEffect(() => {
    setActionsInBubble(detail)
    return () => setActionsInBubble(false)
  }, [detail, setActionsInBubble])

  // A search page shows its own field in this place, as the same bubble.
  if (pageSearch?.isOpen) return null

  const openSearch = () => {
    if (pageSearch) {
      pageSearch.open()
      return
    }
    // iOS opens the keyboard only for a focus made inside the tap, so the field must exist before this returns.
    flushSync(() => {
      setText('')
      setSearchingAt(pathname)
    })
    inputRef.current?.focus({ preventScroll: true })
  }
  const closeSearch = () => {
    flushSync(() => setSearchingAt(null))
    magnifierRef.current?.focus({ preventScroll: true })
  }
  const go = (href: string, searched?: string) => {
    if (searched) props.onSearched(searched)
    setSearchingAt(null)
    onNavigate(href)
  }
  const query = text.trim()

  if (searching) {
    const rows = query ? props.suggest(query) : []
    const submit = (event: FormEvent) => {
      event.preventDefault()
      if (query) go(props.searchHref(query), query)
    }
    const paste = async () => {
      const pasted = await readClipboard()
      if (pasted) setText(pasted)
      inputRef.current?.focus({ preventScroll: true })
    }
    return (
      <div className="ev2-dock">
        {query ? (
          <div className="ev2-dock__panel ev2-glass" id={listId}>
            <p className="ev2-dock__heading">Results</p>
            <ul className="ev2-dock__list">
              {rows.map((row) => (
                <li key={row.id}>
                  <button type="button" className="ev2-dock__row" onClick={() => go(row.href, query)}>
                    <span className="ev2-dock__title">{row.title}</span>
                    <span className="ev2-dock__meta">
                      {row.recordId ? <RecordId id={row.recordId} className="ev2-dock__id" nested /> : null}
                      {row.kind ? <span>{row.kind}</span> : null}
                    </span>
                  </button>
                </li>
              ))}
              <li>
                <button type="button" className="ev2-dock__row" onClick={() => go(props.searchHref(query), query)}>
                  <span className="ev2-dock__title">See all results</span>
                </button>
              </li>
            </ul>
          </div>
        ) : (
          <RecentSearches texts={props.recents()} onChoose={(recent) => go(props.searchHref(recent), recent)} onDismiss={closeSearch} />
        )}
        <form
          className="ev2-bubble ev2-bubble--search ev2-glass"
          role="search"
          onSubmit={submit}
          onKeyDown={(event) => {
            if (event.key === 'Escape') closeSearch()
          }}
        >
          <Search className="ev2-bubble__lead" aria-hidden="true" />
          <input
            ref={inputRef}
            className="ev2-bubble__field"
            type="text"
            aria-label="Search records"
            aria-controls={listId}
            placeholder="Search records"
            enterKeyHint="search"
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
          <button type="button" className="ev2-bubble__btn ev2-bubble__pill" onClick={() => void paste()}>
            Paste
          </button>
          <button type="button" className="ev2-bubble__btn" aria-label="Close search" onClick={closeSearch}>
            <X className="ev2-bubble__small" aria-hidden="true" />
          </button>
        </form>
      </div>
    )
  }

  if (selecting) {
    return (
      <div className="ev2-dock">
        <div className="ev2-dock__slot" ref={setPanel} />
        <div className="ev2-bubble ev2-glass" role="toolbar" aria-label="Selected">
          <div className="ev2-bubble__slot" ref={setBar} />
        </div>
      </div>
    )
  }

  return (
    <div className="ev2-dock">
      {detail ? <div className="ev2-dock__slot" ref={setPanel} /> : null}
      <nav className="ev2-bubble ev2-glass" aria-label="Main">
        {detail && !menuOpen ? (
          <button type="button" className="ev2-bubble__btn ev2-bubble__back" aria-label="Back" onClick={props.onBack}>
            <ArrowLeft aria-hidden="true" />
            <span className="ev2-bubble__backword">Back</span>
          </button>
        ) : (
          <button
            type="button"
            className="ev2-bubble__btn ev2-bubble__btn--mark"
            aria-label={menuOpen ? 'Close menu' : 'Menu'}
            aria-expanded={menuOpen}
            onClick={props.onMenu}
          >
            {menuOpen ? <X aria-hidden="true" /> : <img src={props.markSrc} alt="" />}
          </button>
        )}
        {detail ? (
          <div className="ev2-bubble__slot" ref={setBar} />
        ) : (
          <>
            {props.places.map((place) => {
              const active = place.href === props.activeHref
              const waiting = place.count ? `, ${place.count} ${place.countLabel ?? 'waiting'}` : ''
              return (
                <button
                  key={place.href}
                  type="button"
                  className="ev2-bubble__btn ev2-bubble__btn--place"
                  aria-label={`${place.label}${waiting}`}
                  aria-current={active ? 'page' : undefined}
                  onClick={() => go(place.href)}
                >
                  {place.icon}
                  {active ? <span className="ev2-bubble__name">{place.label}</span> : null}
                  {place.count ? <span className="ev2-bubble__count">{place.count > 99 ? '99+' : place.count}</span> : null}
                </button>
              )
            })}
            <span className="ev2-bubble__space" />
          </>
        )}
        <button
          ref={magnifierRef}
          type="button"
          className="ev2-bubble__btn"
          aria-label={activeFilters > 0 ? `Search, ${activeFilters} active` : 'Search'}
          onClick={openSearch}
        >
          <Search aria-hidden="true" />
          {activeFilters > 0 ? <span className="ev2-bubble__count">{activeFilters}</span> : null}
        </button>
      </nav>
    </div>
  )
}
