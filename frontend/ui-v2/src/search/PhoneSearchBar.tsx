import { useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronDown, Search, SlidersHorizontal, X } from 'lucide-react'
import { fieldOf } from '@io-kit/search'
import type { IndexRow, PropertyDef, Query, Token } from '@io-kit/search'
import type { FilterInputProps, SortOption } from '@io-kit/search-ui'
import { Button } from '../design-system'
import { PhoneSheet } from '../shell/PhoneSheet'
import { RecentSearches } from '../shell/RecentSearches'
import { STATUS_ROLES, statusRole } from '../status/statusRole'
import { recentSearches, rememberSearch } from './recentSearches'
import { readClipboard, typeInto, usePhoneShellStore } from '../shell/phoneShell'

/**
 * ENC-TSK-U41 (design hand-back DOC-3B0EBD88F202): a search page's bubble on phones.
 *
 *  - one row: the field, filters, paste, close
 *  - with filters on, a row above it: how many, how many records are left, clear
 *  - the filter sheet, which also holds the sort
 *
 * Saved filters, dates and every other property stay in the kit's own sheet, one tap further ("More filters").
 */
export interface PhoneSearch {
  /** The field stays mounted while it is out of sight, so the last searches ask here whether it shows. */
  isOpen: boolean
  close: () => void
  rows: readonly IndexRow[]
  sortOptions: SortOption[]
  sortId: string
  onSortChange: (id: string) => void
}

/** The groups of the sheet, by property; a page that lacks the property, or its values, lacks the group. */
const CHIP_GROUPS = ['record_type', 'status']
const SELECT_GROUP = 'project_id'
const SEGMENT_GROUP = 'priority'
/** A status list runs to dozens; the rarer ones are under "More filters". */
const CHIPS_SHOWN = 8

/** The boards' order: the record types as listed, statuses from not started to done. */
const TYPE_ORDER = ['task', 'issue', 'feature', 'plan', 'lesson', 'document']
const placeOf = (key: string, value: string) => {
  const place = key === 'record_type' ? TYPE_ORDER.indexOf(value) : STATUS_ROLES.indexOf(statusRole(undefined, value))
  return place < 0 ? TYPE_ORDER.length : place
}

const isFreeText = (token: Token) => !token.propertyKey
const words = (value: string) => {
  if (value === 'pr') return 'PR'
  const text = value.replace(/[-_]+/g, ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}
const valuesOf = (token: Token): string[] =>
  Array.isArray(token.value)
    ? token.value.map(String)
    : typeof token.value === 'object'
      ? []
      : String(token.value).split(',').map((value) => value.trim())
const isChoice = (token: Token, key: string) => token.propertyKey === key && (token.operator === '=' || token.operator === 'in')

/** The values chosen for one property. */
export const chosenFor = (query: Query, key: string): string[] =>
  query.tokens.filter((token) => isChoice(token, key)).flatMap(valuesOf)

/** The query with exactly these values chosen for one property; everything else in it is kept. */
export function withChosen(query: Query, key: string, values: string[]): Query {
  const rest = query.tokens.filter((token) => !isChoice(token, key))
  if (values.length === 0) return { ...query, tokens: rest }
  return { ...query, tokens: [...rest, { propertyKey: key, operator: '=', value: values.length === 1 ? values[0]! : values }] }
}

/** Every value of a property in the whole collection, most used first, so a chip never vanishes once another is on. */
function valuesIn(rows: readonly IndexRow[], key: string): string[] {
  const counts = new Map<string, number>()
  for (const row of rows) {
    const field = fieldOf(row, key)
    for (const value of Array.isArray(field) ? field : [field]) {
      if (value !== undefined && value !== null && value !== '') counts.set(String(value), (counts.get(String(value)) ?? 0) + 1)
    }
  }
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([value]) => value)
}

const resultsLabel = (count: number) => `${count.toLocaleString('en-US')} ${count === 1 ? 'result' : 'results'}`

function Group({ label, action, children }: { label: string; action?: ReactNode; children: ReactNode }) {
  return (
    <div className="ev2-pfs__group" role="group" aria-label={label}>
      <span className="ev2-pfs__label">{label}{action}</span>
      {children}
    </div>
  )
}

/** The phone's own picker behind the app's look: the arrow is drawn here, iOS drops its own from a styled select. */
function Picker({ label, value, onChoose, children }: { label: string; value: string; onChoose: (value: string) => void; children: ReactNode }) {
  return (
    <span className="ev2-pfs__picker">
      <select className="ev2-pfs__select" aria-label={label} value={value} onChange={(event) => onChoose(event.target.value)}>
        {children}
      </select>
      <ChevronDown aria-hidden="true" />
    </span>
  )
}

function FilterSheet({
  search,
  properties,
  query,
  onQueryChange,
  onClear,
  onMore,
  onClose,
}: Pick<FilterInputProps, 'properties' | 'query' | 'onQueryChange'> & {
  search: PhoneSearch
  onClear: () => void
  onMore: () => void
  onClose: () => void
}) {
  const count = usePhoneShellStore((s) => s.resultCount)
  const groupOf = (key: string): { property: PropertyDef; values: string[]; chosen: string[] } | null => {
    const property = properties.find((p) => p.key === key)
    const values = property ? valuesIn(search.rows, key) : []
    return property && values.length > 0 ? { property, values, chosen: chosenFor(query, key) } : null
  }
  const choose = (key: string, values: string[]) => onQueryChange(withChosen(query, key, values))
  const project = groupOf(SELECT_GROUP)
  const priority = groupOf(SEGMENT_GROUP)
  const ownKeys = [...CHIP_GROUPS, SELECT_GROUP, SEGMENT_GROUP]
  const others = query.tokens.filter((token) => !ownKeys.some((key) => isChoice(token, key)))

  const chips = (key: string) => {
    const group = groupOf(key)
    if (!group) return null
    const shown = [...new Set([...group.values.slice(0, CHIPS_SHOWN), ...group.chosen])].sort((a, b) => placeOf(key, a) - placeOf(key, b))
    return (
      <Group key={key} label={group.property.label}>
        <div className="ev2-pfs__chips">
          {shown.map((value) => {
            const on = group.chosen.includes(value)
            return (
              <button
                key={value}
                type="button"
                className="ev2-pfs__chip"
                aria-pressed={on}
                onClick={() => choose(key, on ? group.chosen.filter((v) => v !== value) : [...group.chosen, value])}
              >
                {on ? <Check aria-hidden="true" /> : null}
                {words(value)}
              </button>
            )
          })}
        </div>
      </Group>
    )
  }

  return (
    <PhoneSheet
      title="Filters and sort"
      onClose={onClose}
      footer={
        <>
          <Button disabled={query.tokens.length === 0} onClick={onClear}>Clear</Button>
          <Button variant="primary" onClick={onClose}>{`Show ${resultsLabel(count)}`}</Button>
        </>
      }
    >
      <div className="ev2-pfs">
        {chips('record_type')}
        {project ? (
          <Group label={project.property.label}>
            <Picker
              label={project.property.label}
              value={project.chosen.length > 1 ? 'several' : (project.chosen[0] ?? '')}
              onChoose={(value) => choose(SELECT_GROUP, value ? [value] : [])}
            >
              <option value="">Every project</option>
              {project.chosen.length > 1 ? <option value="several" disabled>{`${project.chosen.length} projects`}</option> : null}
              {[...project.values].sort((a, b) => a.localeCompare(b)).map((value) => <option key={value} value={value}>{value}</option>)}
            </Picker>
          </Group>
        ) : null}
        {chips('status')}
        {priority ? (
          <Group label={priority.property.label}>
            <div className="ev2-pfs__segments">
              {['', ...[...priority.values].sort((a, b) => a.localeCompare(b))].map((value) => (
                <button
                  key={value}
                  type="button"
                  className="ev2-pfs__segment"
                  aria-pressed={value === '' ? priority.chosen.length === 0 : priority.chosen.includes(value)}
                  onClick={() => choose(SEGMENT_GROUP, value === '' ? [] : [value])}
                >
                  {value === '' ? 'Any' : value}
                </button>
              ))}
            </div>
          </Group>
        ) : null}
        {/* Beside the label, so the sheet is no taller than drawn. */}
        <Group label="Sort by" action={<button type="button" className="ev2-pfs__more" onClick={onMore}>More filters</button>}>
          <Picker label="Sort by" value={search.sortId} onChoose={search.onSortChange}>
            {search.sortOptions.map((option) => <option key={option.id} value={option.id}>{option.label}</option>)}
          </Picker>
        </Group>
        {others.length > 0 ? (
          <Group label="Also on">
            <div className="ev2-pfs__chips">
              {others.map((token, index) => {
                const label = properties.find((p) => p.key === token.propertyKey)?.label
                const range = typeof token.value === 'object' && !Array.isArray(token.value)
                const text = range ? (label ?? 'Range') : `${label ? `${label} ` : ''}${valuesOf(token).join(', ')}`
                return (
                  <button
                    key={`${index}-${text}`}
                    type="button"
                    className="ev2-pfs__chip"
                    aria-label={`Remove ${text}`}
                    onClick={() => onQueryChange({ ...query, tokens: query.tokens.filter((t) => t !== token) })}
                  >
                    {text}
                    <X aria-hidden="true" />
                  </button>
                )
              })}
            </div>
          </Group>
        ) : null}
      </div>
    </PhoneSheet>
  )
}

export function PhoneSearchBar({ search, field, filter }: { search: PhoneSearch; field: ReactNode; filter: FilterInputProps }) {
  const { query, properties, onQueryChange } = filter
  const count = usePhoneShellStore((s) => s.resultCount)
  const [sheet, setSheet] = useState(false)
  const rootRef = useRef<HTMLDivElement>(null)
  const on = query.tokens.length
  const filters = query.tokens.filter((token) => !isFreeText(token)).reduce((sum, token) => sum + Math.max(1, valuesOf(token).length), 0)

  // What was typed is remembered when it is left: by closing, clearing, or opening a result. Not letter by letter.
  const typed = query.tokens.filter(isFreeText).flatMap(valuesOf).join(' ')
  const typedRef = useRef(typed)
  useEffect(() => {
    typedRef.current = typed
  }, [typed])
  useEffect(() => () => rememberSearch(typedRef.current), [])
  const [shell, setShell] = useState<Element | null>(null)
  useEffect(() => setShell(rootRef.current?.closest('.ev2-shell') ?? document.body), [])

  // The kit's own Filter and Clear buttons are in the row under this one, hidden on phones (searchSplit.css): Clear also
  // lets go of a saved filter, and Filter opens the sheet with saved filters, dates and every property.
  const kitButton = (which: 'filter' | 'clear') => {
    const buttons = rootRef.current?.closest('.io-search__controls')?.querySelectorAll<HTMLButtonElement>('.io-search__row2 > button')
    return which === 'filter' ? buttons?.[0] : buttons?.[buttons.length - 1]
  }
  const clear = () => {
    rememberSearch(typed)
    kitButton('clear')?.click()
  }
  const close = () => {
    rememberSearch(typed)
    search.close()
  }
  const paste = async () => {
    const input = rootRef.current?.querySelector('input')
    const text = await readClipboard()
    if (!input) return
    if (text) typeInto(input, text)
    input.focus({ preventScroll: true })
  }
  // Every chosen value counts, as in the sheet: two types and a status are three filters. Typed text is no filter.
  const summary = filters === 0
    ? `“${query.tokens.flatMap(valuesOf).join(' ')}”`
    : `${filters} ${filters === 1 ? 'filter' : 'filters'} on`

  return (
    <div className="ev2-phone-search" ref={rootRef}>
      {on > 0 ? (
        <div className="ev2-phone-search__row">
          <button
            type="button"
            className="ev2-bubble__btn ev2-phone-search__on"
            aria-label={`Filters and sort, ${summary}`}
            aria-haspopup="dialog"
            onClick={() => setSheet(true)}
          >
            <SlidersHorizontal className="ev2-bubble__small" aria-hidden="true" />
            <span className="ev2-bubble__pilltext">{summary}</span>
          </button>
          <span className="ev2-phone-search__count">{resultsLabel(count)}</span>
          <button type="button" className="ev2-bubble__btn ev2-phone-search__clear" onClick={clear}>Clear</button>
        </div>
      ) : null}
      <div className="ev2-phone-search__row">
        <Search className="ev2-bubble__lead" aria-hidden="true" />
        {field}
        {on > 0 ? null : (
          <button
            type="button"
            className="ev2-bubble__btn"
            aria-label="Filters and sort"
            aria-haspopup="dialog"
            onClick={() => setSheet(true)}
          >
            <SlidersHorizontal className="ev2-bubble__small" aria-hidden="true" />
          </button>
        )}
        <button type="button" className="ev2-bubble__btn ev2-bubble__pill" onClick={() => void paste()}>Paste</button>
        <button type="button" className="ev2-bubble__btn" aria-label="Close search" onClick={close}>
          <X className="ev2-bubble__small" aria-hidden="true" />
        </button>
      </div>
      {search.isOpen && on === 0 && !sheet && shell
        ? createPortal(
            <div className="ev2-dock ev2-dock--over-search">
              <RecentSearches
                texts={recentSearches()}
                onChoose={(text) => {
                  const input = rootRef.current?.querySelector('input')
                  if (input) typeInto(input, text)
                }}
                onDismiss={close}
              />
            </div>,
            shell,
          )
        : null}
      {sheet ? (
        <FilterSheet
          search={search}
          properties={properties}
          query={query}
          onQueryChange={onQueryChange}
          onClear={clear}
          onMore={() => {
            setSheet(false)
            kitButton('filter')?.click()
          }}
          onClose={() => setSheet(false)}
        />
      ) : null}
    </div>
  )
}
