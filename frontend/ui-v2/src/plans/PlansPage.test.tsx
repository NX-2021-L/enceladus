import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { PlansPage } from './PlansPage'
import { buildDemoCorpus, DEMO_NOW, demoPlan } from './__fixtures__/demoCorpus'
import type { PlansRow } from './planView'
import { WAVE_OVERRIDE_STORAGE_KEY, createWaveOverrideStore, type WaveOverrideStore } from './waveOverrides'

/**
 * ENC-TSK-S98-0B (ENC-PLN-108 W3.2): the Plans page rendered from the W3.1 golden fixtures.
 *
 * AC-1 is checked STRUCTURALLY: the canvas's class names, nesting, data-state / data-open / data-role attributes and ARIA are
 * asserted below, and the container-query boundaries are checked by cascading plans.css at each width in plans.css.test.ts.
 * No pixel is compared: jsdom lays nothing out, so a visual match with the artboard at 390px and at desktop width is
 * unverified here.
 */
vi.mock('@tanstack/react-query', () => ({ useQuery: () => ({ data: [] }) }))
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, className, params }: { children: unknown; className?: string; params?: { id?: string } }) => (
    <a href={`#${params?.id ?? ''}`} className={className}>
      {children as never}
    </a>
  ),
}))
vi.mock('../api/projectRegistry', () => ({ projectRegistryQueryOptions: {} }))
vi.mock('../routes/recordLink', () => ({ resolveRecordTarget: (id: string) => ({ to: '/t', params: { id } }) }))

const memory = () => {
  const data = new Map<string, string>()
  return { data, getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v) }
}

let container: HTMLDivElement
let root: Root
beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
})
afterEach(() => {
  act(() => root.unmount())
  container.remove()
  window.localStorage.removeItem(WAVE_OVERRIDE_STORAGE_KEY)
})

const show = (corpus: readonly PlansRow[], store: WaveOverrideStore, extra: Partial<Parameters<typeof PlansPage>[0]> = {}) =>
  act(() => root.render(<PlansPage corpus={corpus} now={DEMO_NOW} asOf={DEMO_NOW} overrideStore={store} {...extra} />))
const q = <T extends Element = HTMLElement>(sel: string, from: ParentNode = container): T => {
  const el = from.querySelector<T>(sel)
  if (!el) throw new Error(`missing ${sel}`)
  return el
}
const qa = (sel: string, from: ParentNode = container): HTMLElement[] => [...from.querySelectorAll<HTMLElement>(sel)]
const click = (el: Element) => act(() => (el as HTMLElement).click())
const waveRow = (card: ParentNode, tag: string): HTMLElement => {
  const row = qa('.pl-wave', card).find((r) => r.querySelector('.pl-wtag')?.textContent === tag)
  if (!row) throw new Error(`no wave ${tag}`)
  return row
}
const toggleOf = (card: ParentNode, tag: string) => q<HTMLButtonElement>('.pl-toggle', waveRow(card, tag))
const bodyOf = (card: ParentNode, tag: string) => waveRow(card, tag).nextElementSibling as HTMLElement
/** Tag and class tree, without text, ids or styles: what a layout would see. */
const skeleton = (el: Element): string => `${el.tagName.toLowerCase()}.${[...el.classList].join('.')}[${[...el.children].map(skeleton).join(',')}]`

describe('structure of Main.dc.html (acceptance criterion 1, structural)', () => {
  it('draws the header: PageHeader with the count, freshness in Pacific, the refresh control and the project filter', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const head = q('.pl > .pl-head')
    expect(q('.pl-head__title [data-page-header] h1', head).textContent).toBe('Plans (10)')
    expect(q('.pl-tools .pl-fresh', head).textContent).toBe('current as of 16:00:00 PST')
    expect(q('.pl-fresh', head).title).toBe('Corpus lastSeededAt: moves on every heal')
    expect(q('.pl-tools button.pl-iconbtn', head).getAttribute('aria-label')).toBe('Refresh the corpus')
    expect(q('.pl-tools .pl-filter .ev2-select__value', head).textContent).toBe('All projects')
  })

  it('draws the legend as a labelled list of ten marks, the bar colours by status (ENC-TSK-T55)', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const legend = q('ul.pl-legend')
    expect(legend.getAttribute('aria-label')).toBe('How to read a lane')
    const items = qa('li', legend)
    expect(items.map((li) => li.textContent)).toEqual([
      'Created',
      'Not started, waiting for checkout',
      'In progress',
      'In PR',
      'Coding updates',
      'Checked out to closed',
      'Closed',
      'Superseded',
      'Wave window',
      'Folded idle gap',
    ])
    expect(items.map((li) => q('.pl-key > span', li).className)).toEqual(['pl-c', 'pl-wait', 'pl-work', 'pl-work', 'pl-work', 'pl-work', 'pl-z', 'pl-z', 'pl-band', 'pl-gap'])
    // The not-started key is the dashed (open) wait line, as on a lane.
    expect(q('.pl-key > .pl-wait').dataset.open).toBe('true')
    expect(qa('.pl-key > .pl-work').map((m) => [m.dataset.role, m.dataset.open])).toEqual([
      ['active', 'true'],
      ['waiting', 'true'],
      ['caution', 'true'],
      ['done', undefined],
    ])
  })

  it('draws one section.pl-card per plan with its id as anchor and label, newest first, and no entry animation class', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const cards = qa('.pl-list > section.pl-card')
    expect(cards).toHaveLength(10)
    expect(cards.slice(0, 3).map((c) => c.id)).toEqual(['ENC-PLN-106', 'FIN-PLN-009', 'INT-PLN-031'])
    expect(cards.every((c) => c.getAttribute('aria-label') === c.id)).toBe(true)
    // pl-enter is the W4 entry animation, put on an ADDED card by the change set; a cold load carries none.
    expect(container.querySelector('.pl-enter')).toBeNull()
  })

  it('draws the card: id link with copy button, project, created time, title, status pill, the plan sentence (P-6, P-7)', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const card = q('#FIN-PLN-009')
    expect([...card.children].map((c) => c.className)).toEqual(['pl-card__top', 'pl-card__title', 'pl-card__chips', 'pl-lanes'])
    const top = q('.pl-card__top', card)
    expect(q('a.enc-id', top).textContent).toBe('FIN-PLN-009')
    expect(q('a.enc-id', top).nextElementSibling?.getAttribute('aria-label')).toBe('Copy FIN-PLN-009')
    // ENC-TSK-T53 (P-5): the project is plain mono text, not a coloured tag.
    expect(q('.pl-proj', top).textContent).toBe('finance')
    expect(top.querySelector('.enc-tag')).toBeNull()
    expect(q('time', top).textContent).toBe('created Nov 13 15:31 PST')
    expect(q('h2.pl-card__title', card).textContent).toContain('FIN-PLN-009')
    const chips = q('.pl-card__chips', card)
    expect([q('.enc-pill', chips).dataset.role, q('.enc-pill', chips).textContent]).toEqual(['active', 'started'])
    expect(q('p.pl-sum', chips).textContent).toBe('15 tree tasks in 5 waves, 9 closed. First creation to last event: 17h 54m. Median leaf wait 24m, work 13m.')
    expect(qa('p.pl-sum b', chips)).toHaveLength(6)
  })

  it('draws the lanes: overlay, axis row, then each wave header followed by its body', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const lanes = q('#FIN-PLN-009 .pl-lanes')
    expect([...lanes.children].map((c) => c.className)).toEqual([
      'pl-over',
      'pl-row pl-axis',
      ...Array.from({ length: 5 }, () => ['pl-row pl-wave', 'pl-body']).flat(),
    ])
    const over = q('.pl-over', lanes)
    expect(over.getAttribute('aria-hidden')).toBe('true')
    expect(qa('.pl-grid', over).length).toBeGreaterThan(0)
    expect(qa('.pl-gap', over)).toHaveLength(3)
    expect(qa('.pl-now', over)).toHaveLength(1)
    const axis = q('.pl-axis', lanes)
    expect([...axis.children].map((c) => c.className)).toEqual(['pl-lab', 'pl-track', 'pl-dur'])
    expect(q('.pl-lab', axis).textContent).toBe('Wave / task')
    expect(q('.pl-track', axis).getAttribute('aria-hidden')).toBe('true')
    expect(qa('.pl-day', axis).map((d) => d.textContent)).toEqual(['Nov 13', 'Nov 14', 'now'])
    expect(qa('.pl-day', axis).map((d) => [d.style.left, d.style.right])).toEqual([['0%', ''], ['46.5%', ''], ['', '0px']])
    expect(qa('.pl-tick', axis).map((t) => t.textContent)).toEqual(['16:00', '3h 18m', '20:00', '8h 2m', '06:00', '08:00', '4d 6h'])
    expect(qa('.pl-tick[data-fold="true"]', axis)).toHaveLength(3)
    expect(qa('.pl-dur span', axis).map((s) => s.textContent)).toEqual(['wait', 'work'])
  })

  it('draws a wave header: toggle button (chevron, tag), mono tally, parent, title, band on the track, tally and window in the last column', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const card = q('#ENC-PLN-106')
    const row = waveRow(card, 'W0')
    expect(row.className).toBe('pl-row pl-wave')
    expect(row.dataset.state).toBe('done')
    expect([...row.children].map((c) => c.className)).toEqual(['pl-lab', 'pl-track', 'pl-dur'])
    const lab = q('.pl-lab', row)
    // ENC-TSK-T53 (P-5): no pill inside a row; the tally is mono text, shown in the label until the 880 px column shows it.
    expect([...lab.children].map((c) => c.getAttribute('class'))).toEqual(['pl-toggle', 'pl-pie', 'pl-tally pl-tally--lab', 'enc-record-link-copyable', 'pl-ttl'])
    expect(row.querySelector('.enc-pill')).toBeNull()
    const button = q<HTMLButtonElement>('button.pl-toggle', lab)
    expect(button.type).toBe('button')
    expect(button.getAttribute('aria-expanded')).toBe('false')
    expect(button.getAttribute('aria-label')).toBe('Expand wave W0, done, 1 of 1 closed')
    expect([...button.children].map((c) => c.tagName.toLowerCase() + '.' + c.getAttribute('class'))).toEqual(['svg.pl-chev', 'span.pl-wtag'])
    expect(q('svg.pl-chev', button).getAttribute('aria-hidden')).toBe('true')
    expect(q('a.enc-id', lab).getAttribute('href')).toBe('#ENC-TSK-S59')
    expect(row.dataset.tagId).toBeUndefined()
    expect(q('.pl-ttl', lab).textContent).toBe('DS v1.1 W0 -- Baseline and decisions')
    expect([q('.pl-tally--lab', lab).textContent, q('.pl-tally--lab', lab).dataset.complete]).toEqual(['1/1', 'true'])
    expect(q('.pl-track .pl-band', row).dataset.open).toBeUndefined()
    expect(qa('.pl-dur span', row).map((s) => s.textContent)).toEqual(['1/1', '23m'])
    expect(q('.pl-dur .pl-tally', row).dataset.complete).toBe('true')
  })

  it('draws the share of closed tasks as a pie on every wave row: nothing at 0, full and marked only when all are closed (ENC-TSK-V12)', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const rows = qa('.pl-wave')
    const seen = new Set<string>()
    for (const row of rows) {
      const [closed, total] = (q('.pl-tally--lab', row).textContent as string).split('/').map(Number) as [number, number]
      const pie = q('.pl-lab > svg.pl-pie', row)
      expect(pie.getAttribute('aria-hidden')).toBe('true')
      const wedge = pie.querySelector('.pl-pie__wedge')
      const full = total > 0 && closed === total
      expect(pie.getAttribute('data-complete')).toBe(full ? 'true' : null)
      if (closed === 0) expect(wedge).toBeNull()
      else if (full) expect(wedge?.hasAttribute('stroke-dasharray')).toBe(false)
      else {
        expect(wedge?.getAttribute('pathLength')).toBe('100')
        const [dash, rest] = (wedge?.getAttribute('stroke-dasharray') as string).split(' ').map(Number) as [number, number]
        expect(dash).toBeCloseTo((closed / total) * 100, 6)
        expect(rest).toBe(100)
      }
      seen.add(closed === 0 ? 'empty' : full ? 'full' : 'part')
    }
    expect([...seen].sort()).toEqual(['empty', 'full', 'part'])
  })

  it('gives a tag that is the ID of the wave\'s own task a copy button and does not write the ID twice (ENC-TSK-V15, ENC-FTR-151)', async () => {
    const writeText = vi.fn(async () => undefined)
    vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }))
    // Without wave tokens in the titles, a wave has only its own task's ID to go by.
    const corpus = buildDemoCorpus().map((r) => ({ ...r, title: `Row ${r.record_id}`, ...('wave' in r ? { wave: null } : {}) })) as PlansRow[]
    show(corpus, createWaveOverrideStore(() => null))
    const rows = qa('.pl-wave').filter((r) => /-TSK-/.test(q('.pl-wtag', r).textContent as string))
    expect(rows.length).toBeGreaterThan(0)
    for (const row of rows) {
      const id = q('.pl-wtag', row).textContent as string
      expect(row.dataset.tagId).toBe('true')
      expect([...q('.pl-lab', row).children].map((c) => c.getAttribute('class'))).toEqual(['pl-toggle', 'pl-pie', 'pl-tally pl-tally--lab', 'ev2-copy', 'pl-ttl'])
      expect(row.querySelector('.enc-id')).toBeNull()
      expect(q('.ev2-copy', row).dataset.copyId).toBe(id)
    }
    const row = rows[0] as HTMLElement
    const open = q('.pl-toggle', row).getAttribute('aria-expanded')
    await act(async () => q('.ev2-copy', row).click())
    expect(writeText).toHaveBeenCalledWith(q('.pl-wtag', row).textContent)
    expect(q('.pl-toggle', row).getAttribute('aria-expanded')).toBe(open)
    vi.unstubAllGlobals()
  })

  it('draws a task lane: wait line, work bar by status role, creation ring, close dot, durations', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const card = q('#FIN-PLN-009')
    const lane = (id: string) => qa('.pl-task', card).find((r) => r.querySelector('.pl-lab .enc-id')?.textContent === id) as HTMLElement
    const closed = lane('FIN-TSK-259')
    expect([...closed.children].map((c) => c.className)).toEqual(['pl-lab', 'pl-track', 'pl-dur'])
    expect([...q('.pl-lab', closed).children].map((c) => c.className)).toEqual(['enc-record-link-copyable', 'pl-ttl'])
    expect([...q('.pl-track', closed).children].map((c) => c.className)).toEqual(['pl-wait', 'pl-work', 'pl-c', 'pl-z'])
    expect(q('.pl-work', closed).dataset.role).toBe('done')
    expect(q('.pl-work', closed).dataset.open).toBeUndefined()
    expect(qa('.pl-dur span', closed).map((s) => s.textContent)).toEqual(['40m', '5h 23m'])
    // ENC-TSK-T53 (P-8): the page tooltip replaces the native title attribute.
    expect(closed.hasAttribute('title')).toBe(false)

    const inFlight = lane('FIN-TSK-261')
    expect([...q('.pl-track', inFlight).children].map((c) => c.className)).toEqual(['pl-wait', 'pl-work', 'pl-c'])
    expect([q('.pl-work', inFlight).dataset.role, q('.pl-work', inFlight).dataset.open]).toEqual(['active', 'true'])
    expect(qa('.pl-dur span', inFlight).map((s) => s.textContent)).toEqual(['1h 7m', 'open'])

    const waiting = lane('FIN-TSK-266')
    expect([...q('.pl-track', waiting).children].map((c) => [c.className, (c as HTMLElement).dataset.open])).toEqual([['pl-wait', 'true'], ['pl-c', undefined]])
  })

  it('draws a checked-out task without stamps as a ring and its status pill, as States.dc.html does', () => {
    const rows: PlansRow[] = [
      { item_id: 'SYN-PLN-001', record_type: 'plan', title: 'Synthetic', project_id: 'synthetic', status: 'started', created_at: '2026-11-10T00:00:00Z', objectives_set: ['SYN-TSK-1'] },
      { item_id: 'SYN-TSK-1', record_type: 'task', title: 'W1 before the backfill', status: 'in-progress', created_at: '2026-11-10T01:00:00Z' },
    ]
    show(rows, createWaveOverrideStore(() => null))
    const lane = q('.pl-task')
    expect([...q('.pl-lab', lane).children].map((c) => c.className)).toEqual(['enc-record-link-copyable', 'pl-ttl', 'enc-pill'])
    expect([q('.pl-lab .enc-pill', lane).dataset.role, q('.pl-lab .enc-pill', lane).textContent]).toEqual(['active', 'in progress'])
    expect([...q('.pl-track', lane).children].map((c) => c.className)).toEqual(['pl-c'])
    expect(q('.pl-wave').dataset.state).toBe('active')
  })

  it('draws the plan chips (D-7) and the objectives outside the corpus', () => {
    const { corpus } = demoPlan('FIN-PLN-010')
    const card = q('.pl-card', (() => (show(corpus, createWaveOverrideStore(() => null)), container))())
    expect(qa('.pl-card__chips .enc-tag[data-kind="code"]', card).map((t) => t.textContent)).toEqual(['FIN-FTR-027', 'FIN-FTR-028'])
    const gone = corpus.filter((r) => r.item_id !== 'FIN-FTR-027')
    show(gone, createWaveOverrideStore(() => null))
    expect(qa('.pl-card__chips .enc-tag').map((t) => t.textContent)).toEqual(['FIN-FTR-028'])
    expect(q('.pl-card__chips .pl-absent').textContent).toBe('1 objective is outside the corpus')
  })

  it('has the same markup at a phone width and at a desktop width: the layout switch is the container query, not the DOM', () => {
    const phone = document.createElement('div')
    phone.style.width = '342px'
    const desktop = document.createElement('div')
    desktop.style.width = '1072px'
    document.body.append(phone, desktop)
    const a = createRoot(phone)
    const b = createRoot(desktop)
    const store = () => createWaveOverrideStore(() => null)
    act(() => a.render(<PlansPage corpus={buildDemoCorpus()} now={DEMO_NOW} asOf={DEMO_NOW} overrideStore={store()} />))
    act(() => b.render(<PlansPage corpus={buildDemoCorpus()} now={DEMO_NOW} asOf={DEMO_NOW} overrideStore={store()} />))
    expect(skeleton(q('.pl', phone))).toBe(skeleton(q('.pl', desktop)))
    // Every row carries all three cells at both widths; below 880px of card the third is display: none in CSS.
    for (const host of [phone, desktop]) {
      expect(qa('.pl-row', host).every((r) => [...r.children].map((c) => c.className).join('|') === 'pl-lab|pl-track|pl-dur')).toBe(true)
    }
    act(() => a.unmount())
    act(() => b.unmount())
    phone.remove()
    desktop.remove()
  })
})

describe('collapse and default rules (R7 to R10)', () => {
  it('opens a hot wave of a started plan and collapses the rest, with the body inert while closed', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const card = q('#FIN-PLN-009')
    const view = ['W0', 'W1', 'W2', 'W3', 'none'].map((t) => [t, toggleOf(card, t).getAttribute('aria-expanded'), bodyOf(card, t).dataset.open, bodyOf(card, t).hasAttribute('inert')])
    expect(view).toEqual([
      ['W0', 'false', 'false', true],
      ['W1', 'true', 'true', false],
      ['W2', 'true', 'true', false],
      ['W3', 'false', 'false', true],
      ['none', 'true', 'true', false],
    ])
    expect(toggleOf(card, 'W1').getAttribute('aria-label')).toBe('Collapse wave W1, active, 2 of 3 closed')
    expect(toggleOf(card, 'W1').getAttribute('aria-controls')).toBe(bodyOf(card, 'W1').id)
    expect(q('.pl-band', waveRow(card, 'W1')).dataset.open).toBe('true')
    expect(q('.pl-wave[data-state="todo"]', card)).toBe(waveRow(card, 'W3'))
  })

  it('collapses everything on a drafted plan, whatever is hot (R7), and on a complete one', () => {
    const { plan, corpus } = demoPlan('FIN-PLN-009')
    show(corpus.map((r) => (r === plan ? { ...r, status: 'drafted' } : r)), createWaveOverrideStore(() => null))
    expect(qa('.pl-toggle').map((b) => b.getAttribute('aria-expanded'))).toEqual(['false', 'false', 'false', 'false', 'false'])
    expect(qa('.pl-wave').map((r) => r.dataset.state)).toEqual(['done', 'active', 'active', 'todo', 'active'])
    show(demoPlan('ENC-PLN-106').corpus, createWaveOverrideStore(() => null))
    expect(qa('.pl-toggle').every((b) => b.getAttribute('aria-expanded') === 'false')).toBe(true)
  })
})

describe('the wave toggle (acceptance criterion 3)', () => {
  it('toggles on a click of the button and sets aria-expanded, aria-label and the body together', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => memory()))
    const card = q('#FIN-PLN-009')
    click(toggleOf(card, 'W0'))
    expect(toggleOf(card, 'W0').getAttribute('aria-expanded')).toBe('true')
    expect(toggleOf(card, 'W0').getAttribute('aria-label')).toBe('Collapse wave W0, done, 3 of 3 closed')
    expect([bodyOf(card, 'W0').dataset.open, bodyOf(card, 'W0').hasAttribute('inert')]).toEqual(['true', false])
    click(toggleOf(card, 'W1'))
    expect(toggleOf(card, 'W1').getAttribute('aria-expanded')).toBe('false')
    expect(bodyOf(card, 'W1').hasAttribute('inert')).toBe(true)
  })

  it('does NOT toggle when the wave parent link is clicked: the link is a sibling of the button, above its overlay', () => {
    show(demoPlan('ENC-PLN-106').corpus, createWaveOverrideStore(() => memory()))
    const card = q('#ENC-PLN-106')
    const row = waveRow(card, 'W0')
    const link = q<HTMLAnchorElement>('a.enc-id', row)
    const button = toggleOf(card, 'W0')
    expect(button.contains(link)).toBe(false)
    expect(link.parentElement!.parentElement).toBe(button.parentElement)
    click(link)
    expect(button.getAttribute('aria-expanded')).toBe('false')
    expect(bodyOf(card, 'W0').dataset.open).toBe('false')
    // A click anywhere else on the row lands on the button's ::after overlay, which is the button itself.
    click(button)
    expect(button.getAttribute('aria-expanded')).toBe('true')
    click(link)
    expect(button.getAttribute('aria-expanded')).toBe('true')
  })

  it('does not toggle when a task link or the plan link is clicked, and the copy button is not inside a toggle', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => memory()))
    const card = q('#FIN-PLN-009')
    const before = qa('.pl-toggle', card).map((b) => b.getAttribute('aria-expanded'))
    for (const a of qa('a.enc-id', card)) click(a)
    expect(qa('.pl-toggle', card).map((b) => b.getAttribute('aria-expanded'))).toEqual(before)
    expect(qa('button.pl-toggle', card).every((b) => !b.querySelector('a, button'))).toBe(true)
  })
})

describe('manual toggles persist per device until the wave changes (acceptance criterion 4, ruling D-3)', () => {
  const plan: PlansRow = { item_id: 'SYN-PLN-001', record_type: 'plan', title: 'Synthetic', project_id: 'synthetic', status: 'started', created_at: '2026-11-10T00:00:00Z', objectives_set: ['SYN-TSK-P'] }
  const parent: PlansRow = { item_id: 'SYN-TSK-P', record_type: 'task', title: 'W1 Parent', status: 'in-progress', created_at: '2026-11-10T01:00:00Z' }
  const child = (extra: Partial<PlansRow>): PlansRow => ({ item_id: 'SYN-TSK-P-0A', record_type: 'task', title: 'child', parent: 'SYN-TSK-P', created_at: '2026-11-10T01:00:00Z', ...extra })
  /** todo: never checked out, nothing hot. */
  const todo = [plan, parent, child({ status: 'open' })]
  /** active and hot: checked out and open. */
  const hot = [plan, parent, child({ status: 'in-progress', first_checked_out_at: '2026-11-10T02:00:00Z' })]
  /** active, not hot (D-2, settling): the member closed, the parent still open. Same state as `hot`, different hotness. */
  const settling = [plan, parent, child({ status: 'closed', first_checked_out_at: '2026-11-10T02:00:00Z', closed_at: '2026-11-10T03:00:00Z' })]
  const KEY = 'SYN-PLN-001/W1'
  const open = () => toggleOf(container, 'W1').getAttribute('aria-expanded')

  it('keeps a toggle across a reload of the page on the same device (a new store over the same localStorage)', () => {
    const storage = memory()
    show(todo, createWaveOverrideStore(() => storage))
    expect(open()).toBe('false')
    click(toggleOf(container, 'W1'))
    expect(open()).toBe('true')
    expect(JSON.parse(storage.data.get(WAVE_OVERRIDE_STORAGE_KEY) as string)).toEqual({ [KEY]: { expanded: true, state: 'todo', hot: false } })
    act(() => root.unmount())
    root = createRoot(container)
    show(todo, createWaveOverrideStore(() => storage))
    expect(open()).toBe('true')
  })

  it('discards the toggle when the wave changes STATE (todo to active) and does not bring it back when the state returns', () => {
    const store = createWaveOverrideStore(() => memory())
    show(todo, store)
    click(toggleOf(container, 'W1'))
    expect(open()).toBe('true')
    expect(store.getSnapshot()[KEY]).toEqual({ expanded: true, state: 'todo', hot: false })
    show(hot, store)
    expect(open()).toBe('true') // hot on a started plan: open by default now
    expect(store.getSnapshot()[KEY]).toBeUndefined()
    show(todo, store)
    expect(open()).toBe('false') // the click made under `todo` earlier is gone: the default rules again
  })

  it('discards the toggle when the wave changes HOTNESS with the state unchanged (hot to settling) and does not bring it back', () => {
    const store = createWaveOverrideStore(() => memory())
    show(hot, store)
    expect(open()).toBe('true')
    click(toggleOf(container, 'W1'))
    expect(open()).toBe('false')
    expect(store.getSnapshot()[KEY]).toEqual({ expanded: false, state: 'active', hot: true })
    show(settling, store)
    expect(waveRow(container, 'W1').dataset.state).toBe('active')
    expect(store.getSnapshot()[KEY]).toBeUndefined()
    show(hot, store)
    expect(open()).toBe('true') // the collapse made while hot did not outlive the change
  })

  it('holds the toggle while nothing about the wave changes, across other changes on the page', () => {
    const store = createWaveOverrideStore(() => memory())
    show(hot, store)
    click(toggleOf(container, 'W1'))
    show(hot.map((r) => (r.item_id === 'SYN-TSK-P-0A' ? { ...r, title: 'renamed' } : r)), store)
    expect(open()).toBe('false')
    expect(store.getSnapshot()[KEY]).toBeDefined()
  })

  it('renders correctly when localStorage throws on every read and write, and the toggle still works for the session', () => {
    const throwing = {
      getItem: () => {
        throw new Error('SecurityError')
      },
      setItem: () => {
        throw new Error('QuotaExceededError')
      },
    }
    show(hot, createWaveOverrideStore(() => throwing))
    expect(open()).toBe('true')
    click(toggleOf(container, 'W1'))
    expect(open()).toBe('false')
  })

  it('uses the device store, window.localStorage, when none is given', () => {
    act(() => root.render(<PlansPage corpus={hot} now={DEMO_NOW} />))
    click(toggleOf(container, 'W1'))
    expect(JSON.parse(window.localStorage.getItem(WAVE_OVERRIDE_STORAGE_KEY) as string)).toEqual({ [KEY]: { expanded: false, state: 'active', hot: true } })
  })
})

describe('the rest of the page', () => {
  const store = () => createWaveOverrideStore(() => null)

  it('filters by project with the Select and resets to the first page', () => {
    show(buildDemoCorpus(), store())
    click(q('.ev2-select__trigger'))
    expect(qa('.ev2-select__opt').map((o) => o.textContent)).toEqual(['All projects', 'devops', 'enceladus', 'finance', 'harrisonfamily', 'intelligence', 'tracker'])
    click(qa('.ev2-select__opt').find((o) => o.textContent === 'finance') as HTMLElement)
    expect(qa('.pl-card').map((c) => c.id)).toEqual(['FIN-PLN-009', 'FIN-PLN-010'])
    expect(q('[data-page-header] h1').textContent).toBe('Plans (2)')
    expect(q('.ev2-select__value').textContent).toBe('finance')
  })

  it('says so when a project has no plans', () => {
    show([], store())
    expect(q('.pl-list .pl-empty').textContent).toBe('No plans in this project.')
    expect(container.querySelector('.pl-foot')).toBeNull()
  })

  it('shows the newest 20 plans and a button for the next page (D-9)', () => {
    const rows: PlansRow[] = Array.from({ length: 25 }, (_, i) => ({
      item_id: `SYN-PLN-${String(i + 1).padStart(3, '0')}`,
      record_type: 'plan',
      title: `Plan ${i + 1}`,
      project_id: 'synthetic',
      status: 'drafted',
      created_at: new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString(),
      objectives_set: [],
    }))
    show(rows, store())
    expect(qa('.pl-card')).toHaveLength(20)
    expect(qa('.pl-card')[0]?.id).toBe('SYN-PLN-025')
    expect(q('.pl-foot button').textContent).toBe('Show 5 older plans')
    click(q('.pl-foot button'))
    expect(qa('.pl-card')).toHaveLength(25)
    expect(container.querySelector('.pl-foot')).toBeNull()
  })

  it('calls onRefresh from the refresh control', () => {
    const onRefresh = vi.fn()
    show(buildDemoCorpus(), store(), { onRefresh })
    click(q('.pl-iconbtn'))
    expect(onRefresh).toHaveBeenCalledTimes(1)
  })

  it('marks the freshness dot stale, and omits the freshness text when there is no corpus time', () => {
    show(buildDemoCorpus(), store(), { stale: true })
    expect(q('.pl-fresh').dataset.stale).toBe('true')
    show(buildDemoCorpus(), store(), { asOf: null })
    expect(container.querySelector('.pl-fresh')).toBeNull()
  })

  /**
   * CHANGED by ENC-TSK-T47 (DOC-AE30A50B5D31 D-4), deliberately: io asked that the page show nothing until it is ready.
   * While gated it draws its header with no count and THREE skeleton cards -- no legend and no plan card, so nothing
   * drawn can reorder or fill in afterwards.
   */
  it('shows the header and three SkeletonCards while gated, and an Alert on error, instead of the list', () => {
    show(buildDemoCorpus(), store(), { loading: true })
    expect(q('[data-page-header] h1').textContent).toBe('Plans')
    expect(qa('[role="status"][aria-busy="true"]').map((el) => el.getAttribute('aria-label'))).toEqual([
      'Loading plans',
      'Loading plans',
      'Loading plans',
    ])
    expect(container.querySelector('.pl-card')).toBeNull()
    expect(container.querySelector('.pl-legend')).toBeNull()
    expect(container.querySelector('.pl-foot')).toBeNull()
    expect(q('.pl-iconbtn').getAttribute('aria-label')).toBe('Refresh the corpus')
    show([], store(), { error: 'The corpus is unreachable.' })
    expect(q('[role="alert"]').textContent).toContain('Plans could not be loaded')
    expect(q('[role="alert"]').textContent).toContain('The corpus is unreachable.')
    expect(container.querySelector('[aria-busy]')).toBeNull()
  })
})

describe('the paint gate and freshness (ENC-TSK-T47, ENC-ISS-933)', () => {
  const store = () => createWaveOverrideStore(() => null)

  it('draws the whole page in one go when the gate opens: count, legend and every card', () => {
    show(buildDemoCorpus(), store(), { loading: true })
    expect(container.querySelector('.pl-card')).toBeNull()
    show(buildDemoCorpus(), store(), { loading: false })
    expect(q('[data-page-header] h1').textContent).toBe('Plans (10)')
    expect(container.querySelector('.pl-legend')).not.toBeNull()
    expect(qa('section.pl-card')).toHaveLength(10)
    expect(container.querySelector('[aria-busy="true"]')).toBeNull()
  })

  it('fails open with "Time scale is still loading" and the structure drawn', () => {
    show(buildDemoCorpus(), store(), { loading: false, timeScaleLoading: true })
    expect(q('.pl-note').textContent).toBe('Time scale is still loading')
    expect(qa('section.pl-card')).toHaveLength(10)
  })

  it('a failed time read draws the structure with an error line, never a blank page', () => {
    show(buildDemoCorpus(), store(), { loading: false, timeScaleError: 'Failed to read plan scope (502)' })
    expect(q('.pl-note').textContent).toContain('Failed to read plan scope (502)')
    expect(qa('section.pl-card')).toHaveLength(10)
    expect(container.querySelector('[role="alert"]')).toBeNull()
  })

  it('draws a skeleton row for a newly requested plan and leaves the drawn cards alone (D-5)', () => {
    const corpus = buildDemoCorpus()
    show(corpus, store(), { loading: false })
    const ids = qa('section.pl-card').map((c) => c.id)
    show(corpus, store(), { loading: false, pendingPlanIds: new Set([ids[9]]) })
    expect(qa('section.pl-card').map((c) => c.id)).toEqual(ids.slice(0, 9))
    expect(q(`[role="status"][aria-label="Loading ${ids[9]}"]`)).toBeTruthy()
  })

  it('while warm says "updating, device copy from" with no live dot (D-6)', () => {
    show(buildDemoCorpus(), store(), { warm: true })
    const fresh = q('.pl-fresh')
    expect(fresh.textContent).toBe('updating, device copy from 16:00:00 PST')
    expect(fresh.dataset.warm).toBe('true')
  })

  it('gives a stamp from another day its day, warm or settled (D-6)', () => {
    const weeksAgo = Date.parse('2026-10-02T22:38:36Z') // 15:38:36 PDT on Oct 2
    show(buildDemoCorpus(), store(), { warm: true, asOf: weeksAgo })
    expect(q('.pl-fresh').textContent).toBe('updating, device copy from Oct 2 15:38 PDT')
    show(buildDemoCorpus(), store(), { asOf: weeksAgo })
    expect(q('.pl-fresh').textContent).toBe('current as of Oct 2 15:38 PDT')
  })

  it('a controlled count is the route\'s: "Show older plans" asks it to grow', () => {
    const many: PlansRow[] = Array.from({ length: 25 }, (_, i) => ({
      item_id: `SYN-PLN-${String(i + 1).padStart(3, '0')}`,
      record_type: 'plan',
      title: `Plan ${i + 1}`,
      project_id: 'synthetic',
      status: 'drafted',
      created_at: new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString(),
      objectives_set: [],
    }))
    const onCountChange = vi.fn()
    show(many, store(), { count: 20, onCountChange })
    expect(qa('section.pl-card')).toHaveLength(20)
    click(q('.pl-foot button'))
    expect(onCountChange).toHaveBeenCalledWith(40)
    show(many, store(), { count: 40, onCountChange })
    expect(qa('section.pl-card')).toHaveLength(25)
  })
})

/**
 * ENC-TSK-T53 (DOC-EF1B4457188F): visual parity with the original plan-waves artifact. Section 9 (io's ruling on the
 * collapse default), P-7 (the lead sentence), P-8 (the page tooltip) and P-9 (no motion on the first paint after the gate).
 */
describe('the desktop collapse default (section 9.1, io: "expand only on desktop, except plans that are complete")', () => {
  const store = () => createWaveOverrideStore(() => null)
  const expanded = (card: ParentNode) => qa('.pl-toggle', card).map((b) => b.getAttribute('aria-expanded'))

  it('on desktop opens every wave of a started or drafted plan, done waves included, and none of a complete plan', () => {
    show(buildDemoCorpus(), store(), { desktop: true })
    expect(expanded(q('#FIN-PLN-009')).every((v) => v === 'true')).toBe(true)
    expect(qa('.pl-wave[data-state="done"]', q('#FIN-PLN-009')).length).toBeGreaterThan(0)
    expect(expanded(q('#INT-PLN-031')).every((v) => v === 'true')).toBe(true)
    expect(expanded(q('#ENC-PLN-106')).every((v) => v === 'false')).toBe(true)
    // Every lane of an open wave is in the document and reachable: the 38-bars-at-a-glance view.
    expect(qa('#FIN-PLN-009 .pl-body[data-open="true"] .pl-task')).toHaveLength(qa('#FIN-PLN-009 .pl-task').length)
  })

  it('on a phone keeps the rule that held before: only hot, not-done waves of started plans open', () => {
    show(buildDemoCorpus(), store(), { desktop: false })
    const fin = q('#FIN-PLN-009')
    const states = qa('.pl-wave', fin).map((w) => [w.dataset.state, q('.pl-toggle', w).getAttribute('aria-expanded')])
    expect(states.filter(([s]) => s === 'done').every(([, e]) => e === 'false')).toBe(true)
    expect(expanded(q('#INT-PLN-031')).every((v) => v === 'false')).toBe(true)
    expect(expanded(q('#ENC-PLN-106')).every((v) => v === 'false')).toBe(true)
  })

  it('crossing 880 px re-evaluates the defaults and keeps a manual toggle that still matches its wave', () => {
    const s = store()
    show(buildDemoCorpus(), s, { desktop: false })
    const done = () => q('.pl-wave[data-state="done"] .pl-toggle', q('#FIN-PLN-009'))
    const untouched = () => qa('.pl-wave[data-state="done"] .pl-toggle', q('#FIN-PLN-009'))[1] ?? null
    expect(done().getAttribute('aria-expanded')).toBe('false')
    click(done()) // opened by hand on the phone
    expect(done().getAttribute('aria-expanded')).toBe('true')
    show(buildDemoCorpus(), s, { desktop: true })
    expect(done().getAttribute('aria-expanded')).toBe('true')
    click(done()) // collapsed by hand on desktop
    show(buildDemoCorpus(), s, { desktop: false })
    expect(done().getAttribute('aria-expanded')).toBe('false')
    show(buildDemoCorpus(), s, { desktop: true })
    expect(done().getAttribute('aria-expanded')).toBe('false')
    // A done wave nobody touched follows the width.
    const other = untouched()
    if (other) {
      expect(other.getAttribute('aria-expanded')).toBe('true')
      show(buildDemoCorpus(), s, { desktop: false })
      expect(untouched()?.getAttribute('aria-expanded')).toBe('false')
    }
    // The complete plan stays collapsed on both sides.
    expect(expanded(q('#ENC-PLN-106')).every((v) => v === 'false')).toBe(true)
  })
})

describe('the lead sentence (P-7)', () => {
  it('sums the cards on the page and states the leaf medians, across all projects', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null))
    const lead = q('.pl > p.pl-lead')
    const sums = qa('.pl-card p.pl-sum').map((p) => qa('b', p).map((b) => Number(b.textContent)))
    const tasks = sums.reduce((a, b) => a + (b[0] as number), 0)
    const closed = sums.reduce((a, b) => a + (b[2] as number), 0)
    expect(lead.textContent).toMatch(
      new RegExp(`^Showing the latest 10 plans by creation date across all projects: ${tasks} tree tasks, ${closed} closed\\. The median leaf task waited \\S+( \\S+)? between creation and first checkout, then took \\S+( \\S+)? from checkout to close\\.$`),
    )
    expect(qa('b', lead)).toHaveLength(5)
  })

  it('names the project when the page is filtered', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null), { project: 'finance' })
    expect(q('.pl-lead').textContent).toMatch(/^Showing the latest \d+ plans? by creation date in finance: /)
    expect(q('.pl-lead b:nth-of-type(2)').textContent).toBe('finance')
  })

  it('is not drawn while the gate holds', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null), { loading: true })
    expect(container.querySelector('.pl-lead')).toBeNull()
    expect(q('.pl-head .pl-eyebrow').textContent).toBe('Plan telemetry')
  })
})

describe('the page tooltip (P-8)', () => {
  const rows: PlansRow[] = [
    { item_id: 'SYN-PLN-001', record_type: 'plan', title: 'Synthetic', project_id: 'synthetic', status: 'started', created_at: '2026-11-10T00:00:00Z', objectives_set: ['SYN-TSK-1'] },
    {
      item_id: 'SYN-TSK-1',
      record_type: 'task',
      title: 'W1 the only task, with a long title',
      status: 'closed',
      created_at: '2026-11-11T01:00:00Z',
      first_checked_out_at: '2026-11-11T01:40:00Z',
      closed_at: '2026-11-11T03:10:00Z',
      checkout_count: 2,
      transition_type: 'github_pr_deploy',
    },
  ]
  const lane = () => q('.pl-task')
  const tip = () => container.querySelector<HTMLElement>('.pl-tip') ?? document.querySelector<HTMLElement>('.pl-tip')
  const fire = (el: Element, type: string, init: MouseEventInit = {}) => act(() => void el.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true, ...init })))

  it('opens on hover with the ten fields, in Pacific, and closes when the pointer leaves', () => {
    show(rows, createWaveOverrideStore(() => null))
    expect(tip()).toBeNull()
    fire(q('.pl-track', lane()), 'pointerover', { clientX: 200 })
    const t = tip() as HTMLElement
    expect(t.getAttribute('role')).toBe('tooltip')
    expect(t.dataset.via).toBe('hover')
    expect(lane().getAttribute('aria-describedby')).toBe(t.id)
    expect(q('.pl-tip__id', t).textContent).toBe('SYN-TSK-1')
    expect([q('.enc-pill', t).dataset.role, q('.enc-pill', t).textContent]).toEqual(['done', 'closed'])
    expect(q('.pl-tip__title', t).textContent).toBe('W1 the only task, with a long title')
    expect(qa('.pl-tip__line', t).map((l) => [...l.children].map((c) => c.textContent))).toEqual([
      ['Created', 'Nov 10 17:00 PST'],
      ['First checkout', 'Nov 10 17:40 PST'],
      ['Closed', 'Nov 10 19:10 PST'],
      ['Wait', '40m'],
      ['Work', '1h 30m'],
      ['Checkouts', '2'],
      ['Arc', 'github_pr_deploy'],
    ])
    fire(q('.pl-track', lane()), 'pointerout', { relatedTarget: document.body })
    expect(tip()).toBeNull()
    expect(lane().hasAttribute('aria-describedby')).toBe(false)
  })

  it('ENC-TSK-T60: shows Last update after Closed on a closed task, in Pacific', () => {
    const withUpdate = rows.map((r) => (r.item_id === 'SYN-TSK-1' ? { ...r, updated_at: '2026-11-11T03:12:30Z' } : r))
    show(withUpdate, createWaveOverrideStore(() => null))
    fire(q('.pl-track', lane()), 'pointerover', { clientX: 200 })
    expect(qa('.pl-tip__line', tip() as HTMLElement).map((l) => l.children[0].textContent)).toEqual([
      'Created',
      'First checkout',
      'Closed',
      'Last update',
      'Wait',
      'Work',
      'Checkouts',
      'Arc',
    ])
    const line = qa('.pl-tip__line', tip() as HTMLElement).find((l) => l.children[0].textContent === 'Last update')!
    expect(line.children[1].textContent).toBe('Nov 10 19:12 PST')
  })

  it('ENC-TSK-T60: shows Last update after First checkout on an open task, and never the update note', () => {
    const open = rows.map((r) =>
      r.item_id === 'SYN-TSK-1'
        ? { ...r, status: 'in-progress', closed_at: null, updated_at: '2026-11-11T02:05:00Z', last_update_note: 'secret note' }
        : r,
    ) as PlansRow[]
    show(open, createWaveOverrideStore(() => null))
    fire(q('.pl-track', lane()), 'pointerover', { clientX: 200 })
    const lines = qa('.pl-tip__line', tip() as HTMLElement).map((l) => [...l.children].map((c) => c.textContent))
    expect(lines.slice(0, 4)).toEqual([
      ['Created', 'Nov 10 17:00 PST'],
      ['First checkout', 'Nov 10 17:40 PST'],
      ['Last update', 'Nov 10 18:05 PST'],
      ['Closed', 'not yet'],
    ])
    expect((tip() as HTMLElement).textContent).not.toContain('secret note')
  })

  it('ENC-TSK-T60: hides Last update when the row has no updated_at', () => {
    show(rows, createWaveOverrideStore(() => null))
    fire(q('.pl-track', lane()), 'pointerover', { clientX: 200 })
    expect(qa('.pl-tip__line', tip() as HTMLElement).some((l) => l.children[0].textContent === 'Last update')).toBe(false)
  })

  it('opens on focus of the record link and closes when focus leaves', () => {
    show(rows, createWaveOverrideStore(() => null))
    act(() => q<HTMLAnchorElement>('a.enc-id', lane()).focus())
    expect(tip()?.dataset.via).toBe('focus')
    act(() => q<HTMLAnchorElement>('a.enc-id', lane()).blur())
    expect(tip()).toBeNull()
  })

  it('opens on a tap, stays through a pointer leaving, and closes on Escape or a tap outside', () => {
    show(rows, createWaveOverrideStore(() => null))
    act(() => q('.pl-track', lane()).click())
    expect(tip()?.dataset.via).toBe('tap')
    // A touch lifts with a pointerleave right after the tap; the pinned tip holds.
    fire(q('.pl-track', lane()), 'pointerout', { relatedTarget: document.body })
    expect(tip()?.dataset.via).toBe('tap')
    act(() => void document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })))
    expect(tip()).toBeNull()

    act(() => q('.pl-track', lane()).click())
    expect(tip()).not.toBeNull()
    fire(q('.pl-track', lane()), 'pointerdown') // inside the row: stays
    expect(tip()).not.toBeNull()
    fire(document.body, 'pointerdown') // outside: closes
    expect(tip()).toBeNull()
  })

  it('a tap on the record link follows the link and does not pin the tip', () => {
    show(rows, createWaveOverrideStore(() => null))
    act(() => q<HTMLAnchorElement>('a.enc-id', lane()).click())
    expect(tip()?.dataset.via).not.toBe('tap')
  })

  it('a wave row shows its tally and window on hover, and a tap on it toggles instead', () => {
    show(rows, createWaveOverrideStore(() => null), { desktop: true })
    const wave = q('.pl-wave')
    fire(q('.pl-track', wave), 'pointerover')
    expect(qa('.pl-tip__line', tip() as HTMLElement).map((l) => l.firstElementChild?.textContent)).toEqual(['Tasks closed', 'Wave window'])
    fire(q('.pl-track', wave), 'pointerout', { relatedTarget: document.body })
    expect(tip()).toBeNull()
  })

  it('draws no native title tooltip on rows', () => {
    show(buildDemoCorpus(), createWaveOverrideStore(() => null), { desktop: true })
    expect(qa('.pl-row[title]')).toEqual([])
  })
})

describe('the first paint after the gate runs no FLIP and no enter transition (P-9)', () => {
  it('draws every row in place: no inline transform or transition, no pl-enter', () => {
    const s = createWaveOverrideStore(() => null)
    show(buildDemoCorpus(), s, { loading: true, desktop: true })
    show(buildDemoCorpus(), s, { loading: false, desktop: true })
    const moved = qa('.pl-list [data-flip-key]').filter((r) => r.style.transform !== '' || r.style.transition !== '')
    expect(qa('.pl-list [data-flip-key]').length).toBeGreaterThan(20)
    expect(moved).toEqual([])
    expect(container.querySelector('.pl-enter')).toBeNull()
    // A redraw with the same rows moves nothing either.
    show(buildDemoCorpus(), s, { loading: false, desktop: true })
    expect(qa('.pl-list [data-flip-key]').filter((r) => r.style.transform !== '')).toEqual([])
  })
})

describe('ENC-TSK-V19: superseded tasks on the page', () => {
  const t = (id: string, extra: Partial<PlansRow>): PlansRow => ({ item_id: id, record_type: 'task', title: `${id} title`, project_id: 'enceladus', created_at: '2026-11-10T01:00:00Z', first_checked_out_at: '2026-11-10T02:00:00Z', wave: 'W1', ...extra })
  const corpus: PlansRow[] = [
    { item_id: 'ENC-PLN-900', record_type: 'plan', title: 'Done', project_id: 'enceladus', status: 'complete', created_at: '2026-11-10T00:00:00Z', objectives_set: ['ENC-TSK-901', 'ENC-TSK-902'] },
    t('ENC-TSK-901', { status: 'closed', closed_at: '2026-11-10T04:00:00Z' }),
    t('ENC-TSK-902', { status: 'superseded', superseded_at: '2026-11-10T05:00:00Z' }),
  ]
  it('the wave is full and green, the sentences name both, and the row and its tip say superseded', () => {
    show(corpus, createWaveOverrideStore(() => null))
    const card = q('#ENC-PLN-900')
    const wave = waveRow(card, 'W1')
    expect(qa('.pl-tally', wave).map((e) => [e.textContent, e.dataset.complete])).toEqual([['2/2', 'true'], ['2/2', 'true']])
    expect(q<SVGElement>('.pl-pie', wave).dataset.complete).toBe('true')
    expect(q('.pl-band', wave).dataset.open).toBeUndefined()
    expect(q('.pl-sum', card).textContent).toContain('2 tree tasks in 1 wave, 1 closed, 1 superseded.')
    expect(q('.pl-lead').textContent).toContain('2 tree tasks, 1 closed, 1 superseded.')
    const row = qa('.pl-task', card).find((r) => r.textContent?.includes('ENC-TSK-902')) as HTMLElement
    expect(q('.pl-ttl', row).textContent).toBe('Superseded: ENC-TSK-902 title')
    expect([q('.pl-work', row).dataset.role, q('.pl-work', row).dataset.open, q('.pl-z', row).dataset.superseded]).toEqual(['retired', undefined, 'true'])
    expect(q('button', row).getAttribute('aria-label')).toBe('Copy ENC-TSK-902')
    click(q('.pl-track', row))
    const tip = q('.pl-tip').textContent
    expect(tip).toContain('superseded')
    expect(tip).toContain('SupersededNov 9 21:00 PST')
    expect(tip).not.toContain('Closed')
  })
})
