import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

/**
 * ENC-TSK-S98-0B (ENC-PLN-108 W3.2), acceptance criteria 2 and 3: plans.css is the approved stylesheet, so it carries no
 * colour literal and no keyframes, every token it reads exists, and the wave toggle overlay and the record link above it are
 * the mechanism the canvas specifies.
 *
 * jsdom does not lay out CSS or evaluate container queries, so the width-dependent rules are checked by cascading the
 * `@container` blocks of the file itself at a given card width (`widthRules`). That tests what the stylesheet says at each
 * boundary; it does not measure a rendered pixel.
 */
const here = dirname(fileURLToPath(import.meta.url))
const css = readFileSync(resolve(here, 'plans.css'), 'utf8')
const stripped = css.replace(/\/\*[\s\S]*?\*\//g, '')

/** Top-level rules and @container blocks of a stylesheet that has no other at-rules to nest. */
interface Rule {
  selector: string
  decls: Record<string, string>
}
const parseDecls = (body: string): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const part of body.split(';')) {
    const i = part.indexOf(':')
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim()
  }
  return out
}
const parseRules = (text: string): Rule[] => {
  const rules: Rule[] = []
  for (const m of text.matchAll(/([^{}@]+)\{([^{}]*)\}/g)) rules.push({ selector: (m[1] as string).trim(), decls: parseDecls(m[2] as string) })
  return rules
}
const containerBlocks = [...stripped.matchAll(/@container\s*\(min-width:\s*(\d+)px\)\s*\{((?:[^{}]*\{[^{}]*\})*)\s*\}/g)].map((m) => ({
  minWidth: Number(m[1]),
  rules: parseRules(m[2] as string),
}))
const baseRules = parseRules(stripped.replace(/@container[^{]*\{(?:[^{}]*\{[^{}]*\})*\s*\}/g, '').replace(/@media[^{]*\{(?:[^{}]*\{[^{}]*\})*\s*\}/g, '').replace(/@starting-style\s*\{(?:[^{}]*\{[^{}]*\})*\s*\}/g, ''))

/** Every rule outside @media and @starting-style, base and @container, in the order of the file. */
const placed = (() => {
  const blank = (re: RegExp, text: string) => text.replace(re, (m) => ' '.repeat(m.length))
  const plain = blank(/@(?:media|starting-style)[^{]*\{(?:[^{}]*\{[^{}]*\})*\s*\}/g, stripped)
  const out: { at: number; minWidth: number; rule: Rule }[] = []
  const collect = (text: string, from: number, minWidth: number) => {
    for (const m of text.matchAll(/([^{}@]+)\{([^{}]*)\}/g)) out.push({ at: from + (m.index as number), minWidth, rule: { selector: (m[1] as string).trim(), decls: parseDecls(m[2] as string) } })
  }
  const containers = /@container\s*\(min-width:\s*(\d+)px\)\s*\{((?:[^{}]*\{[^{}]*\})*)\s*\}/g
  for (const m of plain.matchAll(containers)) collect(m[2] as string, (m.index as number) + m[0].indexOf('{') + 1, Number(m[1]))
  collect(blank(containers, plain), 0, 0)
  return out.sort((a, b) => a.at - b.at)
})()

/**
 * The value of `prop` for `selector` at a card width: of the rules that apply, the last one in the file wins, as in a browser.
 * An @container block has no weight of its own, so a base rule that stands after it wins at every width (ENC-TSK-V12).
 */
function widthRule(selector: string, prop: string, cardWidth: number): string | undefined {
  let value: string | undefined
  for (const { minWidth, rule: r } of placed) {
    if (minWidth <= cardWidth && r.selector.split(',').map((s) => s.trim()).includes(selector) && prop in r.decls) value = r.decls[prop]
  }
  return value
}

describe('plans.css (acceptance criterion 2: no colour literal, no keyframes)', () => {
  it('has no colour literal in any declaration', () => {
    expect(stripped.match(/#[0-9a-fA-F]{3,8}\b/g)).toBeNull()
    expect(stripped.match(/\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/g)).toBeNull()
    // Named colours would pass the two checks above; none is used, only tokens, transparent and currentColor.
    // `black` appears four times, only inside mask-image gradients: a mask reads the alpha channel and paints nothing, so no
    // colour reaches the screen and the stylesheet stays as approved. Anywhere else a named colour fails.
    const maskOnly = stripped.match(/\bblack\b/g) ?? []
    const inMasks = [...stripped.matchAll(/(?:-webkit-)?mask-image\s*:[^;]*;/g)].flatMap((m) => (m[0].match(/\bblack\b/g) ?? []))
    expect(maskOnly.length).toBe(inMasks.length)
    const withoutTokens = stripped.replace(/var\([^)]*\)/g, '').replace(/(?:-webkit-)?mask-image\s*:[^;]*;/g, '')
    expect(withoutTokens.match(/:\s*[^;{}]*\b(?:white|black|red|green|blue|gray|grey|teal|orange|yellow|purple)\b/g)).toBeNull()
  })

  it('has no keyframes and no animation declaration (motion is W4; transitions only, from tokens)', () => {
    expect(stripped).not.toMatch(/@keyframes/)
    expect(stripped).not.toMatch(/\banimation(?:-name)?\s*:/)
    for (const m of stripped.matchAll(/transition\s*:([^;}]*)/g)) {
      const t = m[1] as string
      if (t.trim() === 'none') continue
      expect(t).toMatch(/var\(--dur-(?:fast|base|slow)\)/)
      expect(t).toMatch(/var\(--ease-orbit\)/)
    }
  })

  it('removes every transition under prefers-reduced-motion', () => {
    expect(stripped).toMatch(/@media \(prefers-reduced-motion: reduce\)\s*\{[^}]*transition: none/)
  })

  it('reads only tokens that exist: ds2 colors_and_type, v2 tokens, v2 roles, or its own local properties', () => {
    const ds = ['colors_and_type.css', 'v2/tokens.css', 'v2/roles.css'].map((f) => readFileSync(resolve(here, '../../../design-system-2', f), 'utf8')).join('\n')
    const defined = new Set([...ds.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)].map((m) => m[1] as string))
    for (const m of stripped.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)) defined.add(m[1] as string)
    const used = [...new Set([...stripped.matchAll(/var\((--[a-zA-Z0-9_-]+)/g)].map((m) => m[1] as string))]
    expect(used.length).toBeGreaterThan(40)
    expect(used.filter((v) => !defined.has(v))).toEqual([])
  })
})

describe('plans.css (acceptance criterion 3: the toggle overlay and the link above it)', () => {
  const rule = (selector: string): Record<string, string> => Object.assign({}, ...baseRules.filter((r) => r.selector.split(',').map((s) => s.trim()).includes(selector)).map((r) => r.decls))

  it('stretches the toggle button over the whole row with ::after', () => {
    const after = rule('.pl-toggle::after')
    expect(after.position).toBe('absolute')
    expect(after.inset).toBe('0')
    expect(after['z-index']).toBe('1')
    // The overlay is positioned against the row, so the row is positioned and the button is not.
    expect(rule('.pl-row').position).toBe('relative')
    expect(rule('.pl-toggle').position).toBeUndefined()
  })

  it('puts the record link above the overlay', () => {
    const link = rule('.pl a.enc-id')
    expect(link.position).toBe('relative')
    expect(Number(link['z-index'])).toBeGreaterThan(Number(rule('.pl-toggle::after')['z-index']))
  })
})

describe('plans.css container query boundaries (card width, not viewport)', () => {
  it('is measured on the card', () => {
    expect(baseRules.find((r) => r.selector === '.pl-card')?.decls['container-type']).toBe('inline-size')
    expect(containerBlocks.map((b) => b.minWidth)).toEqual([560, 880])
  })

  // ENC-TSK-T53 (DOC-EF1B4457188F P-4): rows never stack. 342: a 390 phone with 24 gutters on each side. 1072: the 1360
  // desktop main column. The label is ID only below 560, ID and title from 560, and the durations join at 880.
  it.each([
    [342, 'two', '134px', 'none', 'none'],
    [559, 'two', '134px', 'none', 'none'],
    [560, 'two', '250px', 'block', 'none'],
    [879, 'two', '250px', 'block', 'none'],
    [880, 'three', '360px', 'block', 'grid'],
    [1072, 'three', '360px', 'block', 'grid'],
  ])('at %ipx of card width the rows have %s columns, a %s label, title %s and durations %s', (width, layout, label, ttl, dur) => {
    const cols = widthRule('.pl-row', 'grid-template-columns', width)
    if (layout === 'two') expect(cols).toBe('var(--pl-label) minmax(0, 1fr)')
    else expect(cols).toBe('var(--pl-label) minmax(0, 1fr) var(--pl-dur)')
    expect(widthRule('.pl-lanes', '--pl-label', width)).toBe(label)
    expect(widthRule('.pl-ttl', 'display', width)).toBe(ttl)
    expect(widthRule('.pl-dur', 'display', width)).toBe(dur)
    // The wave tally sits in the label while the duration column is hidden, and in the column once it shows.
    expect(widthRule('.pl-tally--lab', 'display', width)).toBe(dur === 'grid' ? 'none' : undefined)
  })

  it('never stacks a row: no rule at any width gives a single-column grid', () => {
    for (const w of [320, 342, 559, 560, 880, 1440]) expect(widthRule('.pl-row', 'grid-template-columns', w)).not.toBe('minmax(0, 1fr)')
  })
})

describe('plans.css row weight (DOC-EF1B4457188F P-1, P-2, P-3, section 7)', () => {
  const rule = (selector: string): Record<string, string> => Object.assign({}, ...baseRules.filter((r) => r.selector.split(',').map((s) => s.trim()).includes(selector)).map((r) => r.decls))
  const mediaBlock = (query: string): Rule[] => {
    const m = stripped.match(new RegExp(`@media \\(${query.replace(/[()]/g, '\\$&')}\\)\\s*\\{((?:[^{}]*\\{[^{}]*\\})*)\\s*\\}`))
    return m ? parseRules(m[1] as string) : []
  }

  it('task rows are 26 px and wave rows 30 px, with no border and no padding', () => {
    expect(rule('.pl-row').height).toBe('26px')
    expect(rule('.pl-wave').height).toBe('30px')
    for (const sel of ['.pl-row', '.pl-wave', '.pl-task']) {
      const d = rule(sel)
      expect(Object.keys(d).filter((k) => k.startsWith('border') && k !== 'border-radius')).toEqual([])
      expect(Object.keys(d).filter((k) => k.startsWith('padding'))).toEqual([])
    }
  })

  it('a wave is a band: a faint neutral tint and a 3 px inset rail, not a status fill', () => {
    const w = rule('.pl-wave')
    expect(w.background).toBe('color-mix(in srgb, var(--text-dim) 7%, transparent)')
    expect(w['box-shadow']).toBe('inset 3px 0 0 var(--text-dim)')
    expect(css).not.toMatch(/\.pl-wave\[data-state="(?:active|done)"\]\s*\{/)
    // The window band fills the row's height.
    expect(rule('.pl-band').height).toBe('100%')
  })

  it('grows the wave band to the 44 px tap target under a coarse pointer', () => {
    const coarse = mediaBlock('pointer: coarse')
    expect(coarse.find((r) => r.selector === '.pl-wave')?.decls.height).toBe('var(--tap-min)')
  })

  it('keeps one sticky axis at the top of each card', () => {
    const axis = rule('.pl-axis')
    expect(axis.position).toBe('sticky')
    expect(axis.top).toBe('0')
    expect(axis.background).toBe('var(--surface)')
    expect(Number(axis['z-index'])).toBeGreaterThan(Number(rule('.pl a.enc-id')['z-index']))
  })

  it('colours work bars by status role: blue in progress, amber in pr, caution in coding-updates, green only when closed (ENC-TSK-T55)', () => {
    expect(rule('.pl-work').background).toBe('var(--text-dim)')
    expect(rule('.pl-work[data-role="active"]').background).toBe('var(--status-active-dot)')
    expect(rule('.pl-work[data-role="waiting"]').background).toBe('var(--status-waiting-fill)')
    expect(rule('.pl-work[data-role="caution"]').background).toBe('var(--status-caution-dot)')
    expect(rule('.pl-work[data-role="done"]').background).toBe('var(--status-done-dot)')
    for (const role of ['todo', 'retired', 'unknown']) expect(rule(`.pl-work[data-role="${role}"]`).background).toBeUndefined()
    // Green means complete and nothing else: the done bar, the close dot, a done wave's window and a complete tally.
    const green = baseRules.filter((r) => /--(?:status-done|tint-green)-/.test(Object.values(r.decls).join(' '))).map((r) => r.selector)
    expect(green.sort()).toEqual(
      ['.pl-pie[data-complete="true"]', '.pl-tally[data-complete="true"]', '.pl-wave[data-state="done"] .pl-band', '.pl-work[data-role="done"]', '.pl-z'].sort(),
    )
  })

  it('keeps the pie and the tally whole on a narrow card: a long wave tag gives way there, and only there (ENC-TSK-V12)', () => {
    expect(rule('.pl-pie').flex).toBe('none')
    expect(rule('.pl-tally').flex).toBe('none')
    expect(widthRule('.pl-wave .pl-toggle', 'flex', 340)).toBe('0 1 auto')
    expect(widthRule('.pl-wave .pl-toggle', 'flex', 559)).toBe('0 1 auto')
    expect(widthRule('.pl-wave .pl-toggle', 'flex', 560)).toBe('none')
    expect(rule('.pl-wave .pl-wtag')['text-overflow']).toBe('ellipsis')
  })

  it('shows the copy button of a wave\'s own task from 560 px of card and its ID from 880 px; the title gives way, not the ID (ENC-FTR-151)', () => {
    const link = '.pl-wave .pl-lab .enc-record-link-copyable'
    for (const w of [342, 559]) expect(widthRule(link, 'display', w)).toBe('none')
    for (const w of [560, 879, 880, 1072]) expect(widthRule(link, 'display', w)).toBe('inline-flex')
    for (const w of [560, 879]) expect(widthRule(link + ' .enc-id', 'display', w)).toBe('none')
    for (const w of [880, 1072]) expect(widthRule(link + ' .enc-id', 'display', w)).toBe('inline')
    expect(rule('.pl-lab .enc-record-link-copyable').flex).toBe('none')
    expect(rule('.pl-ttl')).toMatchObject({ flex: '1 1 auto', 'min-width': '0' })
  })

  it('closes up the gaps of a wave tagged with its task ID on a narrow card only, and hides its copy button at no width (ENC-TSK-V15)', () => {
    const row = '.pl-wave[data-tag-id="true"]'
    const at = (w: number) => [widthRule(`${row} .pl-lab`, 'gap', w), widthRule(`${row} .pl-toggle`, 'gap', w), widthRule(`${row} .pl-wtag`, 'padding', w), widthRule(`${row} .pl-chev`, 'margin', w)]
    for (const w of [342, 559]) expect(at(w)).toEqual(['3px', '2px', '0 2px', '0 -3px 0 -2px'])
    // from 560 px of card the row has the measures of every other wave row
    for (const w of [560, 880, 1072]) expect(at(w)).toEqual([rule('.pl-lab').gap, rule('.pl-toggle').gap, rule('.pl-wtag').padding, '0'])
    expect(placed.filter(({ rule: r }) => /\.ev2-copy/.test(r.selector) && 'display' in r.decls)).toEqual([])
  })

  it('keeps the dashed wait line for a task not yet checked out (io: "keep dotted line for not started")', () => {
    expect(rule('.pl-wait')['border-top']).toBe('1.5px solid var(--text-dim)')
    expect(rule('.pl-wait[data-open="true"]')['border-top-style']).toBe('dashed')
  })

  it('tints only the window band of an active or done wave; the wave row and labels stay unfilled (P-3)', () => {
    expect(rule('.pl-wave[data-state="active"] .pl-band')).toEqual({ 'border-color': 'var(--status-active-dot)', background: 'var(--tint-blue-14)' })
    expect(rule('.pl-wave[data-state="done"] .pl-band')).toEqual({ 'border-color': 'var(--status-done-dot)', background: 'var(--tint-green-14)' })
    // No status colour on the wave row, the task row, or the labels: colour stays on the data marks.
    // The one exception is T53's complete tally, whose text turns the done colour (P-6).
    const chrome = baseRules.filter(
      (r) => /\.pl-(?:row|wave|task|wtag|tally)\b/.test(r.selector) && !/\.pl-(?:band|work)\b/.test(r.selector) && r.selector !== '.pl-tally[data-complete="true"]',
    )
    const colours = chrome.flatMap((r) => Object.values(r.decls)).join(' ')
    expect(colours).not.toMatch(/--status-(?:active|todo|waiting|caution|done)-|--tint-(?:blue|green|mist|teal|seafoam)-|--tag-code-/)
  })

  it('lets plans past the third skip layout off screen (P-9)', () => {
    expect(rule('.pl-card:nth-child(n+4)')['content-visibility']).toBe('auto')
  })
})
