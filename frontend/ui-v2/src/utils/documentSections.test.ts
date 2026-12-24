import { describe, expect, it } from 'vitest'
import {
  diffChangedSectionKeys,
  sectionKey,
  sliceDocumentSections,
  storedSectionText,
  textOutsideSections,
} from './documentSections'
import type { DocumentOutlineEntry } from '../api/documentManifest'

function entry(overrides: Partial<DocumentOutlineEntry> = {}): DocumentOutlineEntry {
  return {
    heading_path: ['Section'],
    level: 2,
    ordinal: 1,
    block_id: null,
    line_start: 0,
    line_end: 0,
    section_bytes: 0,
    ...overrides,
  }
}

const BLOCK = '01MAKQSX5AVVYH122Y11FC6J5K'

const BODY = [
  '# Doc Title',
  '',
  'Intro paragraph, not part of any section.',
  '',
  '## First',
  '',
  'First body line 1.',
  'First body line 2.',
  '',
  '### Nested',
  '',
  'Nested body.',
  '',
  '## Second',
  '<!-- enc:block:01MAKQSX5AVVYH122Y11FC6J5K -->',
  '',
  'Second body.',
  '',
].join('\n')

const OUTLINE: DocumentOutlineEntry[] = [
  entry({ heading_path: ['First'], level: 2, line_start: 5, line_end: 9 }),
  entry({ heading_path: ['First', 'Nested'], level: 3, line_start: 10, line_end: 12 }),
  entry({
    heading_path: ['Second'],
    level: 2,
    block_id: BLOCK,
    line_start: 14,
    line_end: 17,
  }),
]

describe('sectionKey', () => {
  it('uses block_id when present', () => {
    expect(sectionKey(entry({ block_id: '01HABC' }))).toBe('01HABC')
  })

  it('derives a slug + ordinal when block_id is null', () => {
    expect(sectionKey(entry({ heading_path: ['Foo Bar'], ordinal: 3, block_id: null }))).toBe(
      'foo-bar-3',
    )
  })

  it('falls back to a generic slug for an empty heading', () => {
    expect(sectionKey(entry({ heading_path: [], ordinal: 1, block_id: null }))).toBe('section-1')
  })
})

describe('sliceDocumentSections', () => {
  it('returns [] for an empty outline', () => {
    expect(sliceDocumentSections(BODY, [])).toEqual([])
  })

  it('slices each section from its heading to the next heading of level <= its own', () => {
    const sections = sliceDocumentSections(BODY, OUTLINE)
    expect(sections).toHaveLength(3)

    const [first, nested, second] = sections

    // A parent section's range runs "up to the next heading of level <= its
    // level" — since Nested is a level-3 heading nested under First
    // (level 2), First's slice legitimately includes it (mirrors what a
    // patch_section replace against First's anchor would overwrite).
    expect(first.headingText).toBe('First')
    expect(first.body).toBe(
      'First body line 1.\nFirst body line 2.\n\n### Nested\n\nNested body.',
    )

    expect(nested.headingText).toBe('Nested')
    expect(nested.body).toBe('Nested body.')

    // Second carries a block_id and an `enc:block` comment line right after
    // its heading — both must be excluded from the extracted body.
    expect(second.key).toBe(BLOCK)
    expect(second.body).toBe('Second body.')
  })

  it('excludes the leading H1 document title from heading matching', () => {
    const singleSection = sliceDocumentSections(
      ['# Title', '## Only', 'body text'].join('\n'),
      [entry({ heading_path: ['Only'], level: 2 })],
    )
    expect(singleSection[0]?.body).toBe('body text')
  })

  it('degrades gracefully (empty body) when heading counts do not line up', () => {
    const sections = sliceDocumentSections('# Title\nno headings here', [
      entry({ heading_path: ['Missing'], level: 2 }),
    ])
    expect(sections[0]?.body).toBe('')
    expect(sections[0]?.unmatched).toBe(true)
  })
})

/** ENC-ISS-A04: the outline exactly as the server sends it. */
const H1 = entry({ heading_path: [], level: 1 })
const h2 = (title: string, over: Partial<DocumentOutlineEntry> = {}) => entry({ heading_path: [title], ...over })
const pairs = (body: string, outline: DocumentOutlineEntry[]) =>
  sliceDocumentSections(body, outline).map((s) => [s.headingText, s.unmatched ? null : s.body])

describe('sliceDocumentSections pairs titles and text by content (ENC-ISS-A04)', () => {
  it('keeps each title with its own text when the outline has the H1 entry', () => {
    // The shape of DOC-53C0B3AFBF3E: H1, intro, then plain H2 sections.
    const body = '# Title\n\nIntro.\n\n## One\n\n1\n\n## Two\n\n2\n\n## Three\n\n3\n'
    expect(pairs(body, [H1, h2('One'), h2('Two'), h2('Three')])).toEqual([
      ['Title', 'Intro.'],
      ['One', '1'],
      ['Two', '2'],
      ['Three', '3'],
    ])
    expect(sliceDocumentSections(body, [H1, h2('One')])[0].readOnly).toBe(true)
  })

  it('does so without the H1 entry too', () => {
    const body = '# Title\n\nIntro.\n\n## One\n\n1\n\n## Two\n\n2\n'
    const outline = [h2('One'), h2('Two')]
    expect(pairs(body, outline)).toEqual([['One', '1'], ['Two', '2']])
    const outside = textOutsideSections(body, sliceDocumentSections(body, outline))
    expect(outside).toEqual({ lead: '# Title\n\nIntro.', showAll: false })
  })

  it('keeps repeated titles apart, under one parent, under two parents and under two H1s', () => {
    const body = '# T\n## A\n### Notes\na1\n### Notes\na2\n## B\n### Notes\nb1\n# U\n## A\nu1\n'
    const outline = [
      H1,
      h2('A'),
      entry({ heading_path: ['A', 'Notes'], level: 3 }),
      entry({ heading_path: ['A', 'Notes'], level: 3, ordinal: 2 }),
      h2('B'),
      entry({ heading_path: ['B', 'Notes'], level: 3 }),
      H1,
      h2('A'),
    ]
    const sections = sliceDocumentSections(body, outline.map((e) => ({ ...e })))
    expect(sections.map((s) => s.body)).toEqual([
      '', '### Notes\na1\n### Notes\na2', 'a1', 'a2', '### Notes\nb1', 'b1', '', 'u1',
    ])
    expect(new Set(sections.map((s) => s.key)).size).toBe(sections.length)
  })

  it('does not count heading-like lines in a code block or a comment', () => {
    const body = '# T\n\n## One\n\n```bash\n# not a heading\n## One\n```\n\n<!--\n## Nor this\n-->\n\n## Two\n\n2\n'
    const [, one, two] = sliceDocumentSections(body, [H1, h2('One'), h2('Two')])
    expect(one.body).toBe('```bash\n# not a heading\n## One\n```\n\n<!--\n## Nor this\n-->')
    expect(two.body).toBe('2')
  })

  it('gives no text to a title that is not in the body, and leaves its neighbours right', () => {
    const body = '# T\n\n## One\n\n1\n\n## Three\n\n3\n'
    const outline = [H1, h2('One'), h2('Two'), h2('Three')]
    expect(pairs(body, outline)).toEqual([['T', ''], ['One', '1'], ['Two', null], ['Three', '3']])
    expect(textOutsideSections(body, sliceDocumentSections(body, outline)).showAll).toBe(true)
  })

  it('does not guess when level, count or block id differ', () => {
    expect(pairs('### One\n\n1\n', [h2('One')])).toEqual([['One', null]])
    const twice = '# T\n## A\n1\n# U\n## A\n2\n'
    expect(pairs(twice, [H1, h2('A')])).toEqual([['', null], ['A', null]])
    expect(pairs('## One\n\n1\n', [h2('One', { block_id: BLOCK })])).toEqual([['One', null]])
  })

  it('ends a section at the next heading of the body, also when the outline lacks it', () => {
    const body = '# T\n\n## One\n\n1\n\n## New\n\nnew\n'
    const sections = sliceDocumentSections(body, [H1, h2('One')])
    expect(sections[1].body).toBe('1')
    expect(textOutsideSections(body, sections).showAll).toBe(true)
  })
})

describe('storedSectionText', () => {
  it('finds one section by block id or by path and ordinal', () => {
    expect(storedSectionText(BODY, { block_id: BLOCK })).toBe('Second body.')
    expect(storedSectionText(BODY, { heading_path: ['First', 'Nested'], ordinal: 1 })).toBe('Nested body.')
  })

  it('is null for an unknown, a repeated and an H1 anchor', () => {
    expect(storedSectionText(BODY, { heading_path: ['Third'], ordinal: 1 })).toBeNull()
    expect(storedSectionText('# T\n## A\n1\n# U\n## A\n2\n', { heading_path: ['A'], ordinal: 1 })).toBeNull()
    expect(storedSectionText(BODY, { heading_path: [], ordinal: 1 })).toBeNull()
  })
})

describe('diffChangedSectionKeys', () => {
  it('marks sections whose body text changed', () => {
    const before = sliceDocumentSections(BODY, OUTLINE)
    const changedBody = BODY.replace('First body line 1.', 'EDITED first body line.')
    const after = sliceDocumentSections(changedBody, OUTLINE)

    const changed = diffChangedSectionKeys(before, after)
    expect(changed.has('first-1')).toBe(true)
    expect(changed.has(BLOCK)).toBe(false)
  })

  it('marks newly appeared sections as changed', () => {
    const before = sliceDocumentSections(BODY, OUTLINE.slice(0, 1))
    const after = sliceDocumentSections(BODY, OUTLINE)
    const changed = diffChangedSectionKeys(before, after)
    expect(changed.has(BLOCK)).toBe(true)
  })

  it('reports no changes for identical slicing', () => {
    const sections = sliceDocumentSections(BODY, OUTLINE)
    expect(diffChangedSectionKeys(sections, sections).size).toBe(0)
  })
})
