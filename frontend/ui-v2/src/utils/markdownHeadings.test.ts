import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { normalizeBlanks, parseHeadings } from './markdownHeadings'

/** The server's own conformance corpus for outline.compute_outline (ENC-TSK-P69). */
const dir = join(
  dirname(fileURLToPath(import.meta.url)),
  '../../../../backend/lambda/document_api/tests/fixtures/outline',
)
const names = readdirSync(dir).filter((f) => f.endsWith('.md')).map((f) => f.slice(0, -3))

describe('parseHeadings reads a body like the server (ENC-ISS-A04)', () => {
  it('has the corpus', () => expect(names.length).toBeGreaterThan(40))

  for (const name of names) {
    it(name, () => {
      const body = readFileSync(join(dir, `${name}.md`), 'utf8')
      const lines = body.split('\n')
      const got = parseHeadings(body).map((h) => ({
        heading_path: h.heading_path,
        level: h.level,
        ordinal: h.ordinal,
        block_id: h.block_id,
        line_start: h.line_start,
        line_end: h.line_end,
        section_bytes: new TextEncoder().encode(lines.slice(h.line_start - 1, h.line_end).join('\n')).length,
      }))
      expect(got).toEqual(JSON.parse(readFileSync(join(dir, `${name}.expected.json`), 'utf8')))
    })
  }

  // Expected values come from outline.compute_outline and sections._normalize_ws on the same text.
  const read = (body: string) => parseHeadings(body).map((h) => [h.level, h.text, h.line_start, h.line_end])

  it('takes a line of only U+0085 or U+001C as blank, so "===" below it is no heading', () => {
    for (const blank of ['\u0085', '\u001c']) {
      expect(read(`## A\none\n${blank}\n===\ntwo\n## B\nthree`)).toEqual([[2, 'A', 2, 5], [2, 'B', 7, 7]])
    }
  })

  it('keeps U+FEFF as text, before and after a heading', () => {
    expect(read('\ufeff# T\n## A\ufeff\none\n## \ufeffA\ntwo')).toEqual([[2, 'A\ufeff', 3, 3], [2, '\ufeffA', 5, 5]])
    expect(read('## A\none\n\ufeff\n===\ntwo')).toEqual([[2, 'A', 2, 2], [1, '\ufeff', 5, 5]])
  })

  it('compares heading paths by the same blanks', () => {
    expect(normalizeBlanks('\u0085 A \u001f\u0085 B\u001c')).toBe('A B')
    expect(normalizeBlanks('\ufeffA')).toBe('\ufeffA')
  })
})
