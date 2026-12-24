import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { parseHeadings } from './markdownHeadings'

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
})
