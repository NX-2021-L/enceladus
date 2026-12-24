/**
 * markdownHeadings.ts: the headings of a document body, read by the same rules as the server
 * (ENC-ISS-A04). A port of backend/lambda/document_api/outline.py; markdownHeadings.test.ts runs it
 * against that function's own fixtures, so change the two together.
 */
export interface MarkdownHeading {
  level: number
  text: string
  /** Heading texts from the top down to this one, without any H1. */
  heading_path: string[]
  /** 1-based position among siblings with the same text under the same parent. */
  ordinal: number
  block_id: string | null
  /** 1-based first line of the heading itself. */
  start: number
  /** 1-based first and last line of the section text; last < first when it is empty. */
  line_start: number
  line_end: number
}

const ATX_RE = /^ {0,3}(#{1,6})(?:[ \t]+([^]*))?[ \t]*$/
const ATX_CLOSING_RE = /(?:^|[ \t])#+[ \t]*$/
const FENCE_OPEN_RE = /^ {0,3}(`{3,}|~{3,})/
const FENCE_CLOSE_RE = /^ {0,3}(`{3,}|~{3,})[ \t]*$/
const SETEXT_H1_RE = /^ {0,3}=+[ \t]*$/
const SETEXT_H2_RE = /^ {0,3}-+[ \t]*$/
const BLOCKQUOTE_RE = /^ {0,3}>/
const COMMENT_LINE_RE = /^[ \t]*<!--[^]*-->[ \t]*$/
const BLOCK_ID_RE = /^[ \t]*<!--[ \t]*enc:block:([0-9A-HJKMNP-TV-Z]{26})[ \t]*-->[ \t]*$/i

/** What Python's str.strip() and str.split() see as blank. JavaScript's trim() differs: it leaves U+0085 and
 *  U+001C to U+001F in place and takes U+FEFF away. */
const BLANK = '[\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]+'
const STRIP_RE = new RegExp(`^${BLANK}|${BLANK}$`, 'g')
const BLANKS_RE = new RegExp(BLANK, 'g')

const strip = (text: string) => text.replace(STRIP_RE, '')

/** The server's _normalize_ws: blanks off both ends, every run of blanks inside one space. */
export const normalizeBlanks = (text: string) => strip(text).replace(BLANKS_RE, ' ')

interface Candidate {
  level: number
  text: string
  /** 1-based lines of the heading itself: one for "# x", two for an underlined heading. */
  start: number
  end: number
}

function findCandidates(lines: string[]): Candidate[] {
  const out: Candidate[] = []
  let fence: string | null = null
  let inComment = false
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (fence !== null) {
      const close = FENCE_CLOSE_RE.exec(line)
      if (close && close[1][0] === fence[0] && close[1].length >= fence.length) fence = null
      continue
    }
    if (inComment) {
      if (line.includes('-->')) inComment = false
      continue
    }
    const open = FENCE_OPEN_RE.exec(line)
    if (open) {
      fence = open[1]
      continue
    }
    const comment = line.indexOf('<!--')
    if (comment >= 0) {
      if (!line.includes('-->', comment)) {
        inComment = true
        continue
      }
      if (COMMENT_LINE_RE.test(line)) continue
    }
    if (BLOCKQUOTE_RE.test(line)) continue
    const atx = ATX_RE.exec(line)
    if (atx) {
      const text = strip(strip(atx[2] ?? '').replace(ATX_CLOSING_RE, ''))
      out.push({ level: atx[1].length, text, start: i + 1, end: i + 1 })
      continue
    }
    if (strip(line) === '' || i + 1 >= lines.length) continue
    const level = SETEXT_H1_RE.test(lines[i + 1]) ? 1 : SETEXT_H2_RE.test(lines[i + 1]) ? 2 : 0
    if (!level) continue
    out.push({ level, text: strip(line), start: i + 1, end: i + 2 })
    i += 1
  }
  return out
}

export function parseHeadings(body: string): MarkdownHeading[] {
  const lines = body.split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line))
  const candidates = findCandidates(lines)
  const stack: { level: number; text: string; seen: Map<string, number> }[] = [
    { level: 0, text: '', seen: new Map() },
  ]
  return candidates.map((c, i) => {
    const blockId = BLOCK_ID_RE.exec(lines[c.end] ?? '')?.[1] ?? null
    const next = candidates.slice(i + 1).find((later) => later.level <= c.level)
    const lineStart = c.end + (blockId ? 2 : 1)
    const lineEnd = next ? next.start - 1 : lines.length

    while (stack.length > 1 && stack[stack.length - 1].level >= c.level) stack.pop()
    const { seen } = stack[stack.length - 1]
    const ordinal = (seen.get(c.text) ?? 0) + 1
    seen.set(c.text, ordinal)
    const above = stack.slice(1).filter((s) => s.level !== 1).map((s) => s.text)
    stack.push({ level: c.level, text: c.text, seen: new Map() })

    return {
      level: c.level,
      text: c.text,
      heading_path: c.level === 1 ? above : [...above, c.text],
      ordinal,
      block_id: blockId,
      start: c.start,
      line_start: lineStart,
      line_end: Math.max(lineEnd, lineStart - 1),
    }
  })
}
