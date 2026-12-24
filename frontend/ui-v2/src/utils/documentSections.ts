/**
 * documentSections.ts — client-side section slicing for the outline-first
 * document view (ENC-TSK-P92, ports ENC-TSK-P80 FR-B5-1..3, B5-5..6).
 *
 * The document API gives us the full body (`Document.content`) and an outline
 * entry per heading. Each entry is paired with the heading in the body that has
 * the same level, heading path and ordinal, never by position (ENC-ISS-A04): a
 * wrong pair would show, and on Save overwrite, another section. An entry
 * without a certain pair is `unmatched`: no text and no editing.
 */
import type { DocumentOutlineEntry } from '../api/documentManifest'
import { parseHeadings, type MarkdownHeading } from './markdownHeadings'

export interface DocumentSection {
  entry: DocumentOutlineEntry
  /** Stable identity for this section: block_id when present, else a slug
   *  derived from the heading text + ordinal (AC-1's "derived slug"). Used
   *  as the DOM id (so deep links / scroll-to work) and as the React key. */
  key: string
  /** Last segment of heading_path — the section's own heading text. */
  headingText: string
  /** Extracted section body (heading line and any `enc:block` comment line
   *  stripped), per the API contract's slicing rule. For an H1 only the text
   *  before the next heading: the rest has sections of its own. */
  body: string
  /** No heading in the body is certain to be this entry's. */
  unmatched?: boolean
  /** An H1 has no address of its own on the server and spans the document. */
  readOnly?: boolean
  /** 1-based first and last body line shown by this section, heading included. */
  lines?: [number, number]
}

/** Small local slug helper — no shared slugify utility exists in ui-v2 yet,
 *  and pulling one in is out of scope for this port. */
function slugifyTitle(title: string): string {
  return title
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
}

/** Derive the stable key for an outline entry (block_id, else slug+ordinal). */
export function sectionKey(entry: DocumentOutlineEntry): string {
  if (entry.block_id) return entry.block_id
  const lastHeading = entry.heading_path[entry.heading_path.length - 1] ?? ''
  const slug = slugifyTitle(lastHeading) || 'section'
  return `${slug}-${entry.ordinal}`
}

/** `Scope {#scope}` shows as "Scope"; the part in braces is an anchor, kept as a link target (ENC-TSK-U54). */
export function splitHeadingAnchor(heading: string): { title: string; anchor?: string } {
  const m = /^(.*?)\s*\{#([\w:.-]+)\}\s*$/.exec(heading)
  return m ? { title: m[1], anchor: m[2] } : { title: heading }
}

/** Lines first..last (1-based), without blank lines at either end. A parent
 *  section's text includes its nested sections, as on the server. */
function textOf(lines: string[], first: number, last: number): string {
  return lines
    .slice(first - 1, last)
    .join('\n')
    .replace(/^\n+/, '')
    .replace(/\n+$/, '')
}

const identity = (e: { level: number; heading_path: string[]; ordinal: number }) =>
  JSON.stringify([e.level, e.heading_path, e.ordinal])

type Identified = Parameters<typeof identity>[0]

function byIdentity<T extends Identified>(items: T[]): Map<string, T[]> {
  const out = new Map<string, T[]>()
  for (const item of items) out.set(identity(item), [...(out.get(identity(item)) ?? []), item])
  return out
}

/**
 * Slice `body` into one DocumentSection per outline entry, in outline order.
 * Returns `[]` when the outline is empty (non-markdown / headingless docs —
 * callers should fall back to whole-body rendering in that case).
 *
 * Entries that share level, path and ordinal (the same title under two H1s) are
 * told apart by document order, and only when both sides have equally many.
 */
export function sliceDocumentSections(
  body: string,
  outline: DocumentOutlineEntry[],
): DocumentSection[] {
  if (!outline.length) return []

  const lines = body.split('\n')
  const headings = parseHeadings(body)
  const inBody = byIdentity(headings)
  const inOutline = byIdentity(outline)
  const usedKeys = new Map<string, number>()

  return outline.map((entry) => {
    const base = sectionKey(entry)
    const uses = (usedKeys.get(base) ?? 0) + 1
    usedKeys.set(base, uses)
    const key = uses === 1 ? base : `${base}--${uses}`
    const headingText = entry.heading_path[entry.heading_path.length - 1] ?? ''

    const same = inOutline.get(identity(entry)) ?? []
    const found = inBody.get(identity(entry)) ?? []
    const heading: MarkdownHeading | undefined =
      found.length === same.length ? found[same.indexOf(entry)] : undefined
    if (!heading || heading.block_id !== (entry.block_id ?? null)) {
      return { entry, key, headingText, body: '', unmatched: true }
    }
    if (entry.level === 1) {
      const next = headings[headings.indexOf(heading) + 1]
      const last = next ? next.start - 1 : lines.length
      return {
        entry,
        key,
        headingText: heading.text,
        body: textOf(lines, heading.line_start, last),
        readOnly: true,
        lines: [heading.start, last],
      }
    }
    return {
      entry,
      key,
      headingText,
      body: textOf(lines, heading.line_start, heading.line_end),
      lines: [heading.start, heading.line_end],
    }
  })
}

/** What the sections leave out: text above the first one (`lead`), or a reason
 *  to show the whole document because a section has no match or a heading of the
 *  body is missing from the outline. */
export function textOutsideSections(
  body: string,
  sections: DocumentSection[],
): { lead: string; showAll: boolean } {
  const lines = body.split('\n')
  const ranges = sections.flatMap((s) => (s.lines ? [s.lines] : []))
  const first = Math.min(lines.length + 1, ...ranges.map(([start]) => start))
  const covered = (n: number) => ranges.some(([start, end]) => n >= start && n <= end)
  return {
    lead: textOf(lines, 1, first - 1).trim(),
    showAll:
      sections.some((s) => s.unmatched) ||
      lines.some((line, i) => i + 1 >= first && line.trim() !== '' && !covered(i + 1)),
  }
}

const normalPath = (path: string[]) => JSON.stringify(path.map((p) => p.trim().replace(/\s+/g, ' ')))

/** The stored text the server would replace for `anchor`, or null when the
 *  anchor does not point at exactly one section below an H1. */
export function storedSectionText(
  body: string,
  anchor: { block_id?: string; heading_path?: string[]; ordinal?: number },
): string | null {
  const { block_id: blockId, heading_path: path = [], ordinal } = anchor
  const hits = parseHeadings(body).filter((h) =>
    blockId
      ? h.block_id === blockId
      : normalPath(h.heading_path) === normalPath(path) && h.ordinal === ordinal,
  )
  if (hits.length !== 1 || hits[0].level === 1) return null
  return textOf(body.split('\n'), hits[0].line_start, hits[0].line_end)
}

/**
 * Compare two section slicings (e.g. before/after a live-update refetch) and
 * return the keys whose body text changed or is newly present (AC-4:
 * sections whose content changed are marked "changed"). Removed sections
 * are not reported — there is nothing left to mark.
 */
export function diffChangedSectionKeys(
  before: DocumentSection[],
  after: DocumentSection[],
): Set<string> {
  const beforeByKey = new Map(before.map((s) => [s.key, s.body]))
  const changed = new Set<string>()
  for (const section of after) {
    const priorBody = beforeByKey.get(section.key)
    if (priorBody === undefined || priorBody !== section.body) changed.add(section.key)
  }
  return changed
}
