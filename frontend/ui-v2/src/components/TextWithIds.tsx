import type { ReactNode } from 'react'
import { ID_TOKEN_SOURCE } from './markdownIds'
import { RecordId } from './RecordId'
import { RecordLink } from './RecordLink'

const ID_RE = new RegExp(String.raw`${ID_TOKEN_SOURCE}|\bcomp-[a-z0-9]+(?:-[a-z0-9]+)*\b`, 'g')

/**
 * ENC-TSK-U54: a line of text that may name records. Each id in it gets its copy button; the rest stays plain, so a
 * value that is sometimes an id and sometimes a name ("Requested by") needs no test at the call site.
 */
export function TextWithIds({ text, links, nested, className }: { text: string; links?: boolean; nested?: boolean; className?: string }) {
  const out: ReactNode[] = []
  let at = 0
  for (const m of text.matchAll(ID_RE)) {
    out.push(text.slice(at, m.index))
    out.push(
      links ? (
        <RecordLink key={m.index} id={m[0]} className={className} />
      ) : (
        <RecordId key={m.index} id={m[0]} className={className ?? ''} nested={nested} />
      ),
    )
    at = m.index + m[0].length
  }
  out.push(text.slice(at))
  return <>{out}</>
}
