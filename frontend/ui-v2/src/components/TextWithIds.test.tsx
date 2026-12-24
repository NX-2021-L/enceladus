import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

vi.mock('@tanstack/react-query', () => ({ useQuery: () => ({ data: [] }) }))
vi.mock('@tanstack/react-router', () => ({ Link: ({ children }: { children: unknown }) => <a href="/t">{children as never}</a> }))
vi.mock('../api/projectRegistry', () => ({ projectRegistryQueryOptions: {} }))
vi.mock('../routes/recordLink', async (orig) => ({ ...(await orig<object>()), resolveRecordTarget: () => ({ to: '/t', params: {} }) }))

vi.mock('./MarkdownContent', () => ({ MarkdownContent: () => null }))

import { DocumentOutlineTree } from './DocumentOutlineTree'
import { DocumentSection } from './DocumentSection'
import { TextWithIds } from './TextWithIds'
import { sliceDocumentSections, splitHeadingAnchor } from '../utils/documentSections'

const copied = (html: string) => [...html.matchAll(/data-copy-id="([^"]+)"/g)].map((m) => m[1])
const plain = (html: string) => html.replace(/<[^>]+>/g, '')

describe('TextWithIds (ENC-TSK-U54)', () => {
  it('gives every id its button, of every project, with its sub-id whole, and keeps the words', () => {
    const text = 'ENC-TSK-U05-0I, DVP-ISS-103, TRK-TSK-004-0A1a, DOC-53C0B3AFBF3E and comp-enceladus-pwa: done'
    const html = renderToStaticMarkup(<TextWithIds text={text} />)
    expect(copied(html)).toEqual(['ENC-TSK-U05-0I', 'DVP-ISS-103', 'TRK-TSK-004-0A1a', 'DOC-53C0B3AFBF3E', 'comp-enceladus-pwa'])
    expect(plain(html)).toBe(text)
  })

  it('leaves a value that is not an id alone', () => {
    expect(renderToStaticMarkup(<TextWithIds text="root" />)).toBe('root')
  })
})

describe('document section titles (ENC-TSK-U54)', () => {
  const [section] = sliceDocumentSections('## Scope of ENC-FTR-151 {#scope}\ntext', [
    { heading_path: ['Scope of ENC-FTR-151 {#scope}'], level: 2, ordinal: 0, block_id: null, line_start: 0, line_end: 1, section_bytes: 0 },
  ])

  it('keeps the {#anchor} as a link target and out of the title', () => {
    expect(splitHeadingAnchor('Plain title')).toEqual({ title: 'Plain title' })
    const html = renderToStaticMarkup(<DocumentSection section={{ ...section, body: '' }} changed={false} onEdit={() => {}} onAcknowledgeChange={() => {}} />)
    expect(html).toContain('id="scope"')
    expect(plain(html)).toContain('Scope of ENC-FTR-151')
    expect(html).not.toContain('{#')
    expect(html).toContain('<a href="/t">ENC-FTR-151</a>')
    expect(copied(html)).toEqual(['ENC-FTR-151'])
  })

  it('draws the outline the same way, with the nested button inside its link', () => {
    const html = renderToStaticMarkup(<DocumentOutlineTree sections={[section]} changedKeys={new Set()} />)
    expect(html).not.toContain('{#')
    expect(copied(html)).toEqual(['ENC-FTR-151'])
    expect(html).not.toContain('<button')
  })
})
