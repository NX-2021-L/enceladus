import { afterEach, describe, expect, it, vi } from 'vitest'
import { patchSection, type PatchSectionRequest } from './documentSections'

const HASH = 'f3e5dfb91f8adf649814d1c72d853ca2ba6a36bcd519e327b6eac3ff7b9da55a'

const request: PatchSectionRequest = {
  document_id: 'DOC-1',
  project_id: 'enceladus',
  anchor: { heading_path: ['Notes'], ordinal: 2 },
  op: 'replace',
  body: 'New text.',
  if_match: 'hash-v1',
  include_heading: false,
  rebase_headings: true,
  caused_by: 'user',
}

function routeFetch(hashReply: unknown) {
  const calls: { url: string; init: RequestInit }[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init: RequestInit) => {
      calls.push({ url: String(url), init })
      const reply = String(url).includes('/coordination/mcp')
        ? { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: JSON.stringify(hashReply) }] } }
        : { document_id: 'DOC-1', version: 2, content_hash: 'hash-v2' }
      return new Response(JSON.stringify(reply), { status: 200 })
    }),
  )
  return calls
}

afterEach(() => vi.unstubAllGlobals())

describe('patchSection sends the governance hash', () => {
  it('carries the current hash beside the unchanged request', async () => {
    const calls = routeFetch({ success: true, result: { governance_hash: HASH } })
    await patchSection('DOC-1', request)
    const post = calls.find((c) => c.url.endsWith('/documents/DOC-1/sections'))!
    expect(post.init.method).toBe('POST')
    expect(JSON.parse(String(post.init.body))).toEqual({ ...request, governance_hash: HASH })
  })

  it('sends no write when the hash cannot be read, and says why', async () => {
    const calls = routeFetch({ success: true, result: {} })
    await expect(patchSection('DOC-1', request)).rejects.toThrow(/governance hash unavailable/)
    expect(calls.some((c) => c.url.endsWith('/sections'))).toBe(false)
  })
})
