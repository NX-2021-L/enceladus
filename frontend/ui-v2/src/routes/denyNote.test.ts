import { afterEach, describe, expect, it, vi } from 'vitest'
import { createGateSource, type DecideInput } from '@io-kit/gates'

const authFetch = vi.hoisted(() => vi.fn())
vi.mock('../auth/authClient', () => ({ auth: { authFetch, getSession: () => ({ status: 'authenticated' }) } }))

import { gateFetch, humanSession } from './GateInboxPanel'
import { withGuidanceNote } from './denyNote'

afterEach(() => authFetch.mockReset())

async function sent(verdict: DecideInput['verdict']) {
  authFetch.mockResolvedValue(new Response('{"success":true}', { status: 200 }))
  const source = createGateSource({ baseUrl: '', fetch: gateFetch, getHumanSession: humanSession })
  await source.decide({ id: 'SMP-ESC-1', project: 'sample', etag: 'e1', subjectVersion: 'v1', idempotencyKey: 'k1', verdict })
  return JSON.parse(authFetch.mock.calls[0][1].body as string) as Record<string, unknown>
}

describe('the note of a deny (ENC-ISS-A47)', () => {
  it('reaches the decide route under the name it stores', async () => {
    expect(await sent({ type: 'deny', reason: 'Use the other branch' }))
      .toMatchObject({ verdict: 'deny', reason: 'Use the other branch', guidance_note: 'Use the other branch' })
  })

  it('is not added to an approve', async () => {
    expect(await sent({ type: 'approve' })).not.toHaveProperty('guidance_note')
  })

  it('leaves reads, other bodies and a note that is already there alone', () => {
    for (const init of [undefined, { method: 'GET' }, { method: 'POST', body: 'text' }, { method: 'POST', body: '{"reason":"x"}' },
      { method: 'POST', body: '{"verdict":"deny","reason":"a","guidance_note":"b"}' }]) expect(withGuidanceNote(init)).toBe(init)
  })
})
