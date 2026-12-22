import { describe, expect, it } from 'vitest'
import { previewFor } from '@io-kit/notify'
import { escalationCatalog } from './escalationCatalog'

/** ENC-TSK-T50 (ENC-FTR-154): the ping type, off by default, text per DOC-419261DC0870 section 4.5. */
describe('ping notification type', () => {
  it('is registered under its own Pings group', () => {
    expect(escalationCatalog.types.ping).toMatchObject({ label: 'Ping', group: 'pings' })
    expect(escalationCatalog.groups.map((g) => g.id)).toContain('pings')
  })
  it('previews the generic and detailed text the sender uses', () => {
    expect(previewFor(escalationCatalog, 'ping', 0)?.body).toBe('A ping you set has fired.')
    expect(previewFor(escalationCatalog, 'ping', 1)?.body).toBe('ENC-TSK-T48 closed: ship the ping checker')
    expect(previewFor(escalationCatalog, 'ping', 0)?.title).toBe('Ping')
  })
  it('keeps the existing types', () => {
    expect(Object.keys(escalationCatalog.types)).toEqual(expect.arrayContaining(['escalation', 'anomaly', 'component_proposal', 'ping']))
  })
})
