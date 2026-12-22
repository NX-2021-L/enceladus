import { describe, expect, it } from 'vitest'
import { formatFreshStamp } from './format'

/** ENC-TSK-T47 (DOC-AE30A50B5D31 D-6): a freshness stamp from another day carries its day. Pacific wall clock (D-19). */
describe('formatFreshStamp', () => {
  const now = Date.parse('2026-12-22T17:00:00Z') // 09:00 PST, Dec 22

  it('is the wall clock with seconds on the same Pacific day', () => {
    expect(formatFreshStamp(Date.parse('2026-12-22T16:59:12Z'), now)).toBe('08:59:12 PST')
  })

  it('carries its day, without seconds, on any other day', () => {
    expect(formatFreshStamp(Date.parse('2026-12-02T23:38:36Z'), now)).toBe('Dec 2 15:38 PST')
    // io's screenshot: '15:38:36 PDT' shown as current in December. It now reads as the old copy it is.
    expect(formatFreshStamp(Date.parse('2026-10-29T22:38:36Z'), now)).toBe('Oct 29 15:38 PDT')
  })

  it('judges "today" on the Pacific calendar, not UTC', () => {
    // 07:30 UTC on Dec 22 is 23:30 PST on Dec 21: another Pacific day than 09:00 PST on Dec 22.
    expect(formatFreshStamp(Date.parse('2026-12-22T07:30:00Z'), now)).toBe('Dec 21 23:30 PST')
  })
})
