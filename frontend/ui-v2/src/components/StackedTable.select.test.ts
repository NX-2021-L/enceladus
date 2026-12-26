import { describe, expect, it } from 'vitest'

const pages = import.meta.glob('../routes/**/*.css', { query: '?raw', import: 'default', eager: true }) as Record<string, string>

describe('ENC-TSK-V30: one selection box for every table', () => {
  it('no page restyles the box or its cell; the shared table does', () => {
    expect(Object.keys(pages).length).toBeGreaterThan(3)
    const own = Object.entries(pages).filter(([, css]) => /ev2-table__(sel|cb)/.test(css)).map(([file]) => file)
    expect(own).toEqual([])
  })
})
