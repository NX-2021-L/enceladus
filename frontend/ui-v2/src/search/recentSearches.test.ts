import { beforeEach, describe, expect, it } from 'vitest'
import { forgetSearches, recentSearches, rememberSearch } from './recentSearches'

describe('recent searches (ENC-TSK-U94, board E3)', () => {
  beforeEach(() => forgetSearches())

  it('keeps the last four, newest first, each once', () => {
    for (const text of ['one', 'two', 'three', 'four', 'five', ' TWO ']) rememberSearch(text)
    expect(recentSearches()).toEqual(['TWO', 'five', 'four', 'three'])
  })
  it('keeps no empty or single-letter text, and survives a broken store', () => {
    rememberSearch('  ')
    rememberSearch('a')
    expect(recentSearches()).toEqual([])
    localStorage.setItem('enceladus-ui-v2:recent-searches', '{oops')
    expect(recentSearches()).toEqual([])
  })
  it('forgets them all, as logging out does', () => {
    rememberSearch('tide table')
    forgetSearches()
    expect(recentSearches()).toEqual([])
  })
})
