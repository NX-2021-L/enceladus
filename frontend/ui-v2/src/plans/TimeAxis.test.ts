import { describe, expect, it } from 'vitest'
import { thinAxisLabels } from './TimeAxis'

/** ENC-TSK-T53 (DOC-EF1B4457188F P-1): axis labels never print over each other ("3h2000"); the earlier one wins. */
const label = (line: string, left: number, width: number): HTMLElement => {
  const s = document.createElement('span')
  s.dataset.line = line
  s.getBoundingClientRect = () => ({ left, right: left + width, width, top: 0, bottom: 10, height: 10, x: left, y: 0, toJSON: () => ({}) })
  return s
}

describe('thinAxisLabels', () => {
  it('hides a label that starts within 6 px of the previous visible one on the same line, per line', () => {
    const track = document.createElement('div')
    const day = label('top', 0, 40)
    const fold = label('top', 44, 30) // 44 < 40 + 6: hidden
    const day2 = label('top', 50, 40) // 50 >= 46: kept, measured against the last VISIBLE label
    const t1 = label('clock', 0, 30)
    const t2 = label('clock', 38, 30) // 38 >= 36: kept, other line unaffected
    const t3 = label('clock', 70, 30) // 70 < 68 + 6: hidden
    const unmeasured = label('clock', 0, 0) // not laid out (display none): left alone
    track.append(day2, fold, day, t3, t1, t2, unmeasured)
    thinAxisLabels(track)
    expect([day, fold, day2, t1, t2, t3, unmeasured].map((s) => s.getAttribute('data-thin'))).toEqual([null, 'true', null, null, null, 'true', null])
  })

  it('re-evaluates from scratch: a label hidden at one width shows again when there is room', () => {
    const track = document.createElement('div')
    const a = label('top', 0, 40)
    let bLeft = 42
    const b = document.createElement('span')
    b.dataset.line = 'top'
    b.getBoundingClientRect = () => ({ left: bLeft, right: bLeft + 30, width: 30, top: 0, bottom: 10, height: 10, x: bLeft, y: 0, toJSON: () => ({}) })
    track.append(a, b)
    thinAxisLabels(track)
    expect(b.getAttribute('data-thin')).toBe('true')
    bLeft = 120
    thinAxisLabels(track)
    expect(b.getAttribute('data-thin')).toBeNull()
  })
})
