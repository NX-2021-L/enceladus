import { describe, expect, it } from 'vitest'
import { planScopeIds, taskChildren } from './planScopeIds'
import type { LensRow } from './types'

/** ENC-TSK-T47 (DOC-AE30A50B5D31 D-3): the ids the Plans page asks POST /feed/plan-scope for. */
const plan = (item_id: string, objectives_set: string[]): LensRow => ({ item_id, record_type: 'plan', objectives_set })
const task = (item_id: string, parent?: string): LensRow => ({ item_id, record_type: 'task', parent: parent ?? null })

describe('planScopeIds', () => {
  const rows: LensRow[] = [
    plan('P1', ['T1', 'I1', 'MISSING', 'T1']),
    task('T1'),
    task('T1a', 'T1'),
    task('T1a1', 'T1a'),
    task('T1a11', 'T1a1'),
    task('T1a111', 'T1a11'),
    { item_id: 'I1', record_type: 'issue' },
    { item_id: 'I2', record_type: 'issue', parent: 'T1' },
    plan('P2', ['T2']),
    task('T2', 'T2b'),
    task('T2b', 'T2'), // a parent cycle
  ]

  it('asks for each plan, its task objectives and their descendants to three levels, tasks only', () => {
    expect(planScopeIds([rows[0]], rows)).toEqual(['P1', 'T1', 'T1a', 'T1a1', 'T1a11'])
  })

  it('terminates on a parent cycle and de-duplicates across plans', () => {
    expect(planScopeIds([rows[8], rows[0], rows[8]], rows)).toEqual(['P2', 'T2', 'T2b', 'P1', 'T1', 'T1a', 'T1a1', 'T1a11'])
  })

  it('never follows a non-task row and never reads subtask_ids', () => {
    expect(taskChildren(rows).get('T1')).toEqual(['T1a'])
    const withSubtasks = [plan('P3', ['T3']), { ...task('T3'), subtask_ids: ['T9'] } as LensRow, task('T9')]
    expect(planScopeIds([withSubtasks[0]], withSubtasks)).toEqual(['P3', 'T3'])
  })

  it('a plan with no objectives asks for itself only', () => {
    expect(planScopeIds([plan('P4', [])], [])).toEqual(['P4'])
  })
})
