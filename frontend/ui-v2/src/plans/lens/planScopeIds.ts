/**
 * ENC-TSK-T47 (ENC-ISS-933, DOC-AE30A50B5D31 D-3 as amended by section 9): the ids the Plans page asks the plan-scoped
 * read for.
 *
 * Pure: no I/O, no clock. For each visible plan, the plan itself, then the task rows of its tree: each objective that
 * is a task row in the corpus, and every task reachable from one by parent pointers at most MAX_DESCENDANT_DEPTH
 * levels below it -- the same population resolveWaves walks (rule D-28 put `parent` on the corpus row for exactly
 * this). Only task rows are tree members, as in the resolver; an objective that is an issue, a feature or not in the
 * corpus is not asked for. `subtask_ids` is never read (it drifts from `parent`, DOC-AE30A50B5D31 section 6).
 *
 * The server used to compute this itself and needed the task->parent index of the whole tracker for it, which is
 * what made the old GET take 15 to 21 s on a cold Lambda. The device copy already holds every parent pointer.
 */
import { MAX_DESCENDANT_DEPTH } from './resolveWaves'
import type { LensRow } from './types'

const isTask = (row: LensRow): boolean => row.record_type.toLowerCase() === 'task'

/** Children by parent id, task rows only, built once per corpus. */
export function taskChildren(rows: readonly LensRow[]): ReadonlyMap<string, readonly string[]> {
  const children = new Map<string, string[]>()
  for (const row of rows) {
    if (!isTask(row) || !row.parent || row.parent === row.item_id) continue
    const siblings = children.get(row.parent)
    if (siblings) siblings.push(row.item_id)
    else children.set(row.parent, [row.item_id])
  }
  return children
}

/**
 * The ids to ask for, de-duplicated, in a stable order: each plan id followed by its tree, plans in the given order.
 * Walks are per objective with their own visited set, so a parent cycle terminates.
 */
export function planScopeIds(plans: readonly LensRow[], rows: readonly LensRow[], children = taskChildren(rows)): string[] {
  const tasks = new Set<string>()
  for (const row of rows) if (isTask(row)) tasks.add(row.item_id)
  const out = new Set<string>()
  const walk = (id: string, depth: number, seen: Set<string>): void => {
    if (depth > MAX_DESCENDANT_DEPTH) return
    for (const kid of children.get(id) ?? []) {
      if (seen.has(kid)) continue
      seen.add(kid)
      out.add(kid)
      walk(kid, depth + 1, seen)
    }
  }
  for (const plan of plans) {
    out.add(plan.item_id)
    for (const objective of plan.objectives_set ?? []) {
      if (typeof objective !== 'string' || !tasks.has(objective)) continue
      out.add(objective)
      walk(objective, 1, new Set([objective]))
    }
  }
  return [...out]
}
