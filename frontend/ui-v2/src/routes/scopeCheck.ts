/** Pure rules and wording of the scope check card (ENC-TSK-U28-0G). The server owns validation. */
import { NO_REPOSITORY, type ScopeMode, type ScopeSettings, type SharedFile } from '../api/components'
import { plural } from './ownershipRules'

export const repoLabel = (repo: string) => (repo === NO_REPOSITORY ? 'Components named on a task' : repo)

const MODE_TEXT: Record<ScopeMode, string> = { off: 'Off', observe: 'Logs only', enforce: 'Refuses' }

/** An unknown value is shown as it is, never as one of the three. */
const modeWord = (mode: ScopeMode) => MODE_TEXT[mode] ?? String(mode)

export function modeText(r: Pick<ScopeSettings, 'repo' | 'mode' | 'stage' | 'companions'>): string {
  if (r.repo === NO_REPOSITORY) return `${modeWord(r.mode)}, in every project`
  return [modeWord(r.mode), ...(r.mode === 'off' ? [] : [`stage ${r.stage}`]), plural(r.companions.length, 'shared file')].join(', ')
}

export function saveLabel(row: ScopeSettings, mode: ScopeMode): string {
  if (mode === row.mode) return 'Save'
  return mode === 'enforce' ? 'Start refusing' : mode === 'observe' ? 'Log only' : 'Turn off'
}

/** Built from the server's answer, so it says what is stored and not what was asked for. */
export function savedText(r: Pick<ScopeSettings, 'repo' | 'mode' | 'stage'>): string {
  const stage = r.repo === NO_REPOSITORY || r.mode === 'off' ? '' : `, stage ${r.stage}`
  return `Saved. ${repoLabel(r.repo)}: ${modeWord(r.mode).toLowerCase()}${stage}.`
}

/** Surrounding spaces and rows left empty are dropped. */
export const trimFiles = (files: SharedFile[]): SharedFile[] =>
  files.map((f) => ({ path: f.path.trim(), rule: f.rule.trim() })).filter((f) => f.path || f.rule)

export function filesProblem(files: SharedFile[]): string | null {
  if (files.some((f) => !f.path)) return 'Each entry needs a file.'
  if (files.some((f) => !f.rule)) return 'Each file needs a reason.'
  return null
}

export function sameFiles(a: SharedFile[], b: SharedFile[]): boolean {
  const key = (files: SharedFile[]) => files.map((f) => JSON.stringify([f.path, f.rule])).sort().join('\n')
  return key(a) === key(b)
}
