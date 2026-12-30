/**
 * The scope check per repository (ENC-TSK-U28-0G; BRD DOC-1CF837073748 R4.6, contract DOC-BAB9E188BDBD section 6):
 * whether a task may change files outside its components, and which files any task may change.
 * The settings are read only when the card is opened. The server decides who may write them.
 */
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Modal } from '../design-system'
import { useCanExecute } from '../auth/useCan'
import {
  ComponentsFetchError, NO_REPOSITORY, listScopeSettings, saveScopeMode, saveSharedFiles,
  type ScopeMode, type ScopeSettings, type ScopeStage, type SharedFile,
} from '../api/components'
import { filesProblem, modeText, repoLabel, sameFiles, saveLabel, savedText, trimFiles } from './scopeCheck'
import { plural } from './ownershipRules'

const KEY = ['scope-settings']
const MODES: { id: ScopeMode; label: string; note: string }[] = [
  { id: 'off', label: 'Off', note: 'Nothing is checked and nothing is logged.' },
  { id: 'observe', label: 'Log only', note: 'Each check is logged. Nothing is refused.' },
  { id: 'enforce', label: 'Refuse', note: 'A failing check stops the task.' },
]
const STAGES: { id: ScopeStage; label: string; note: string }[] = [
  { id: 'A', label: 'Stage A', note: 'Files that no component owns pass.' },
  { id: 'B', label: 'Stage B', note: 'Files that no component owns fail too.' },
]

/** The row as it was read when the dialog opened: a later read must not move the version under io's eyes. */
type Editing = { kind: 'mode'; row: ScopeSettings } | { kind: 'files'; row: ScopeSettings }

export function ScopeCheckCard() {
  const can = useCanExecute('component.advance')
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<Editing | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ repo: string; type: 'success' | 'warning'; text: string } | null>(null)
  const query = useQuery({ queryKey: KEY, queryFn: ({ signal }) => listScopeSettings({ signal }), enabled: open, retry: false, staleTime: 0 })

  const begin = (next: Editing) => { setError(null); setNotice(null); setEditing(next) }
  const close = () => { if (!busy) setEditing(null) }

  async function save(row: ScopeSettings, write: () => Promise<string>) {
    setBusy(true); setError(null)
    try {
      setNotice({ repo: row.repo, type: 'success', text: await write() })
      setEditing(null)
    } catch (e) {
      if (e instanceof ComponentsFetchError && e.status === 412) {
        setNotice({ repo: row.repo, type: 'warning', text: `Not saved. ${repoLabel(row.repo)} was changed after you opened it. This row shows what is stored now.` })
        setEditing(null)
      } else {
        setError(e instanceof Error ? e.message : 'Request failed')
      }
    } finally {
      setBusy(false)
      await qc.invalidateQueries({ queryKey: KEY })
    }
  }

  const rows = query.isError ? [] : (query.data ?? [])
  return (
    <details className="ev2-scope" onToggle={(e) => { if (e.target === e.currentTarget) setOpen(e.currentTarget.open) }}>
      <summary>
        <span className="ev2-scope__title">Scope check</span>
        <span className="ev2-queue__sug">May a task change files that its components do not own?</span>
      </summary>
      <div className="ev2-scope__body">
        {query.isError && (
          <Alert type="error" header="Could not load the settings">
            {query.error instanceof Error ? query.error.message : 'Unknown error'} What is stored now is not known.
          </Alert>
        )}
        {query.isPending && open && <p>Loading…</p>}
        {!can && rows.length > 0 && <span className="ev2-queue__sug">Changing this needs execute permission.</span>}
        <ul className="ev2-scope__rows">
          {rows.map((r) => (
            <li key={r.repo} className="ev2-scope__row">
              <span className="ev2-scope__repo">
                <span className="ev2-scope__name">{repoLabel(r.repo)}</span>
                <span className="ev2-scope__mode" data-mode={r.mode}>{modeText(r)}</span>
              </span>
              {can && (
                <span className="ev2-queue__bar">
                  <Button variant="normal" ariaLabel={`Change ${repoLabel(r.repo)}`} onClick={() => begin({ kind: 'mode', row: r })}>Change</Button>
                  {r.repo !== NO_REPOSITORY && (
                    <Button variant="normal" ariaLabel={`Shared files of ${r.repo}`} onClick={() => begin({ kind: 'files', row: r })}>Shared files</Button>
                  )}
                </span>
              )}
              {/* In the row it is about: on a phone the top of the card is out of sight. */}
              {notice?.repo === r.repo && <div className="ev2-scope__notice"><Alert type={notice.type} header={notice.text} /></div>}
            </li>
          ))}
        </ul>
      </div>
      {editing?.kind === 'mode' && (
        <ModeDialog
          key={editing.row.repo} row={editing.row} busy={busy} error={error} onDismiss={close}
          onSave={(mode, stage) => void save(editing.row, async () => savedText(await saveScopeMode(editing.row, mode, stage)))}
        />
      )}
      {editing?.kind === 'files' && (
        <FilesDialog
          key={editing.row.repo} row={editing.row} busy={busy} error={error} onDismiss={close}
          onSave={(files) => void save(editing.row, async () => {
            const saved = await saveSharedFiles(editing.row, files)
            return `Saved. ${saved.repo} has ${plural(saved.entries.length, 'shared file')}.`
          })}
        />
      )}
    </details>
  )
}

interface DialogProps<T extends unknown[]> { row: ScopeSettings; busy: boolean; error: string | null; onDismiss: () => void; onSave: (...args: T) => void }

function Refusal({ text }: { text: string | null }) {
  if (!text) return null
  return <Alert type="error" header="Not saved"><ul className="ev2-own__list">{text.split('\n').map((m, i) => <li key={i}>{m}</li>)}</ul></Alert>
}

function Choices<T extends string>({ legend, name, options, value, onChange }: {
  legend: string; name: string; options: { id: T; label: string; note: string }[]; value: T; onChange: (v: T) => void
}) {
  return (
    <fieldset className="ev2-scope__choices">
      <legend>{legend}</legend>
      {options.map((o) => (
        <label key={o.id} className="ev2-scope__choice">
          <input type="radio" name={name} value={o.id} checked={value === o.id} onChange={() => onChange(o.id)} />
          <span>{o.label}<span className="ev2-scope__note">{o.note}</span></span>
        </label>
      ))}
    </fieldset>
  )
}

function ModeDialog({ row, busy, error, onDismiss, onSave }: DialogProps<[ScopeMode, ScopeStage]>) {
  const [mode, setMode] = useState(row.mode)
  const [stage, setStage] = useState(row.stage)
  const everywhere = row.repo === NO_REPOSITORY
  const changed = mode !== row.mode || stage !== row.stage
  return (
    <Modal
      visible header={repoLabel(row.repo)} onDismiss={onDismiss}
      footer={(
        <div className="ev2-queue__bar">
          <Button variant="normal" disabled={busy} onClick={onDismiss}>Cancel</Button>
          <Button variant="primary" disabled={busy || !changed} onClick={() => onSave(mode, stage)}>{saveLabel(row, mode)}</Button>
        </div>
      )}
    >
      <Refusal text={error} />
      <Choices legend="When a check fails" name="scope-mode" options={MODES} value={mode} onChange={setMode} />
      {mode === 'enforce' && changed && (
        <Alert type="warning" header={everywhere ? 'Tasks with a wrong component will be refused' : 'Open tasks can be stopped by this'}>
          {!everywhere && row.companions.length === 0 && (
            <div className="ev2-scope__first"><strong>No shared files are set.</strong> A task that must also change a file such as a lockfile is refused, unless it has the component that owns the file.</div>
          )}
          {everywhere
            ? 'A task cannot be created with, or changed to, a component that is not registered or a documentation component of another project.'
            : `A commit, an advance or a merge of a task is refused when it changes a file of another component${stage === 'B' ? ', or a file without an owner' : ''}.`}
          {' '}It counts from the next check.{!everywhere && ' Going back to Log only frees the tasks it stopped.'}
        </Alert>
      )}
      {!everywhere && <Choices legend="Files without an owner" name="scope-stage" options={STAGES} value={stage} onChange={setStage} />}
    </Modal>
  )
}

function FilesDialog({ row, busy, error, onDismiss, onSave }: DialogProps<[SharedFile[]]>) {
  const [files, setFiles] = useState<SharedFile[]>(row.companions.length ? row.companions : [{ path: '', rule: '' }])
  const patch = (i: number, d: Partial<SharedFile>) => setFiles((cur) => cur.map((f, n) => (n === i ? { ...f, ...d } : f)))
  const clean = trimFiles(files)
  const problem = filesProblem(clean)
  return (
    <Modal
      visible header={`Shared files of ${row.repo}`} onDismiss={onDismiss}
      footer={(
        <div className="ev2-queue__bar">
          <Button variant="normal" disabled={busy} onClick={onDismiss}>Cancel</Button>
          <Button variant="primary" disabled={busy || problem !== null || sameFiles(clean, row.companions)} onClick={() => onSave(clean)}>Save {plural(clean.length, 'file')}</Button>
        </div>
      )}
    >
      <Refusal text={error} />
      <div>Any task of this repository may change these files, whatever its components are. Name exact files, no folders.</div>
      {files.map((f, i) => (
        <div key={i} className="ev2-scope__file">
          <label>File<input className="ev2-queue__input" aria-label={`File ${i + 1}`} autoCapitalize="off" autoCorrect="off" spellCheck={false} placeholder="folder/file.json" value={f.path} onChange={(e) => patch(i, { path: e.target.value })} /></label>
          <label>Why every task may change it<input className="ev2-queue__input" aria-label={`Reason for file ${i + 1}`} value={f.rule} onChange={(e) => patch(i, { rule: e.target.value })} /></label>
          <div><Button variant="normal" ariaLabel={`Remove file ${i + 1}`} onClick={() => setFiles((cur) => cur.filter((_, n) => n !== i))}>Remove</Button></div>
        </div>
      ))}
      <Button variant="normal" onClick={() => setFiles((cur) => [...cur, { path: '', rule: '' }])}>Add a file</Button>
      {problem && <div className="ev2-queue__err">{problem}</div>}
    </Modal>
  )
}
