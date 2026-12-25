/** A component's required checks, edited by io on its detail page (ENC-TSK-U84-0B). The server's decider guard is the gate. */
import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Modal } from '../design-system'
import { useCanExecute } from '../auth/useCan'
import { ComponentsFetchError, getComponent, saveRequiredChecks, type RegistryComponent } from '../api/components'
import { BreakablePath } from '../components/BreakablePath'
import { claimLines, plural } from './ownershipRules'

/** Same gate as the other component actions. */
const GATE = 'component.advance'

type Note = { type: 'success' | 'warning' | 'error'; header: string; body?: string }

const same = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n')

function Paths({ label, paths }: { label: string; paths: string[] }) {
  return <ul className="ev2-own__paths" aria-label={label}>{paths.map((p) => <li key={p}><BreakablePath path={p} /></li>)}</ul>
}

export function RequiredChecksSection({ c }: { c: RegistryComponent }) {
  const can = useCanExecute(GATE)
  const qc = useQueryClient()
  const shown = c.required_checks ?? []
  // `from` is the list the page showed when editing began: the save is judged against it.
  const [edit, setEdit] = useState<{ from: string[]; text: string } | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<Note | null>(null)

  const next = edit ? [...new Set(claimLines(edit.text))] : []
  const removed = edit ? edit.from.filter((p) => !next.includes(p)) : []
  const added = edit ? next.filter((p) => !edit.from.includes(p)) : []

  async function save() {
    if (!edit) return
    setConfirming(false); setBusy(true); setNote(null)
    const key = ['component-registry', c.component_id]
    let sent = false
    try {
      const fresh = await getComponent(c.component_id)
      if (!same(fresh.required_checks ?? [], edit.from)) {
        qc.setQueryData(key, fresh)
        setEdit(null)
        setNote({ type: 'warning', header: 'Not saved: the list changed since this page showed it', body: 'The list below is what is stored now.' })
        return
      }
      sent = true
      await saveRequiredChecks(c.component_id, next)
      setEdit(null)
      try {
        qc.setQueryData(key, await getComponent(c.component_id))
        setNote({ type: 'success', header: 'Saved' })
      } catch {
        setNote({ type: 'warning', header: 'The server accepted the change, but the list could not be read back', body: 'Reload the page to see what is stored.' })
      }
      void qc.invalidateQueries({ queryKey: ['component-registry'] })
    } catch (e) {
      const why = e instanceof Error ? e.message : 'Request failed'
      // A refusal is an answer from the server; a failure without one leaves the outcome unknown.
      setNote(sent && !(e instanceof ComponentsFetchError)
        ? { type: 'error', header: 'The save could not be confirmed', body: `${why}. Reload the page to see what is stored.` }
        : { type: 'error', header: 'Not saved', body: why })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="ev2-reg__section" aria-label="Required checks">
      <h2 className="ev2-reg__h2">Required checks</h2>
      {note && <Alert type={note.type} header={note.header}>{note.body}</Alert>}
      {shown.length ? <Paths label="Stored required checks" paths={shown} /> : <p className="ev2-queue__sug">No required checks.</p>}
      {can && !edit && (
        <div className="ev2-queue__bar">
          <Button variant="normal" onClick={() => { setNote(null); setEdit({ from: shown, text: shown.join('\n') }) }}>Edit required checks</Button>
        </div>
      )}
      {can && edit && (
        <div className="ev2-req__edit">
          <label>One workflow file per line, as owner/repo:.github/workflows/name.yml
            <textarea
              className="ev2-queue__input" rows={Math.max(6, next.length * 3)} aria-label="Required checks, one per line" value={edit.text}
              autoCapitalize="off" autoCorrect="off" spellCheck={false} onChange={(e) => setEdit({ ...edit, text: e.target.value })}
            />
          </label>
          <div className="ev2-queue__bar">
            <Button variant="normal" disabled={busy} onClick={() => { setEdit(null); setNote(null) }}>Cancel</Button>
            <Button variant="primary" disabled={busy || same(next, edit.from)} onClick={() => setConfirming(true)}>{busy ? 'Saving…' : 'Save'}</Button>
          </div>
        </div>
      )}
      <Modal
        visible={confirming}
        header={`Required checks of ${c.component_id}`}
        onDismiss={() => setConfirming(false)}
        footer={(
          <div className="ev2-queue__bar">
            <Button variant="normal" onClick={() => setConfirming(false)}>Back</Button>
            <Button variant="primary" onClick={() => void save()}>Save list</Button>
          </div>
        )}
      >
        {removed.length > 0 && <><p>{next.length === 0 ? 'This removes every required check:' : `Removes ${plural(removed.length, 'check')}:`}</p><Paths label="Checks removed" paths={removed} /></>}
        {added.length > 0 && <><p>Adds {plural(added.length, 'check')}:</p><Paths label="Checks added" paths={added} /></>}
        {next.length > 0 && <><p>The list after saving:</p><Paths label="List after saving" paths={next} /></>}
      </Modal>
    </section>
  )
}
