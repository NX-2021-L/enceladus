/** What io judges a claim proposal by (ENC-TSK-U25-0G): conflicts first, then the files it takes. */
import { useState } from 'react'
import { Alert, Button } from '../design-system'
import { listProposalFiles, type ClaimConflict, type ComponentProposal, type ProposalChange, type ProposalFilesPage } from '../api/components'
import { claimDiff, conflictsOf, filesRead, isManifest, newlyOwnedFor, plannedOf, plural, uncheckedReason, warningTexts } from './ownershipRules'
import { RecordId } from '../components/RecordId'
import { TextWithIds } from '../components/TextWithIds'

function ConflictLine({ c }: { c: ClaimConflict }) {
  if (!c.claim) return <li>{c.message ?? c.proposal_ref ?? 'Unnamed conflict'}</li>
  return (
    <li>
      <code>{c.claim}</code>{c.component_id ? <> (<RecordId id={c.component_id} />)</> : null} overlaps <code>{c.conflicts_with?.claim ?? 'an unnamed claim'}</code>
      {' '}held by <strong><TextWithIds text={c.conflicts_with?.component_id ?? c.proposal_ref ?? 'an unnamed component'} /></strong>
    </li>
  )
}

/** Conflicts and caveats. Stands before every count. */
export function OwnershipNotices({ p }: { p: ComponentProposal }) {
  const conflicts = conflictsOf(p)
  const pending = p.review?.pending_conflicts ?? []
  const unchecked = uncheckedReason(p.review)
  const warnings = warningTexts(p.review)
  return (
    <div className="ev2-own__notices">
      {conflicts.length > 0 && (
        <Alert type="error" header={plural(conflicts.length, 'conflict')}>
          <ul className="ev2-own__list">{conflicts.map((c, i) => <ConflictLine key={i} c={c} />)}</ul>
        </Alert>
      )}
      {pending.length > 0 && (
        <Alert type="warning" header="Also claimed by another pending proposal">
          <ul className="ev2-own__list">{pending.map((c, i) => <ConflictLine key={i} c={c} />)}</ul>
        </Alert>
      )}
      {unchecked && (
        <Alert type="warning" header="Claims not checked against the files">
          The claims were not checked against the files of the repository: {unchecked}.
        </Alert>
      )}
      {warnings.length > 0 && (
        <Alert type="warning" header={plural(warnings.length, 'warning')}>
          <ul className="ev2-own__list">{warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </Alert>
      )}
    </div>
  )
}

/** The newly owned files, loaded only when asked for, one server page at a time. */
function FileList({ proposalRef, componentId, count }: { proposalRef: string; componentId?: string; count: number }) {
  const [page, setPage] = useState<ProposalFilesPage | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function load(cursor?: string) {
    setBusy(true)
    setError(null)
    try {
      const next = await listProposalFiles(proposalRef, { componentId, cursor })
      setPage((cur) => (cursor && cur ? { ...next, files: [...cur.files, ...next.files] } : next))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load the files')
    } finally {
      setBusy(false)
    }
  }

  if (count === 0) return null
  return (
    <div className="ev2-own__files">
      {page && <ul className="ev2-own__paths" aria-label="Newly owned files">{page.files.map((f) => <li key={f.path}>{f.path}</li>)}</ul>}
      {page && <span className="ev2-queue__sug">Showing {page.files.length} of {page.count}</span>}
      {error && <span className="ev2-queue__err">{error}</span>}
      {(!page || page.next_cursor) && (
        <div>
          <Button variant="normal" disabled={busy} onClick={() => void load(page?.next_cursor ?? undefined)}>
            {busy ? 'Loading…' : page ? 'Show more files' : `Show ${plural(count, 'file')}`}
          </Button>
        </div>
      )}
    </div>
  )
}

function Claims({ claims, planned, label = 'Claims' }: { claims: string[]; planned: string[]; label?: string }) {
  if (claims.length === 0) return <p className="ev2-queue__sug">No claims.</p>
  return (
    <ul className="ev2-own__paths" aria-label={label}>
      {claims.map((c) => <li key={c}>{c}{planned.includes(c) && <>{' '}<strong className="ev2-own__planned">Planned, no file yet</strong></>}</li>)}
    </ul>
  )
}

/** The list is shown, not edited: approval stores what the proposal holds (ENC-TSK-U84). */
function RequiredChecks({ checks }: { checks: string[] }) {
  if (checks.length === 0) return <p className="ev2-queue__sug">No required checks.</p>
  return <ul className="ev2-own__paths" aria-label="Required checks">{checks.map((c) => <li key={c}>{c}</li>)}</ul>
}

/** Lost first, then gained, then kept, each named in words. */
function ClaimChanges({ diff, planned }: { diff: ReturnType<typeof claimDiff>; planned: string[] }) {
  const groups = [['Loses', diff.lost], ['Gains', diff.gained], ['Keeps', diff.kept]] as const
  return (
    <>
      {groups.filter(([, list]) => list.length > 0).map(([word, list]) => (
        <div key={word} className={word === 'Loses' ? 'ev2-own__lost' : undefined}>
          <h3 className="ev2-own__h3">{word} {plural(list.length, 'claim')}</h3>
          <Claims claims={list} planned={planned} label={`${word} claims`} />
        </div>
      ))}
    </>
  )
}

function Counts({ items }: { items: [string, number | string | undefined][] }) {
  return (
    <dl className="ev2-own__counts">
      {items.filter(([, v]) => v !== undefined).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
    </dl>
  )
}

/** Stands where the counts would be, or above them when they are partial. */
function FilesReadNote({ read }: { read: ReturnType<typeof filesRead> }) {
  if (read === 'all') return null
  return (
    <p>
      {read === 'none'
        ? 'The files were not read, so the number of files is not known.'
        : 'The file counts cover only the repositories that were read.'}
    </p>
  )
}

/** One component of a repository manifest, folded until opened. */
function ChangeItem({ p, change }: { p: ComponentProposal; change: ProposalChange }) {
  const claims = change.ownership_claims ?? []
  const files = filesRead(p.review) === 'none' ? undefined : newlyOwnedFor(p.review, change.component_id)
  const replaces = change.action !== 'create'
  const before = replaces ? p.review?.claims_before?.[change.component_id] : undefined
  const diff = before ? claimDiff(before, claims) : undefined
  const planned = plannedOf(p.review, change.component_id)
  const [opened, setOpened] = useState(false)
  return (
    <details className="ev2-own__change" onToggle={(e) => { if (e.currentTarget.open) setOpened(true) }}>
      <summary>
        <RecordId id={change.component_id} className="ev2-reg__id" nested />
        <span className="ev2-queue__sug">
          {diff ? `${plural(diff.lost.length, 'claim')} lost · ${diff.gained.length} gained` : plural(claims.length, 'claim')}
          {planned.length === 0 ? '' : ` · ${planned.length} planned`}
          {files === undefined ? '' : ` · ${plural(files, 'newly owned file')}`}
        </span>
        {replaces && claims.length === 0 && <strong className="ev2-own__none">Left with no claims</strong>}
      </summary>
      {opened && (
        <div className="ev2-own__changebody">
          {change.display_name && <p>{change.display_name}</p>}
          {replaces && !before && <p className="ev2-queue__sug">The current claims were not sent, so what is lost cannot be shown.</p>}
          {diff ? <ClaimChanges diff={diff} planned={planned} /> : <Claims claims={claims} planned={planned} />}
          {change.required_checks?.length ? <><h3 className="ev2-own__h3">Required checks</h3><RequiredChecks checks={change.required_checks} /></> : null}
          {files !== undefined && <FileList proposalRef={p.component_id} componentId={change.component_id} count={files} />}
        </div>
      )}
    </details>
  )
}

export function OwnershipSummary({ p }: { p: ComponentProposal }) {
  const r = p.review
  const read = filesRead(r)
  const counted = read === 'none' ? undefined : r
  if (!isManifest(p)) {
    return (
      <section className="ev2-reg__section" aria-label="Ownership">
        <h2 className="ev2-reg__h2">Claims</h2>
        <Claims claims={p.ownership_claims ?? []} planned={plannedOf(r)} />
        <FilesReadNote read={read} />
        {counted && <Counts items={[['Newly owned files', counted.newly_owned_count], ['Released files', counted.released_count]]} />}
        {counted && <FileList proposalRef={p.component_id} count={counted.newly_owned_count ?? 0} />}
        <h2 className="ev2-reg__h2 ev2-own__checkshead">Required checks</h2>
        <RequiredChecks checks={p.required_checks ?? []} />
      </section>
    )
  }
  const changes = p.changes ?? []
  const groups: [string, ProposalChange[]][] = [
    ['Creates', changes.filter((c) => c.action === 'create')],
    ['Changes the claims of', changes.filter((c) => c.action !== 'create')],
  ]
  const owned = r?.files_total !== undefined && r.unowned_after !== undefined ? r.files_total - r.unowned_after : undefined
  return (
    <section className="ev2-reg__section" aria-label="Ownership">
      <h2 className="ev2-reg__h2">Repository <code>{p.repo ?? 'unnamed'}</code></h2>
      <FilesReadNote read={read} />
      {read !== 'none' && (
        <Counts items={[
          ['Files owned after', owned], ['Files unowned after', r?.unowned_after],
          ['Newly owned files', r?.newly_owned_count], ['Released files', r?.released_count],
        ]} />
      )}
      {groups.filter(([, list]) => list.length > 0).map(([title, list]) => (
        <div key={title} className="ev2-reg__section">
          <h2 className="ev2-reg__h2">{title} {plural(list.length, 'component')}</h2>
          {list.map((c) => <ChangeItem key={c.component_id} p={p} change={c} />)}
        </div>
      ))}
    </section>
  )
}
