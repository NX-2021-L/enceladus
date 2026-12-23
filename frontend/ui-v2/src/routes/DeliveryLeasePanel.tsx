/**
 * ENC-TSK-T66-0G: the delivery lease on the escalation page (BRD DOC-DAA271DB76AF, T-9 / A-14).
 *
 * Shown only under an APPROVED mutation_type delivery_lease card (leaseRepoOf). It reads the lease on the
 * card's repo and says in plain words whether it is active, which session holds it and when it ends. While
 * it is active there is one button, "End this permission", and one confirm step: nothing is sent until io
 * confirms. After it the lease reads as ended. The server decides who may end a lease (io's human sign-in
 * only); a refusal is shown in the server's words and the lease stays as read.
 *
 * The page's card may have been replaced by a newer grant on the same repo: the panel always shows the
 * repo's CURRENT lease and says so when it came from another card.
 */
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import type { GateCard } from '@io-kit/gates'
import { Alert, Button } from '../design-system'
import { Tag } from '../components/Pill'
import {
  formatLeaseTime, leaseRepoOf, leaseState, LeaseRouteError, readLease, revokeLease,
  type LeaseRead, type LeaseView,
} from './deliveryLease'

const KEY = 'delivery-lease'

function mergeWords(lease: LeaseView): string {
  return lease.merge_when_green === true
    ? 'It may merge pull requests when all checks pass, without asking you each time. Production is never included.'
    : 'It may not merge without asking you. Production is never included.'
}

export function DeliveryLeasePanel({ card }: { card: GateCard }) {
  const repo = leaseRepoOf(card)
  if (repo === null) return null
  return <LeaseBody repo={repo} cardId={card.id ?? card.item_id ?? ''} />
}

function LeaseBody({ repo, cardId }: { repo: string; cardId: string }) {
  const queryClient = useQueryClient()
  const [confirming, setConfirming] = useState(false)
  const [ending, setEnding] = useState(false)
  const [refusal, setRefusal] = useState<string | null>(null)
  const query = useQuery({ queryKey: [KEY, repo], queryFn: () => readLease(repo) })

  async function end() {
    setEnding(true)
    setRefusal(null)
    try {
      const lease = await revokeLease(repo)
      queryClient.setQueryData<LeaseRead>([KEY, repo], { lease, sessionLive: true })
      setConfirming(false)
    } catch (e) {
      setRefusal(e instanceof LeaseRouteError || e instanceof Error ? e.message : 'The lease was not ended.')
      setConfirming(false)
      // A conflict or a refusal may mean the lease moved: read it again so no stale control stays.
      void queryClient.invalidateQueries({ queryKey: [KEY, repo] })
    } finally {
      setEnding(false)
    }
  }

  const head = (
    <div className="ev2-esc__lease-head">
      <strong>Delivery permission</strong> <Tag code>{repo}</Tag>
    </div>
  )

  if (query.isPending) {
    return <div className="ev2-esc__lease" data-testid="delivery-lease">{head}<p className="ev2-esc__prose">Reading the permission…</p></div>
  }
  if (query.isError) {
    return (
      <div className="ev2-esc__lease" data-testid="delivery-lease">
        {head}
        <Alert type="warning" header="Could not read the permission">
          {query.error instanceof Error ? query.error.message : 'Unknown error'}
        </Alert>
        <div className="ev2-esc__actions"><Button variant="normal" onClick={() => void query.refetch()}>Try again</Button></div>
      </div>
    )
  }

  const read = query.data
  const state = leaseState(read)
  const lease = read.lease
  const session = lease?.session_id ?? 'a session'
  const replaced = lease?.escalation_id && cardId && lease.escalation_id !== cardId ? lease.escalation_id : null

  return (
    <div className="ev2-esc__lease" data-testid="delivery-lease" data-lease-state={state}>
      {head}
      {state === 'none' && <p className="ev2-esc__prose">No session holds a permission on this repo now.</p>}
      {state === 'active' && lease && (
        <p className="ev2-esc__prose">
          Active. Session <span className="ev2-esc__mono">{session}</span> may work on {repo} until {formatLeaseTime(lease.deadline)}, or until the session ends. {mergeWords(lease)}
        </p>
      )}
      {state === 'ended' && lease && (
        <p className="ev2-esc__prose">
          Ended. You ended the permission for session <span className="ev2-esc__mono">{session}</span> on {formatLeaseTime(lease.revoked_at)}. It can work on {repo} no more.
        </p>
      )}
      {state === 'expired' && lease && (
        <p className="ev2-esc__prose">
          Expired. The permission for session <span className="ev2-esc__mono">{session}</span> ran out on {formatLeaseTime(lease.deadline)}. There is nothing to end.
        </p>
      )}
      {state === 'session_ended' && lease && (
        <p className="ev2-esc__prose">
          Ended with the session. Session <span className="ev2-esc__mono">{session}</span> has ended, so its permission on {repo} no longer works. There is nothing to end.
        </p>
      )}
      {replaced && lease && (
        <p className="ev2-esc__prose" data-testid="delivery-lease-replaced">
          This page's card was replaced. The permission on {repo} now comes from <span className="ev2-esc__mono">{replaced}</span>.
        </p>
      )}
      {refusal && (
        <Alert type="error" header="The permission was not ended" dismissible onDismiss={() => setRefusal(null)}>
          {refusal}
        </Alert>
      )}
      {state === 'active' && !confirming && (
        <div className="ev2-esc__actions">
          <Button variant="normal" disabled={ending} onClick={() => setConfirming(true)}>End this permission</Button>
        </div>
      )}
      {state === 'active' && confirming && (
        <div className="ev2-esc__lease-confirm" data-testid="delivery-lease-confirm">
          <p className="ev2-esc__prose">
            End session <span className="ev2-esc__mono">{session}</span>'s permission on {repo} now? It stops at once and cannot be turned back on. Giving the permission again needs a new request that you approve.
          </p>
          <div className="ev2-esc__actions">
            <Button variant="normal" disabled={ending} onClick={() => setConfirming(false)}>Keep it</Button>
            <Button variant="primary" disabled={ending} onClick={() => void end()}>{ending ? 'Ending…' : 'Yes, end it'}</Button>
          </div>
        </div>
      )}
    </div>
  )
}
