/**
 * DVP-TSK-A20: the data and decide path of the restored escalations cockpit. ONE all-projects
 * source (project_id=*): no per-project fan-out and no ESC-only reader (DVP-TSK-981 AC1). Every
 * verdict goes through the kit: If-Match (the card etag) + subject version, an Idempotency-Key,
 * the callHash for approvals that run a call, and a step-up proof for high/critical or
 * requiredAuth step_up cards. The backend remains the arbiter of the human-only gates.
 */
import {
  allowedVerdicts, approve, assertVerdictAllowed, callHashFor, cardFromConflict, createGateSource, deny, GateHttpError,
  makeIdempotencyKey, type DecideInput, type DecideReceipt, type GateCard, type State, type Verdict,
} from '@io-kit/gates'
import { ApprovalDecisionError, type ApprovalAdapter, type Verdict as BulkVerdict } from '@io-kit/approvals'
import { gateFetch, humanSession } from './GateInboxPanel'
import { toEscalationRows, type EscalationRow } from './escalationRows'

export const gateSource = createGateSource({ baseUrl: '', fetch: gateFetch, getHumanSession: humanSession })

/** Query key of the escalation feed, followed by its `compact` flag. */
export const ESCALATION_FEED_KEY = 'escalation-cockpit'

const PENDING: State[] = ['pending', 'snoozed']
const TERMINAL: State[] = ['decided', 'expired', 'superseded']
const TERMINAL_CAP = 100

export interface CockpitFeed {
  cards: GateCard[]
  terminalError: string | null
}

export async function fetchCockpitFeed(compact = false): Promise<CockpitFeed> {
  const pending = gateSource.list({ projects: 'all', state: PENDING })
  let terminalError: string | null = null
  const terminal = compact
    ? Promise.resolve<GateCard[]>([])
    : gateSource.list({ projects: 'all', state: TERMINAL, pageSize: TERMINAL_CAP }).catch((e: unknown) => {
        terminalError = e instanceof Error ? e.message : String(e)
        return [] as GateCard[]
      })
  const [p, t] = await Promise.all([pending, terminal])
  return { cards: [...p, ...t.slice(0, TERMINAL_CAP * 3)].map(normalizeCard), terminalError }
}

function arrayField<T>(value: unknown): T[] | undefined {
  let v = value
  if (typeof v === 'string') {
    try { v = JSON.parse(v) } catch { return undefined }
  }
  return Array.isArray(v) ? (v as T[]) : undefined
}

/**
 * DVP-TSK-B30: the hub stores producer and recipe gate fields as JSON strings. A card served with
 * one unparsed (proposedCalls before B30) crashed EscalationDetail (`calls.map`) and made the kit
 * hash the legacy triple instead of the call, so read string arrays back and drop non-arrays.
 */
export function normalizeCard(card: GateCard): GateCard {
  return {
    ...card,
    proposedCalls: arrayField<NonNullable<GateCard['proposedCalls']>[number]>(card.proposedCalls),
    candidates: arrayField<NonNullable<GateCard['candidates']>[number]>(card.candidates),
    evidence: arrayField<GateCard['evidence'][number]>(card.evidence) ?? [],
  }
}

/**
 * ENC-TSK-R50 AC5: a 412 hands back the re-rendered card (fresh etag and subject version). Swap it
 * into the cached feed so the open modal decides against it at once, before the refetch lands.
 */
export function replaceCard(feed: CockpitFeed | undefined, card: GateCard): CockpitFeed | undefined {
  if (feed === undefined) return feed
  const same = (c: GateCard) => c.id === card.id && c.project_id === card.project_id
  return feed.cards.some(same) ? { ...feed, cards: feed.cards.map((c) => (same(c) ? card : c)) } : feed
}

export async function decideCard(
  card: GateCard,
  verdict: Verdict,
): Promise<DecideReceipt> {
  if (card.id === undefined || card.project_id === undefined || card.etag === undefined) {
    throw new Error('This card carries no etag yet, so it cannot be decided from here.')
  }
  assertVerdictAllowed(card, verdict)
  const input: DecideInput = {
    id: card.id, project: card.project_id, etag: card.etag, subjectVersion: card.subject.version,
    verdict, idempotencyKey: makeIdempotencyKey(card.id, verdict.type),
  }
  // ENC-TSK-R51 / ENC-ISS-865: every approve carries the callHash. A strict (explicit-kind)
  // mutation_type card has no proposedCalls, but the hub still requires one (428 without it);
  // callHashFor hashes the legacy {mutation_type, target_record_id, payload} triple the hub hashes.
  if (verdict.type === 'approve') {
    input.callHash = await callHashFor(card, verdict.candidateId)
  }
  return gateSource.decide(input)
}

export interface CockpitNotice {
  type: 'success' | 'warning' | 'error'
  header: string
  detail: string
  receipt?: string
}

export function describeReceipt(card: GateCard, verdict: Verdict, receipt: DecideReceipt): CockpitNotice {
  const dec = (receipt.decision ?? {}) as Record<string, unknown>
  const ref = [dec.hash, receipt.hash, receipt.receipt_id, receipt.id].find((v) => typeof v === 'string') as string | undefined
  return {
    type: 'success',
    header: `${verdict.type} recorded for ${card.id}`,
    detail: `${card.project_id} / ${card.kind}: the verdict is recorded as a receipt bound to the card version.`,
    receipt: JSON.stringify(ref ? { receipt: ref, ...(receipt.success !== undefined ? { success: receipt.success } : {}) } : receipt).slice(0, 600),
  }
}

// ES-R7: no step-up; a signed-in allow-listed approver decides any risk with the existing session.

/**
 * `fresh` is the re-rendered card a 412 carried (cardFromConflict) and `sent` the card the verdict
 * was posted against. A 412 is recoverable: the cockpit swaps in `fresh`, so the copy says what
 * changed and asks for a second look instead of reporting a failure (ENC-TSK-R50 AC5).
 */
export function describeError(e: unknown, fresh?: GateCard, sent?: GateCard): CockpitNotice {
  const message = e instanceof Error ? e.message : String(e)
  if (/redirect/i.test(`${(e as { name?: string })?.name ?? ''} ${message}`)) {
    return { type: 'warning', header: 'Continuing sign-in', detail: 'Continuing sign-in to confirm your identity; choose again when you return.' }
  }
  if (fresh !== undefined) {
    const reason = e instanceof GateHttpError ? e.reason : undefined
    if (reason === 'subject_changed') {
      const from = sent?.subject.version || '—'
      const to = fresh.subject.version || '—'
      return {
        type: 'warning', header: 'The record changed',
        detail: `The record changed since you opened this card (version ${from} to ${to}). Review the change and approve again.`,
      }
    }
    return {
      type: 'warning', header: 'The escalation changed',
      detail: 'This escalation changed since you opened it, and the card now shows its current state. Review it and choose again.',
    }
  }
  if (e instanceof GateHttpError && e.status === 428) {
    // ENC-TSK-R51 AC5: the hub names the precondition the request lacked; say that, not a generic failure.
    const hub = (e.body as { error?: unknown } | null)?.error
    return {
      type: 'error', header: 'This escalation could not be approved',
      detail: typeof hub === 'string' && hub !== '' ? hub : message,
    }
  }
  return { type: 'error', header: 'Decision was not recorded', detail: message }
}

/* ---- Bulk decide (ENC-TSK-T44, DOC-DB9467D97540 §5, D-01..D-08, D-12) -------------------------------------- */

export type { BulkVerdict }

/** The queue's reject is the hub's deny; a bulk approve never picks a candidate (candidate cards are single-card). */
export function hubVerdict(verdict: BulkVerdict, note: string): Verdict {
  return verdict === 'approve' ? approve(undefined) : deny(note)
}

/**
 * Why a row cannot join a bulk decision, or null when it can. The line is drawn on destructiveness, not on risk
 * (D-01, D-02): a proposed call with destructiveHint or method DELETE, an irreversible blast radius or a step_up
 * requirement keeps a card on the single-card flow, as do repository cards (repo_add), candidates and acknowledge-only cards (D-12) and cards the hub
 * derives at read time (paused approvals, stale locks), which have no stored record to decide.
 * With no verdict, a row qualifies when either Approve or Deny could take it.
 */
export function bulkBlockReason(row: EscalationRow, canDecide: boolean, verdict?: BulkVerdict): string | null {
  const card = row.card
  if (row.bucket !== 'pending') return 'not pending'
  // The hub's decide route serves stored escalation records of any kind. Derived cards (paused GitHub approvals
  // DRV-PA-*, stale locks DRV-SL-*) exist only at read time, so a decide on them is a 404 (io's gamma test).
  if (isDerivedCard(card)) return 'derived'
  if (!row.decidable || !canDecide) return 'not decidable here'
  const allowed = allowedVerdicts(card)
  const wanted = verdict === undefined ? ['approve', 'deny'] : [verdict === 'approve' ? 'approve' : 'deny']
  if (!wanted.some((v) => (allowed as string[]).includes(v))) return 'acknowledge-only'
  if (card.candidates) return 'has candidates'
  const calls = card.proposedCalls ?? []
  if (calls.some((c) => c.annotations?.destructiveHint === true)) return 'destructive call'
  if (calls.some((c) => c.method === 'DELETE')) return 'DELETE call'
  if (card.blastRadius?.irreversible === true) return 'irreversible'
  if (card.requiredAuth === 'step_up') return 'step-up'
  // What agents may do in a repository is read on its own card, also when the approval could be taken back.
  if ((card as GateCard & { mutation_type?: unknown }).mutation_type === 'repo_add') return 'repository card'
  return null
}

/** A card the hub builds at read time (include_derived) rather than a stored escalation record. */
export function isDerivedCard(card: GateCard): boolean {
  return (card as GateCard & { derived?: unknown }).derived === true || (card.id ?? '').startsWith('DRV-')
}

export function bulkEligible(row: EscalationRow, canDecide: boolean, verdict?: BulkVerdict): boolean {
  return bulkBlockReason(row, canDecide, verdict) === null
}

const time = (iso: string | undefined) => {
  const t = iso ? Date.parse(iso) : NaN
  return Number.isNaN(t) ? Infinity : t
}

/** Batch order: createdAt ascending, so the earlier request applies first when two cards share a target (D-06). */
export function batchOrder(rows: readonly EscalationRow[]): EscalationRow[] {
  return [...rows].sort((a, b) => time(a.createdAt) - time(b.createdAt) || a.key.localeCompare(b.key))
}

const RISK_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }

/** Confirm-modal order: critical and high first, so they are read first (D-01); then the batch order. */
export function reviewOrder(rows: readonly EscalationRow[]): EscalationRow[] {
  return batchOrder(rows).sort((a, b) => (RISK_RANK[a.risk] ?? 4) - (RISK_RANK[b.risk] ?? 4))
}

/** A refused bulk decision, carrying the cockpit's copy for it (describeError) so the result flash reuses it. */
export class EscalationDecisionError extends ApprovalDecisionError<EscalationRow> {
  readonly notice: CockpitNotice
  constructor(status: number, notice: CockpitNotice, refreshed?: EscalationRow) {
    super(status, notice.detail, refreshed)
    this.name = 'EscalationDecisionError'
    this.notice = notice
  }
}

/**
 * The escalation adapter for @io-kit/approvals (§5). decide is the unchanged decideCard path (If-Match etag, subject
 * version, a fresh Idempotency-Key, callHash on approve). A refusal becomes an ApprovalDecisionError whose 412
 * carries the re-rendered card as a row, so decideEach hands it back and the cockpit swaps it into its cache.
 * The cockpit owns its rows in TanStack Query (D-08), so list() is only here to complete the contract.
 */
export const escalationAdapter: ApprovalAdapter<EscalationRow, string, DecideReceipt> = {
  list: async () => toEscalationRows((await fetchCockpitFeed(true)).cards).filter((r) => r.bucket === 'pending'),
  key: (row) => row.key,
  version: (row) => row.card.etag ?? '',
  decide: async (row, verdict, note) => {
    try {
      return await decideCard(row.card, hubVerdict(verdict, note))
    } catch (e) {
      const conflict = cardFromConflict(e)
      const fresh = conflict === undefined ? undefined : normalizeCard(conflict)
      const status = e instanceof GateHttpError ? e.status : fresh !== undefined ? 412 : 0
      throw new EscalationDecisionError(status, describeError(e, fresh, row.card), fresh === undefined ? undefined : toEscalationRows([fresh])[0])
    }
  },
}
