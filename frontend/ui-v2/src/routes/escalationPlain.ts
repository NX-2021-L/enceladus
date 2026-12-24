/**
 * ENC-TSK-U94, board E6: what a card asks and what a yes does, in plain sentences for the phone page. Every sentence is
 * read from the card's own fields; the exact call stays one tap below (PhoneEscalation.tsx).
 */
import type { GateCard } from '@io-kit/gates'
import { phoneTime } from '../utils/phoneTime'

type Fields = GateCard & { mutation_type?: unknown; payload?: unknown }

const words = (v: string) => v.replace(/[_.-]+/g, ' ').trim()
export const payloadOf = (card: Fields): Record<string, unknown> =>
  card.payload !== null && typeof card.payload === 'object' && !Array.isArray(card.payload) ? (card.payload as Record<string, unknown>) : {}
const scalar = (v: unknown): v is string | number | boolean => ['string', 'number', 'boolean'].includes(typeof v) && v !== ''
const isLink = (v: string) => /^https?:/.test(v)

/** "What is asked", in one sentence. */
export function askedOf(card: GateCard): string {
  if (card.why?.summary && card.justification && card.why.summary !== card.justification) return card.why.summary
  const p = payloadOf(card)
  const target = card.subject.record_id
  const type = (card as Fields).mutation_type
  if (type === 'direct_state_override' && scalar(p.target_status)) return `Set ${target} to ${words(String(p.target_status))}.`
  if (type === 'deploy_arc_change' && scalar(p.new_deploy_arc_type)) {
    return `Change how ${target} is closed${scalar(p.current_deploy_arc_type) ? ` from ${p.current_deploy_arc_type}` : ''} to ${p.new_deploy_arc_type}.`
  }
  if (type === 'delivery_lease' && scalar(p.repo)) return `Let ${scalar(p.session_id) ? p.session_id : 'the session'} deliver to ${p.repo} for ${target}.`
  if (type === 'repo_add' && scalar(p.repo)) return `Add the ${p.private === true ? 'private ' : ''}repository ${p.repo}.`
  const calls = card.proposedCalls ?? []
  if (calls.length > 0) return `Run ${calls.map((c) => c.capability).join(', then ')}${isLink(target) ? '' : ` on ${target}`}.`
  if (card.candidates?.length) return `Choose one of ${card.candidates.length} answers.`
  if (isLink(target)) return 'Let a run that waits at GitHub continue.'
  return typeof type === 'string' && type !== '' ? `Apply ${words(type)} to ${target}.` : `Decide about ${target}.`
}

/** "What will happen", one line each, in the order it matters to the person who decides. */
export function effectsOf(card: GateCard, now?: number): string[] {
  const out: string[] = []
  const calls = card.proposedCalls ?? []
  for (const c of calls) out.push(`${c.capability} runs once.`)
  for (const [key, value] of Object.entries(payloadOf(card))) {
    if (scalar(value)) out.push(`${words(key)}: ${typeof value === 'boolean' ? (value ? 'yes' : 'no') : value}`)
  }
  // Never let a short list pass for the whole request.
  if (Object.values(payloadOf(card)).some((v) => v !== null && typeof v === 'object')) out.push('More is listed in the exact request below.')
  const blast = card.blastRadius
  if (blast?.records) out.push(`${blast.records} ${blast.records === 1 ? 'record changes' : 'records change'}.`)
  if (blast?.irreversible || calls.some((c) => c.annotations?.destructiveHint || c.method === 'DELETE')) out.push('This cannot be undone.')
  if (card.state === 'pending' || card.state === 'snoozed') {
    const at = phoneTime(card.expiresAt, now)
    const end = { deny: 'it is denied', regenerate: 'it is asked again', auto_clear: 'it goes away' }[card.onExpire]
    if (at && end) out.push(`Without an answer ${end}: ${at}.`)
  }
  return out
}
