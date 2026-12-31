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
  if (type === 'repo_add' && scalar(p.repo) && p.grant_write === true) return `Let agents open pull requests in ${p.repo}.`
  if (type === 'repo_add' && scalar(p.repo)) return `Add the ${p.private === false ? 'public' : 'private'} repository ${p.repo}.`
  const calls = card.proposedCalls ?? []
  if (calls.length > 0) return `Run ${calls.map((c) => c.capability).join(', then ')}${isLink(target) ? '' : ` on ${target}`}.`
  if (card.candidates?.length) return `Choose one of ${card.candidates.length} answers.`
  if (isLink(target)) return 'Let a run that waits at GitHub continue.'
  return typeof type === 'string' && type !== '' ? `Apply ${words(type)} to ${target}.` : `Decide about ${target}.`
}

const quoted = (v: string | number | boolean) => (typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v))

/** A field of the record as it is now: the hub's own reading, on the card next to what the request would make of it. */
const nowIs = (card: Fields, field: string): unknown => (card.diff?.before as Fields | undefined)?.[field as keyof Fields]

/**
 * What the request itself does, by its kind; `known` are the payload fields these sentences say. A yes is given on them,
 * so they say everything the hub's card does (coordination_api's diff, enceladus_shared/repo_add.py card_text).
 */
export function requestLines(card: Fields, now: number = Date.now()): { lines: string[]; known: string[] } {
  const p = payloadOf(card)
  const target = card.subject.record_id
  const type = card.mutation_type
  if (type === 'direct_state_override' && scalar(p.target_status)) {
    const fields = p.field_values !== null && typeof p.field_values === 'object' ? Object.entries(p.field_values) : []
    const plain = fields.every(([, v]) => scalar(v))
    return {
      lines: [
        `${target} is set to ${words(String(p.target_status))}, without the usual steps and proofs before it.`,
        ...fields.flatMap(([key, v]) => (scalar(v) ? [`Its ${words(key)} is set to ${quoted(v)}.`] : [])),
      ],
      known: ['target_status', ...(plain ? ['field_values'] : [])],
    }
  }
  if (type === 'deploy_arc_change' && scalar(p.new_deploy_arc_type)) {
    const named = p.current_deploy_arc_type
    const read = nowIs(card, 'transition_type')
    const from = scalar(read) ? read : named
    return {
      lines: [
        `From then on ${target} is closed by the rules of ${p.new_deploy_arc_type}${scalar(from) ? `, no longer by those of ${from}` : ''}.`,
        ...(scalar(named) && named !== from ? [`The request names ${named} as its rules today.`] : []),
      ],
      known: ['new_deploy_arc_type', 'current_deploy_arc_type'],
    }
  }
  if (type === 'delivery_lease' && scalar(p.repo)) {
    const days = typeof p.ttl_days === 'number' ? p.ttl_days : 7
    // The hub names the last holder even after its lease has run out, and does not say whether that session still runs.
    const last = nowIs(card, 'delivery_lease') as { session_id?: unknown; deadline?: unknown } | null | undefined
    const holder = last?.session_id
    const over = Date.parse(String(last?.deadline ?? '')) <= now
    return {
      lines: [
        `${scalar(p.session_id) ? p.session_id : 'The session'} may deliver to ${p.repo} for at most ${days} ${days === 1 ? 'day' : 'days'} from your approval. It ends sooner when the session ends or stands idle.`,
        ...(scalar(holder) && holder !== p.session_id && !over ? [`${holder} was given this last. A yes ends that.`] : []),
        p.merge_when_green === true
          ? 'It may merge when all checks pass, without asking you each time. Never into production.'
          : 'It may not merge without asking you.',
      ],
      known: ['repo', 'session_id', 'ttl_days', 'merge_when_green'],
    }
  }
  if (type === 'repo_add' && scalar(p.repo) && p.grant_write === true) {
    return {
      lines: [
        `Agents may open and update pull requests in ${p.repo}. It is already registered on this project.`,
        'Nothing changes on GitHub, and nothing else about the repository changes here.',
        'Merges there happen only on your word.',
      ],
      known: ['repo', 'grant_write'],
    }
  }
  if (type === 'repo_add' && scalar(p.repo)) {
    const open = p.private === false
    return {
      lines: [
        `The ${open ? 'public' : 'private'} repository ${p.repo} is created if it does not exist. One that exists is registered as it is.`,
        ...(open ? ['Anyone on the internet can read it.'] : []),
        p.tied_to_other_people === true
          ? 'The request says it is tied to other people: agents may open and update pull requests there, but not read its code.'
          : 'The request says it is not tied to other people: agents may read all its code, also what is already there, and open and update pull requests.',
        'Merges there happen only on your word.',
        'A new repository starts without branch rules or a deploy gate.',
        ...(scalar(p.description) ? [`A new one is described as: ${p.description}`] : []),
      ],
      known: ['repo', 'private', 'tied_to_other_people', 'description'],
    }
  }
  return { lines: [], known: [] }
}

/** "tomorrow at 9:00", "on Dec 26 at 9:00". */
const inSentence = (at: string) => {
  const [day = '', time = ''] = at.split(', ')
  return `${/^(Today|Tomorrow|Yesterday)$/.test(day) ? day.toLowerCase() : `on ${day}`} at ${time}`
}

/** "What will happen", one line each, in the order it matters to the person who decides. */
export function effectsOf(card: GateCard, now?: number): string[] {
  const out: string[] = []
  const calls = card.proposedCalls ?? []
  for (const c of calls) out.push(`${c.capability} runs once.`)
  const { lines, known } = requestLines(card)
  out.push(...lines)
  for (const [key, value] of Object.entries(payloadOf(card))) {
    if (scalar(value) && !known.includes(key)) out.push(`The ${words(key)} is set to ${quoted(value)}.`)
  }
  // Never let a short list pass for the whole request.
  if (Object.entries(payloadOf(card)).some(([key, v]) => v !== null && typeof v === 'object' && !known.includes(key))) out.push('More is listed in the exact request below.')
  const blast = card.blastRadius
  if (blast?.records) out.push(`${blast.records} ${blast.records === 1 ? 'record changes' : 'records change'}.`)
  if (blast?.irreversible || calls.some((c) => c.annotations?.destructiveHint || c.method === 'DELETE')) out.push('This cannot be undone.')
  if (card.state === 'pending' || card.state === 'snoozed') {
    const at = phoneTime(card.expiresAt, now)
    const end = { deny: 'it is denied', regenerate: 'it is asked again', auto_clear: 'it goes away' }[card.onExpire]
    if (at && end) out.push(`Without an answer ${end} ${inSentence(at)}.`)
  }
  return out
}
