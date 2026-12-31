/** Pure rules of the ownership review (ENC-TSK-U25-0G, BRD DOC-1CF837073748 R2.6). The server owns validation. */
import type { ClaimConflict, ComponentFloor, ComponentProposal, ProposalReview } from '../api/components'

export const isManifest = (p: ComponentProposal) => p.proposal_type === 'manifest'

export const conflictsOf = (p: ComponentProposal): ClaimConflict[] => p.review?.conflicts ?? []

/** One claim per line; blank lines and surrounding spaces are dropped. Spaces inside a path are kept. */
export const claimLines = (text: string) => text.split('\n').map((l) => l.trim()).filter(Boolean)

/** A code component cannot be approved without claims; an older proposal has none, so io types them. */
export const needsClaims = (p: ComponentProposal, floor: ComponentFloor) =>
  !isManifest(p) && floor === 'code' && !(p.ownership_claims?.length)

/** Null when the claims were checked against the files. */
export function uncheckedReason(review: ProposalReview | undefined): string | null {
  const e = review?.existence
  const status = typeof e === 'string' ? e : e?.status
  if (status !== 'not_checked') return null
  const reason = (typeof e === 'object' ? e.reason : undefined) ?? review?.existence_reason
  return reason || 'no reason was given'
}

/** How much of the claimed files was read. With 'none' the server's counts are zeros that mean unknown. */
export function filesRead(review: ProposalReview | undefined): 'all' | 'some' | 'none' {
  if (uncheckedReason(review) === null) return 'all'
  return review?.commit || Object.keys(review?.commits ?? {}).length > 0 ? 'some' : 'none'
}

export const warningTexts = (review: ProposalReview | undefined) =>
  (review?.warnings ?? []).map((w) => (typeof w === 'string' ? w : w.message ?? '')).filter(Boolean)

export function newlyOwnedFor(review: ProposalReview | undefined, componentId: string): number | undefined {
  if (!review?.newly_owned) return undefined
  return review.newly_owned.filter((n) => n.component_id === componentId).reduce((sum, n) => sum + n.count, 0)
}

/** Claims for code that is still to be written (ENC-TSK-U28-0T); of one component when named. */
export const plannedOf = (review: ProposalReview | undefined, componentId?: string): string[] =>
  (review?.planned_claims ?? []).filter((c) => !componentId || c.component_id === componentId).map((c) => c.claim ?? '').filter(Boolean)

/** Repositories compare without case, paths with case (contract section 3). */
const claimKey = (claim: string) => {
  const i = claim.indexOf(':')
  return claim.slice(0, i).toLowerCase() + claim.slice(i)
}

export function claimDiff(before: string[], after: string[]) {
  const was = new Set(before.map(claimKey))
  const will = new Set(after.map(claimKey))
  return {
    lost: before.filter((c) => !will.has(claimKey(c))),
    gained: after.filter((c) => !was.has(claimKey(c))),
    kept: after.filter((c) => was.has(claimKey(c))),
  }
}

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
