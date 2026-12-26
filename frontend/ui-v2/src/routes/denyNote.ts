/**
 * ENC-ISS-A47: the kit sends the note of a deny as `reason`, the decide route stores `guidance_note`. The same text
 * goes along under both names, so the session that asked reads it. Every other request passes unchanged.
 */
export function withGuidanceNote(init?: RequestInit): RequestInit | undefined {
  if (init?.method !== 'POST' || typeof init.body !== 'string') return init
  let body: unknown
  try { body = JSON.parse(init.body) } catch { return init }
  if (typeof body !== 'object' || body === null) return init
  const { verdict, reason, guidance_note: note } = body as Record<string, unknown>
  if (verdict !== 'deny' || typeof reason !== 'string' || note !== undefined) return init
  return { ...init, body: JSON.stringify({ ...body, guidance_note: reason }) }
}
