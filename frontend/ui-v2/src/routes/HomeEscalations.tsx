import { lazy, Suspense } from 'react'
import type { EscalationsCockpit as CockpitType } from './EscalationsCockpit'
import { loadOrFallback, reloadToLatest } from '../shell/phoneShell'
import { Button } from '../design-system'

// Its own download, so the first load does not carry the decide flow (ENC-TSK-U81).
const EscalationsCockpit = lazy(() =>
  loadOrFallback<typeof CockpitType>(() => import('./EscalationsCockpit').then((m) => m.EscalationsCockpit), EscalationsMissing))

/** In the list's place when it cannot be downloaded: after a release, a reload fetches the current files. */
function EscalationsMissing() {
  return (
    <div className="home-route__queue-wait" role="alert">
      The escalations did not load.
      <Button variant="normal" onClick={() => void reloadToLatest()}>Reload</Button>
    </div>
  )
}

/** Home's "Requires io" list. While it downloads, a box of the empty list's size holds its place. */
export function HomeEscalations() {
  return (
    <Suspense fallback={<div className="home-route__queue-wait">Loading escalations…</div>}>
      <EscalationsCockpit compact />
    </Suspense>
  )
}
