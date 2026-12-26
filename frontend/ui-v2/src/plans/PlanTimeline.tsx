/** ENC-TSK-U94: a plan's waves over time on its own page on a phone, one tap behind its row in the Plans list. */
import { PhoneSection } from '../components/PhonePage'
import { SkeletonCard } from '../components/SkeletonCard'
import { useNowTick } from './clock'
import { PlanCard } from './PlanCard'
import { PlansLegend } from './PlansLegend'
import { PlanTipProvider } from './PlanTip'
import { planViewsOf } from './planViews'
import { usePlansLens } from './usePlansLens'
import { getDeviceWaveOverrideStore, useWaveOverrides } from './waveOverrides'
import './plans.css'
import './plansList.css'

export function PlanTimeline({ planId }: { planId: string }) {
  const lens = usePlansLens({ only: planId })
  const now = useNowTick()
  const store = getDeviceWaveOverrideStore()
  const overrides = useWaveOverrides(store)
  const [view] = planViewsOf(lens.rows.filter((r) => r.item_id === planId), lens.rows, now)
  // A plan the list does not hold yet, or one with no tasks, has nothing to draw.
  if (!lens.loading && !view?.waves.length) return null
  return (
    <PhoneSection title="Timeline">
      {lens.loading || !view ? (
        <SkeletonCard label="Loading the timeline" />
      ) : (
        <div className="pl ev2-pls__timeline">
          {lens.timeScaleError ? <p className="pl-note" role="status">The times could not be read, so bars are missing.</p> : null}
          <PlanTipProvider>
            <PlanCard plan={view} overrides={overrides} onToggle={store.set} />
          </PlanTipProvider>
          <PlansLegend />
        </div>
      )}
    </PhoneSection>
  )
}
