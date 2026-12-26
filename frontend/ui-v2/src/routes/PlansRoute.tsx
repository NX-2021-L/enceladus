/**
 * ENC-TSK-S98-0C (ENC-PLN-108 W3.3): the /plans route — the change that makes the Plans page visible.
 *
 * DOC-5E1E205FA664 section 5.9. The route is lazy and declared like /projects; `?project=` is validated like /docs
 * and is the single source of truth for the filter, so a filtered view is a shareable URL and the back button works.
 *
 * The page itself fetches nothing: `usePlansLens` reads the already-seeded corpus for structure and order, and asks
 * the plan-scoped read for the visible plans' times, one request per page (ENC-TSK-T47, DOC-AE30A50B5D31 D-3). The
 * route owns the project filter and the visible count so the lens knows which plans are visible. No polling is added
 * here — freshness belongs to the corpus heal loop, which already runs on every route (section 5.8).
 */

import { useState } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { PLAN_PAGE_SIZE } from '../plans/lens/selectPlans'
import { PlansPage } from '../plans/PlansPage'
import { usePlansLens } from '../plans/usePlansLens'
import { useNowTick } from '../plans/clock'
import { useDesktopViewport } from '../plans/useDesktopViewport'
import { PlansList } from '../plans/PlansList'
import { usePhoneShell } from '../shell/phoneShell'

export function PlansRoute() {
  const phone = usePhoneShell()
  return phone ? <PhonePlans /> : <WidePlans />
}

/** ENC-TSK-U94, board E8: the list needs no times, so it asks for none (count 0) and draws from the device copy. */
function PhonePlans() {
  const { project } = useSearch({ from: '/plans' }) as { project: string }
  const navigate = useNavigate()
  const lens = usePlansLens({ count: 0 })
  const now = useNowTick()
  return (
    <PlansList
      corpus={lens.rows}
      now={now}
      loading={lens.loading}
      error={lens.error}
      project={project ?? ''}
      onProjectChange={(next) => void navigate({ to: '/plans', search: next ? { project: next } : {}, replace: true })}
    />
  )
}

function WidePlans() {
  const { project } = useSearch({ from: '/plans' }) as { project: string }
  const navigate = useNavigate()
  // The visible count resets to the first page whenever the filter changes (the page did this itself before T47).
  const [paged, setPaged] = useState({ project: project ?? '', count: PLAN_PAGE_SIZE })
  const count = paged.project === (project ?? '') ? paged.count : PLAN_PAGE_SIZE
  const lens = usePlansLens({ project: project ?? '', count })
  // ENC-TSK-S99-0B (W4.2): the now edge moves on a sixty second tick. Arithmetic only -- it issues no request, which
  // is what keeps an idle page down to the application's own heal deltas (criterion 12).
  const now = useNowTick()
  // ENC-TSK-T53 (DOC-EF1B4457188F section 9.1): desktop expands every wave of a plan that is not complete.
  const desktop = useDesktopViewport()

  return (
    <PlansPage
      corpus={lens.rows}
      now={now}
      asOf={lens.asOf}
      stale={lens.stale}
      warm={lens.warm}
      loading={lens.loading}
      timeScaleLoading={lens.timeScaleLoading}
      timeScaleError={lens.timeScaleError}
      pendingPlanIds={lens.pendingPlanIds}
      desktop={desktop}
      error={lens.error}
      storageFault={lens.storageFault}
      onRefresh={lens.refresh}
      project={project ?? ''}
      count={count}
      onCountChange={(next) => setPaged({ project: project ?? '', count: next })}
      onProjectChange={(next) => {
        // Replace rather than push: flicking through the filter should not bury the previous page in history.
        void navigate({ to: '/plans', search: next ? { project: next } : {}, replace: true })
      }}
    />
  )
}
