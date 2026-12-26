import {
  redirect,
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
} from '@tanstack/react-router'
import { AppShell } from '../shell/AppShell'
import { HomeRoute } from './HomeRoute'
import { PlaceholderRoute } from './PlaceholderRoute'
import { createSessionDetailRoute } from './SessionDetailRoute'
import { createAgentDetailRoute } from './AgentDetailRoute'
import { parseFeedSearch, parseFocus } from '../search/feedUrl'
import { parseRecipesSearch } from './recipesView'
import { createDocumentRecordRoute, createRecordRoute } from './recordRoute'
import {
  documentQueryOptions,
  featureQueryOptions,
  issueQueryOptions,
  lessonQueryOptions,
  planQueryOptions,
  taskQueryOptions,
} from '../api/queryOptions'

const rootRoute = createRootRoute({
  component: () => (
    <AppShell>
      <Outlet />
    </AppShell>
  ),
})

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: HomeRoute,
})

// AC-14 — six real record-detail routes, each with the loader + useSuspenseQuery
// + route-level Suspense contract enforced by createRecordRoute.
const taskRoute = createRecordRoute({
  getParentRoute: () => rootRoute,
  path: '/$project/task/$id',
  type: 'task',
  queryOptionsFor: taskQueryOptions,
})
const issueRoute = createRecordRoute({
  getParentRoute: () => rootRoute,
  path: '/$project/issue/$id',
  type: 'issue',
  queryOptionsFor: issueQueryOptions,
})
const featureRoute = createRecordRoute({
  getParentRoute: () => rootRoute,
  path: '/$project/feature/$id',
  type: 'feature',
  queryOptionsFor: featureQueryOptions,
})
const planRoute = createRecordRoute({
  getParentRoute: () => rootRoute,
  path: '/$project/plan/$id',
  type: 'plan',
  queryOptionsFor: planQueryOptions,
})
const lessonRoute = createRecordRoute({
  getParentRoute: () => rootRoute,
  path: '/$project/lesson/$id',
  type: 'lesson',
  queryOptionsFor: lessonQueryOptions,
})
const documentRoute = createDocumentRecordRoute({
  getParentRoute: () => rootRoute,
  path: '/document/$id',
  queryOptionsFor: documentQueryOptions,
})

// ENC-TSK-M18 (perf budget, AC-2): every non-Home top-level route is
// code-split via lazyRouteComponent so the initial "/" bundle (mobile
// default route) doesn't pay for Feed/Projects/Docs/Governance/Changelog/
// Coordination/SkillLibrary JS it doesn't need. `parseFeedSearch` stays a
// static import — it's a tiny pure function needed to validate the URL
// before the Feed chunk loads, not the Feed UI itself.
const feedRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/feed',
  validateSearch: parseFeedSearch,
  component: lazyRouteComponent(() => import('./FeedRoute'), 'FeedRoute'),
})

const projectsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/projects',
  component: lazyRouteComponent(() => import('./ProjectsRoute'), 'ProjectsRoute'),
})
/**
 * ENC-TSK-S98-0C (ENC-PLN-108 W3.3), DOC-5E1E205FA664 section 5.9: the Plans timeline. Declared like /projects, with
 * `?project=` validated the way /docs does it so a filtered view is a shareable URL.
 */
const plansRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/plans',
  validateSearch: (raw: Record<string, unknown>) => ({
    project: typeof raw.project === 'string' ? raw.project : '',
  }),
  component: lazyRouteComponent(() => import('./PlansRoute'), 'PlansRoute'),
})

const docsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/docs',
  // ENC-TSK-P59: project-card "Docs" links land pre-filtered by project.
  validateSearch: (raw: Record<string, unknown>) => ({
    project: typeof raw.project === 'string' ? raw.project : '',
    // DVP-TSK-995: the header SearchLauncher navigates with focus=1; keep it so the page can autoFocus.
    ...(parseFocus(raw) ? { focus: 1 as const } : {}),
  }),
  component: lazyRouteComponent(() => import('./DocsRoute'), 'DocsRoute'),
})
const governanceRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/governance',
  component: lazyRouteComponent(() => import('./GovernanceRoute'), 'GovernanceRoute'),
})
const changelogRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/changelog',
  component: lazyRouteComponent(() => import('./ChangelogRoute'), 'ChangelogRoute'),
})
const coordinationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/coordination',
  // ENC-TSK-M19: lets Home's "Requires io" queue deep-link an escalation row
  // straight to the Escalations tab (?tab=escalations) instead of landing on
  // the default Sessions tab.
  validateSearch: (raw: Record<string, unknown>) => ({
    tab: typeof raw.tab === 'string' ? raw.tab : '',
  }),
  component: lazyRouteComponent(() => import('./CoordinationRoute'), 'CoordinationRoute'),
})
const skillLibraryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/skills',
  component: lazyRouteComponent(() => import('./SkillLibraryRoute'), 'SkillLibraryRoute'),
})
const escalationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/escalations',
  // ENC-TSK-O40: the io approval cockpit. CoordinationRoute's Escalations tab
  // stays as the read-only monitor view; this is the decision surface.
  // ENC-TSK-V26: Home links to the waiting deploys with ?tab=deploys.
  validateSearch: (raw: Record<string, unknown>): { tab?: 'deploys' } => (raw.tab === 'deploys' ? { tab: 'deploys' } : {}),
  component: lazyRouteComponent(() => import('./EscalationsRoute'), 'EscalationsRoute'),
})
// DVP-TSK-A24 (E4-R31): push deep link; opens that escalation with Approve/Deny above the fold.
const escalationDeepRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/escalations/$escalationId',
  component: lazyRouteComponent(() => import('./EscalationsRoute'), 'EscalationDeepRoute'),
})
// ENC-TSK-S81: component registry read surface (list + detail).
const componentRegistryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/component-registry',
  component: lazyRouteComponent(() => import('./ComponentRegistryRoute'), 'ComponentRegistryRoute'),
})
const proposalReviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/component-registry/proposals/$ref',
  component: lazyRouteComponent(() => import('./ProposalReviewRoute'), 'ProposalReviewRoute'),
})
const componentDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/component-registry/$componentId',
  component: lazyRouteComponent(() => import('./ComponentRegistryRoute'), 'ComponentDetailRoute'),
})
// ENC-TSK-Q84: the shared @io-kit/settings page (Notifications + Passkeys sections).
const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/settings',
  component: lazyRouteComponent(() => import('./SettingsRoute'), 'SettingsRoute'),
})
// Legacy deep link: now a section of /settings.
const notificationSettingsRedirectRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/settings/notifications',
  beforeLoad: () => {
    throw redirect({ to: '/settings', hash: 'notifications', replace: true })
  },
})
// DVP-TSK-974: recipes over the primitive (lazy chunks; the kits stay out of the initial bundle).
const recipesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/recipes',
  validateSearch: parseRecipesSearch,
  component: lazyRouteComponent(() => import('./RecipesRoute'), 'RecipesRoute'),
})
const recipeRunRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/recipes/runs/$runId',
  validateSearch: parseRecipesSearch,
  component: lazyRouteComponent(() => import('./RecipeRunRoute'), 'RecipeRunRoute'),
})
const recipeDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/recipes/$recipeId',
  validateSearch: parseRecipesSearch,
  component: lazyRouteComponent(() => import('./RecipeDetailRoute'), 'RecipeDetailRoute'),
})
// recipe_run.start is flag-gated out of the generic registry; the palette command lands on the recipe list, whose
// detail pages render the start inputs as a generated form.
const recipeStartRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/actions/recipe_run.start',
  component: lazyRouteComponent(() => import('./RecipesRoute'), 'RecipesRoute'),
  beforeLoad: () => {
    throw redirect({ to: '/recipes', search: { project: 'enceladus' } })
  },
})
const sessionRoute = createSessionDetailRoute(() => rootRoute)
const agentDetailRoute = createAgentDetailRoute({ getParentRoute: () => rootRoute })

// Remaining shell nav placeholders not yet built out (component registry,
// deployment manager, access tokens, terminal sessions).
const shellNavRoutes = [
  { path: '/deployments', title: 'Deployment manager' },
  { path: '/access-tokens', title: 'Access tokens' },
  { path: '/terminal-sessions', title: 'Terminal sessions' },
] as const

const placeholderRoutes = shellNavRoutes.map(({ path, title }) =>
  createRoute({
    getParentRoute: () => rootRoute,
    path,
    component: () => <PlaceholderRoute title={title} />,
  }),
)

const actionsIndexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/actions',
  component: lazyRouteComponent(() => import('../actions/ActionsRoute'), 'ActionsIndexRoute'),
})
// DVP-TSK-895: generic coverage. Bespoke routes keep precedence; every other registry action lands here.
const actionFormRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/actions/$action',
  component: lazyRouteComponent(() => import('../actions/ActionsRoute'), 'ActionFormRoute'),
})

const routeTree = rootRoute.addChildren([
  indexRoute,
  actionsIndexRoute,
  recipeStartRoute,
  actionFormRoute,
  recipesRoute,
  recipeRunRoute,
  recipeDetailRoute,
  feedRoute,
  projectsRoute,
  plansRoute,
  docsRoute,
  governanceRoute,
  changelogRoute,
  coordinationRoute,
  skillLibraryRoute,
  escalationsRoute,
  escalationDeepRoute,
  componentRegistryRoute,
  proposalReviewRoute,
  componentDetailRoute,
  settingsRoute,
  notificationSettingsRedirectRoute,
  sessionRoute,
  agentDetailRoute,
  ...placeholderRoutes,
  taskRoute,
  issueRoute,
  featureRoute,
  planRoute,
  lessonRoute,
  documentRoute,
])

export const router = createRouter({
  routeTree,
  defaultPreload: 'intent',
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
