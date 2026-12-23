// Legacy DM Gen2 reader (ENC-TSK-F62), retired by ENC-TSK-T62 / ENC-ISS-934.
//
// These functions used to read api.github.com with a GitHub App installation
// token fetched from GET /api/v1/auth/github-token. That route returned the
// unnarrowed App token to any request carrying a cookie named
// enceladus_id_token, so the route and its client (api/githubToken.ts) were
// removed. No browser code may hold a GitHub credential.
//
// The exports keep their signatures so useGitHubDeployments and its two
// consumers still compile. Each call rejects without touching the network:
// the Deployment Manager page shows its error state and the approval banner
// stays hidden.

import type {
  GitHubDeployment,
  GitHubDeploymentStatus,
  GitHubWorkflowRun,
} from '../types/githubDeployments'

const REPO = 'NX-2021-L/enceladus'

function retired<T>(path: string): Promise<T> {
  return Promise.reject(
    new Error(`GitHub reader retired: the browser token route was removed (ENC-ISS-934) — ${path}`),
  )
}

export async function fetchDeployments(limit = 20): Promise<GitHubDeployment[]> {
  return retired<GitHubDeployment[]>(`/repos/${REPO}/deployments?per_page=${limit}`)
}

export async function fetchDeploymentStatuses(
  deploymentId: number,
): Promise<GitHubDeploymentStatus[]> {
  return retired<GitHubDeploymentStatus[]>(`/repos/${REPO}/deployments/${deploymentId}/statuses`)
}

export async function fetchRecentRuns(limit = 30): Promise<GitHubWorkflowRun[]> {
  return retired<GitHubWorkflowRun[]>(`/repos/${REPO}/actions/runs?per_page=${limit}`)
}
