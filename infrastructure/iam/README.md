# infrastructure/iam

IAM trust policies and role-shape definitions for the Deployment Manager Gen2
pipeline (ENC-FTR-090, ENC-PLN-041 Phase 0 / ENC-TSK-F58).

The Gen2 pipeline uses short-lived tokens via GitHub Actions OIDC federation. Each
deploy target has its own role with a trust policy scoped by environment. No
long-lived AWS access keys live in GitHub secrets under Gen2.

## Files

- `github-actions-v3-prod-deploy-role-trust-policy.json` \u2014 trust policy for
  `GitHubActions-V3Prod-DeployRole`. Allows `sts:AssumeRoleWithWebIdentity` from the
  GitHub OIDC provider ONLY for workflow runs that target the `prod` environment.

- `github-actions-ui-deploy-role-trust-policy.json` \u2014 trust policy for
  `enceladus-ui-deploy-github-role` (ref main, main:*, and the environments prod, gamma and, until the old ones are retired, their old names).
  Mirrors the live role as read back 2026-12-23 (ENC-TSK-T84).

- `release-bot-installation-README.md` \u2014 AC-2 prerequisite runbook for installing
  the release-bot GitHub App. Installation is a GitHub UI action performed by the
  repo admin; this file captures the required scope, webhook events, and the
  distinct-identity invariant that prevents self-approval rejection.

## Trust policy invariant

Every trust policy MUST use `StringEquals` on `token.actions.githubusercontent.com:sub`.
`StringLike` would allow a workflow to impersonate a different environment by crafting
its `sub` claim against the wildcard. ENC-FTR-090 AC-3 explicitly requires `StringEquals`.

The `sub` claim format produced by GitHub OIDC is:
```
repo:<owner>/<repo>:environment:<environment-name>
```

For Gen2, the environments `prod` and `gamma` (the old names are still trusted until those environments are retired) are GitHub-configured environments
with a required-reviewer rule. A workflow can only produce that `sub` if it is
already gated by the environment's required-reviewer approval. The OIDC trust
policy is the second gate \u2014 AWS side.

## How to apply

```
aws iam create-role \
  --role-name GitHubActions-V3Prod-DeployRole \
  --assume-role-policy-document \
    file://infrastructure/iam/github-actions-v3-prod-deploy-role-trust-policy.json
```

Permissions policies are attached in Phase 2 / F60 when the reusable deploy workflow
lands.

## Related

- ENC-TSK-F58 (this task) \u2014 Phase 0 Foundation
- ENC-TSK-F60 \u2014 Phase 2 Deploy Workflow (consumes these roles)
- ENC-FTR-090 AC-3 \u2014 OIDC env-scoped trust policy invariant

## Managed policies recorded from live (ENC-TSK-T99)

The CFN deploy role's log grants live in the managed policy `enceladus-cfn-deploy-logs-ops`,
applied by hand because the role's inline budget is full (see the comment on `LogsReadOnly` in
`infrastructure/cloudformation/04-github-roles.yaml`, which says future logs grants extend this
managed policy). That template is not edited for this record: a change to it starts a full Gen2 run.

- `enceladus-cfn-deploy-logs-ops.live.policy.json` is exactly what is applied. It is a plain IAM
  document, and `tools/cfn_deploy_role_reach_guard.py` reads it as a grant source.
  - v3, applied 2026-12-23: v2's `CfnMetricFilterOps` plus `CodeReadLogGroupLifecycle` on
    `/aws/lambda/enceladus-code-read-gamma` and its streams (gamma only).
  - v4, applied 2026-12-23 (io approved; the coordination session applied it): the same, with production's
    two ARNs for `enceladus-code-read` (`/aws/lambda/enceladus-code-read` and `:*`) added to
    `CodeReadLogGroupLifecycle`. This file is v4.
- **Rollback:** v3 is v4 without those two production ARNs; v2 is v3 without the
  `CodeReadLogGroupLifecycle` statement. Set the older version as the policy's default version.
  With v2 live, the next gamma apply of a new function's log group is denied.
- When io applies the next grant the same way: put it in a `*.held-for-io.*.policy.json` file
  first (the guard does not read it), and when it is applied, replace the live file with it and
  delete the dated exception the guard then reports as stale.
