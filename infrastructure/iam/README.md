# infrastructure/iam

IAM trust policies and role-shape definitions for the Deployment Manager Gen2
pipeline (ENC-FTR-090, ENC-PLN-041 Phase 0 / ENC-TSK-F58).

The Gen2 pipeline uses short-lived tokens via GitHub Actions OIDC federation. Each
deploy target has its own role with a trust policy scoped by environment. No
long-lived AWS access keys live in GitHub secrets under Gen2.

## Files

- `github-actions-v3-prod-deploy-role-trust-policy.json` \u2014 trust policy for
  `GitHubActions-V3Prod-DeployRole`. Allows `sts:AssumeRoleWithWebIdentity` from the
  GitHub OIDC provider ONLY for workflow runs that target the `v3-prod` environment.

- `github-actions-v4-prod-deploy-role-trust-policy.json` \u2014 trust policy for
  `GitHubActions-V4Prod-DeployRole`. Same pattern, scoped to `v4-prod`.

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

For Gen2, environments `v3-prod` and `v4-prod` are GitHub-configured environments
with a required-reviewer rule. A workflow can only produce that `sub` if it is
already gated by the environment's required-reviewer approval. The OIDC trust
policy is the second gate \u2014 AWS side.

## How to apply

```
aws iam create-role \
  --role-name GitHubActions-V3Prod-DeployRole \
  --assume-role-policy-document \
    file://infrastructure/iam/github-actions-v3-prod-deploy-role-trust-policy.json
aws iam create-role \
  --role-name GitHubActions-V4Prod-DeployRole \
  --assume-role-policy-document \
    file://infrastructure/iam/github-actions-v4-prod-deploy-role-trust-policy.json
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

- `enceladus-cfn-deploy-logs-ops.live.policy.json` is exactly what is applied: **v3, applied
  2026-12-23**. It is a plain IAM document. v3 is v2's `CfnMetricFilterOps` plus
  `CodeReadLogGroupLifecycle` (create, delete, retention, tag and list-tags on the log group
  `/aws/lambda/enceladus-code-read-gamma` and its streams), gamma only.
  `tools/cfn_deploy_role_reach_guard.py` reads this file as a grant source.
- **Rollback:** v2 is the same document without the `CodeReadLogGroupLifecycle` statement. Set v2
  as the policy's default version. With v2 live, the next gamma apply of a new function's log
  group is denied, and the guard run against a repo whose live file is v2 fails on it.
- `enceladus-cfn-deploy-logs-ops.held-for-io.production.policy.json` is v3 plus production's two
  log-group ARNs for `enceladus-code-read` (`/aws/lambda/enceladus-code-read` and `:*`) in
  `CodeReadLogGroupLifecycle`. It is NOT applied and the guard does not read it. Applying it is
  io's, with the production promotion.
- `tools/cfn_deploy_role_reach_map.json` carries one dated exception for `CodeReadLogGroup` on the
  production plane (owner ENC-TSK-T99). **When io applies the held policy, the exception stops
  firing and the build fails: that is the cue to replace the live file with the held one (same
  content, now applied) and delete the exception.**
