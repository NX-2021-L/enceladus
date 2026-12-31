# Enceladus MCP Server Assets

This directory is the canonical source for Enceladus MCP runtime assets used by:

- local/desktop MCP sessions
- host-v2 bootstrap flows
- briefing templates under `briefings/` (via canonical installer wrapper)

## Core Files

- `server.py`
- `dispatch_plan_generator.py`
- `install_profile.sh`
- `host_v2_first_bootstrap.sh`
- `host_v2_user_data_template.sh`
- `create_host_v2_launch_template.sh`

## Sync Rule

Briefing templates and wrappers must call this canonical installer/runtime path.
Do not copy `server.py` or `dispatch_plan_generator.py` into briefing subfolders;
that drift caused historical MCP transport mismatches.

## Deployment Policy

- Keep MCP source versioned in Git.
- Deploy coordination/runtime lambdas through their normal deploy scripts.
- Run MCP stdio smoke validation after installer or path changes.

## GitHub Actions

Sessions reach GitHub only through these actions, as the enceladus-integration App. Names and arguments
come from `search` action `actions.schemas`. Every refusal carries a Rule and a Next step with its owner.

Reads (`search` tool). They need no checkout and no lease. `repo` is `owner/name` from `code.repos`;
a repo that is excluded or not classified is refused.

- `github.pr.list {repo}`: the open pull requests.
- `github.pr.status {repo, number}`: one pull request with the newest run of each workflow.
- `github.ci.failure {repo, number | run_id}`: the failing job and step, a short log, and the head sha.
- `github.deploy.status {repo, ref}`: the deploy runs for a branch or tag, newest first.

Writes (`execute` tool). Each takes `record_id`, `provider`, `sci` and `governance_hash`:

- `github.commit.create {branch, base_sha, message, files | revert_of}`: commits to an `agent/*` branch with no git on the host. Needs the task at `coding-complete` or later. `base_sha` is the branch's tip (or, for a new branch, a commit on the repo's working branch; `code.tree` returns the commit it read); a moved branch is `HEAD_MOVED`, and a ref is never forced. `files` is `[{path, content | content_base64 | delete: true, mode?}]`: no path under `.github/workflows`, none with `..` or `.git`, no content matching the repo's secret patterns, at most 50 files, 512 KiB a file and 2 MiB in all. `revert_of` (40 hex) sends the inverse of one commit instead, where every path it touched still holds what it left (else `REVERT_CONFLICT` lists the paths). It returns `commit_sha`, which `checkout.advance committed` takes as `transition_evidence.commit_sha`.
- `github.pr.open` (optional `draft`): opens the task's pull request.
- `github.pr.update_branch {pr_number}`: brings the base branch into the pull request as a merge commit.
- `github.pr.merge {pr_number}`: merges when every newest run is green; a merge commit, and the branch is kept.
- `github.train.*`: several finished tasks of one repo on one pull request, checked once and merged once on io's word. The builder calls `board` and `leave` (`record_id` is the task); the session holding the plan calls `seat`, `depart`, `drop` and `merge` (`record_id` is the plan, with `repo`); `github.train.status {repo}` (`search` tool) shows all of it. Off for every repo until io turns it on (`TRAINS_NOT_ENABLED`).

What a write needs:

- a server-minted session: `provider` is its `ENC-SES` id and `sci` is the Session Claim ID from `agent.claim`;
- the task checked out by that session, with `deploy_target` set to `gamma` or `prod`;
- for `github.pr.open`, the task committed, with its commit-complete id (CCI) on record;
- on a repo that requires one, the delivery lease held by that same session. Today that is
  `NX-2021-L/enceladus` alone; on any other repo a merge needs io's word through the repo's registry mark.

The delivery lease belongs to one session and one repo. A session asks for it by filing an escalation with
`mutation_type` `delivery_lease` and payload `{repo, session_id, ttl_days, merge_when_green}`. io approves it
on the escalations page (`/escalations/<id>`) and can end it there at any time with "End this permission".
It also ends when the session is idle for 2 hours or retires, and at most 24 hours after the claim.
Merging into production is never part of it.

A repository that does not exist yet, or is not registered, is asked for the same way: an escalation with
`mutation_type` `repo_add` and payload `{repo, private, description, tied_to_other_people}` against the task that
needs it. io's approval creates it (private unless the card says public) and registers it on the project. It
starts with a README on its default branch, so code arrives by pull request. Nothing here deletes a repository or changes its visibility or settings.
A repository that is registered but answers `REPO_NOT_WRITABLE` needs only its write mark: the same card with payload
`{repo, grant_write: true}`. io's approval turns the mark on and changes nothing else.
