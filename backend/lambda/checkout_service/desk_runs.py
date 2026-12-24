"""desk_runs.py -- the GitHub Actions run desk writes: rerun, start, dispatch.

ENC-TSK-T66-0R (ENC-PLN-109, lane B; BRD DOC-DAA271DB76AF 5.5 and 5.4; io's requirement 2026-12-23: anything an
agent has to do about ids, CCI, pull requests, merges and reads, from task creation to close, is supported through
the MCP). Three verbs, routed like the pull request verbs (desk_writes.py), in their own module:

    run_rerun     POST .../actions/runs/{id}/rerun-failed-jobs  (failed_only, the default)  or  /rerun
    run_start     POST .../actions/runs/{id}/approve            a run GitHub holds as action_required
    run_dispatch  POST .../actions/workflows/{workflow}/dispatches   a workflow_dispatch workflow

Rules, all of them the pull request verbs' own:

1. The same caller checks, by calling ``desk_writes.check_caller`` unchanged: a server-minted session (an ENC-SES
   id) with a valid Session Claim ID, holding the active checkout on ``record_id``, the task's own registered repo
   with the registry's write flag, and on a repo that needs one (enceladus) a live delivery lease held by that
   same session. No pass for anyone else.
2. ONE token, minted by the caller's ``deps.gh``, with ``actions: write`` on that one repo and nothing else
   (``RUN_WRITE_PERMISSIONS``). Reading the run to check it first uses the same token (write includes read), so a
   run is never touched with a wider scope than the call that follows.
3. ONE audit line on the anchor task before the GitHub write, ids only (session, repo, run id or workflow and ref,
   and the NUMBER of dispatch inputs, never their values). If the line cannot be written nothing is done.
4. Never retried: a failure after the audit line is answered ``DESK_INTERNAL`` (the write may or may not have
   happened) by ``run``; nothing here loops on a write. Dispatch reads the run list afterwards, but that is a read.
5. NEVER an Environment approval. This module has no call to any route that approves, rejects or reviews a
   deployment, on any path; ``test_desk_runs_t66_0r`` scans this source and every GitHub path a verb sends. A run that then waits
   at an Environment (production) gate simply waits: approving it is io's, by his own click.
6. A production branch is io's: a run on the repo's production branch (or a pull request into it) is never
   re-run or started, and no workflow is dispatched on that ref, by the desk (BRD rule 6; DESK production rule).
7. A workflow that changes IAM, governance or infrastructure outside an Environment gate is io's (``WORKFLOW_IS_IOS``):
   see ``IOS_WORKFLOW_PREFIXES`` and ``IOS_WORKFLOWS``; a numeric id is resolved to its file name first, so an id
   cannot get round it. ``shared-layer-build.yml`` is dispatched only with ``dry_run`` true.
8. A run whose head repository is not the task's own repo is never started or re-run (``FORK_RUN_IS_IOS``): that
   would run someone else's code.
9. ``io_word`` true on run_start and run_rerun, for ``pull_request`` runs only, is lane A's merge word: it lifts the
   production rule (a pull request INTO the production branch) and the delivery lease, and the audit line says the
   caller stated io's word. Never for a push or dispatch run, never for a waiting run, never for dispatch.
10. Re-running a push run of the working branch whose head is no longer the branch's tip is refused (``STALE_RUN``):
   it would put older code back on gamma.

ENC-TSK-U07 (io's decision 2026-12-24; DOC-0084FDA399CA G3 and G4) replaces the blanket refusal of rule 6 by the decision order of
desk_gates.py. A dispatch on the production branch, a re-run of a production-branch run (any event but pull_request) and
a cancel of one are allowed ONLY with io_word true and the head_sha you read (the branch tip, or the run's own head),
after the deny-list (rule 7) and then either the gate proven at call time or run_mark io_word on a repo with no separate
working branch; an audit line that names the rule is written first. A run that waits at an Environment is still never
re-run, started or cancelled (``ENVIRONMENT_GATE_IS_IOS``): approving, rejecting or cancelling a gate is io's. A new verb
``run_cancel`` cancels a queued or running run (v4/main with the lease, the production branch on io's word as above).

Nothing returned carries a log, a token, a workflow input value or a pull request title or body.
"""

from __future__ import annotations

import logging
import re
import time
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Tuple

import desk_gates as _gates
import desk_writes as _dw
from desk_writes import Caller, DeskWriteError, Deps, _fail, _ok, _perm, check_caller

logger = logging.getLogger(__name__)

#: What the one token may do: Actions on the one repo. Nothing else, and never ``deployments`` or ``environments``.
RUN_WRITE_PERMISSIONS: Mapping[str, str] = {"actions": "write"}
CANCELLABLE_STATUSES = frozenset({"queued", "in_progress", "pending", "requested"})

ENVIRONMENT_GATE_RULE = (
    "A run waiting at an Environment gate, production or any other, is io's: the desk never approves, rejects or "
    "reviews a deployment. io decides it on GitHub himself, and the run waits until he does."
)
WORKFLOW_RULE = (
    "Workflows that change IAM, governance or production infrastructure, and any workflow that runs without an "
    "Environment gate to approve it, are io's: the desk does not dispatch them. io runs them himself."
)
FORK_RUN_RULE = (
    "A run whose code comes from another repository (a fork) runs someone else's code. Starting or re-running it "
    "is io's decision, never the desk's."
)
IO_WORD_RULE_RUN = (
    "io_word is for a pull_request run only: it records that io, or the session coordinating you, told you to start "
    "or re-run it. A push or dispatch run, a waiting run and a dispatch never take it."
)

#: Workflow files the desk never dispatches (BRD rule 6, coordination ruling 2026-12-23): IAM and governance grants,
#: the GitHub roles stack, and the failover drill. A prefix matches a file name's start.
IOS_WORKFLOW_PREFIXES = ("iam-",)
IOS_WORKFLOWS = frozenset({
    # ENC-TSK-U07 (lead's ruling 2026-12-24): started by events, never by an agent, whatever the baseline says about their gates.
    "promote-gamma-to-prod-request.yml",
    "promote-merged-dispatch.yml",
    "surgical-fix-request.yml",
    "governance-prod-backstop-grant.yml",
    "cloudformation-github-roles-stack-deploy.yml",
    "opensearch-failover-drill.yml",
})
#: Dispatched only with the input dry_run true.
DRY_RUN_ONLY_WORKFLOWS = frozenset({"shared-layer-build.yml"})

PRODUCTION_RUN_RULE = (
    "A run on the repo's production branch, or on a pull request into it, is io's. The desk starts, re-runs or cancels a "
    "production-branch run only on io's word (io_word true with the head_sha you read) and only for a workflow whose gate "
    "it can prove (every job that deploys waits at a protected Environment) or on a repo io has marked run_mark io_word. "
    "Approving or rejecting a run that waits at an Environment is always io's."
)

_RUN_ID_RE = re.compile(r"^[0-9]{1,12}$")
_WORKFLOW_RE = re.compile(r"^(?:[A-Za-z0-9_.-]{1,100}\.ya?ml|[0-9]{1,12})$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_INPUT_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
MAX_INPUTS = 25
MAX_INPUT_VALUE_CHARS = 1000

#: A run that ended one of these ways can be re-run for its failed jobs.
RERUN_FAILED_CONCLUSIONS = frozenset({"failure", "timed_out", "cancelled", "startup_failure", "stale"})

DISPATCH_FIND_TRIES = 3
DISPATCH_FIND_PAUSE_SECONDS = 1.5
_sleep = time.sleep  # tests replace it


# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------

def _run_id(body: Mapping[str, Any]) -> int:
    raw = body.get("run_id")
    if isinstance(raw, bool):
        raise _fail(400, "INVALID_INPUT", "run_id must be a positive integer (github.run.list lists the runs of a branch or commit)")
    text = str(raw if raw is not None else "").strip()
    if not _RUN_ID_RE.match(text) or int(text) <= 0:
        raise _fail(400, "INVALID_INPUT", "run_id must be a positive integer (github.run.list lists the runs of a branch or commit)")
    return int(text)


def _failed_only(body: Mapping[str, Any]) -> bool:
    value = body.get("failed_only", True)
    if value is None:
        return True
    if not isinstance(value, bool):
        raise _fail(400, "INVALID_INPUT", "failed_only must be true or false (default true)")
    return value


def _io_word(body: Mapping[str, Any]) -> bool:
    """io_word on run_start / run_rerun: true or absent. Anything else but a boolean is refused."""
    if "io_word" not in body or body.get("io_word") is None:
        return False
    word = body.get("io_word")
    if not isinstance(word, bool):
        raise _fail(400, "INVALID_INPUT", "io_word must be true or false")
    return word


def _workflow(body: Mapping[str, Any]) -> str:
    text = str(body.get("workflow") or "").strip()
    if not _WORKFLOW_RE.match(text):
        raise _fail(400, "INVALID_INPUT", "workflow must be a workflow file name such as deploy.yml, or its numeric id")
    return text


def _ref(body: Mapping[str, Any]) -> str:
    text = str(body.get("ref") or "").strip()
    if text.startswith(("refs/", "heads/", "tags/")):
        raise _fail(400, "INVALID_INPUT", "give the bare branch or tag name (v4/main, not refs/heads/v4/main or heads/v4/main)")
    if not _REF_RE.match(text) or ".." in text or text.startswith(("/", "-")) or _SHA_RE.match(text):
        raise _fail(400, "INVALID_INPUT", "ref must be a branch or tag name (not a commit sha)")
    return text


def _inputs(body: Mapping[str, Any]) -> Dict[str, str]:
    raw = body.get("inputs")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise _fail(400, "INVALID_INPUT", "inputs must be a flat object of names to values")
    if len(raw) > MAX_INPUTS:
        raise _fail(400, "INVALID_INPUT", f"inputs may have at most {MAX_INPUTS} names")
    out: Dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not _INPUT_KEY_RE.match(key):
            raise _fail(400, "INVALID_INPUT", "an input name must be letters, digits, underscores or dashes and start with a letter or underscore")
        if isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, (str, int, float)):
            text = str(value)
        else:
            raise _fail(400, "INVALID_INPUT", f"input '{key}' must be a string, number or true/false, not a nested value")
        if len(text) > MAX_INPUT_VALUE_CHARS:
            raise _fail(400, "INVALID_INPUT", f"input '{key}' is longer than {MAX_INPUT_VALUE_CHARS} characters")
        out[key] = text
    return out


# ---------------------------------------------------------------------------
# Reads that precede a write, and the guards they feed
# ---------------------------------------------------------------------------

def _gh(deps: Deps, caller: Caller, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
    """The only door to GitHub in this module: the one actions:write token on the caller's one repo."""
    return _perm(deps, caller, RUN_WRITE_PERMISSIONS, method, path, body)


def _load_run(deps: Deps, caller: Caller, run_id: int) -> Mapping[str, Any]:
    status, data = _gh(deps, caller, "GET", f"/repos/{caller.repo}/actions/runs/{run_id}")
    if status == 404:
        raise _fail(404, "NOT_FOUND", f"run {run_id} was not found in {caller.repo}")
    data = _dw._expect_ok(status, data, f"run {run_id}")
    if not isinstance(data, dict):
        raise _fail(502, "UPSTREAM_GITHUB", "GitHub did not return the run")
    return data


def _run_view(run: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "run_id": run.get("id"),
        "workflow": run.get("name"),
        "event": run.get("event"),
        "status": run.get("status"),
        "conclusion": run.get("conclusion"),
        "attempt": run.get("run_attempt"),
        "head_sha": str(run.get("head_sha") or "") if _SHA_RE.match(str(run.get("head_sha") or "")) else None,
        "url": run.get("html_url"),
    }


def _production_branch_name(deps: Deps, caller: Caller) -> Optional[str]:
    """The production branch when the registry has one the desk must keep away from, else None."""
    default = _dw._repo_default_branch(deps, caller, RUN_WRITE_PERMISSIONS)
    if _dw.is_production_base(caller.entry, default, default, merging=True):
        return default
    return None


_UNSET: Any = object()


def _refuse_production_run(
    deps: Deps, caller: Caller, run: Mapping[str, Any], what: str, *, on_io_word: bool = False, production: Any = _UNSET,
) -> None:
    """Refuse a run of the production branch, or of a pull request whose base is it (the head branch of a pull
    request run is the pull request's, so the pull requests list on the run is read as well).

    ``on_io_word`` (a pull_request run only, decided by the caller): a pull request INTO the production branch is
    allowed, so that a merge io told the agent to make can go green. A run whose own head branch is the production
    branch never is."""
    if production is _UNSET:
        production = _production_branch_name(deps, caller)
    if production is None:
        return
    bases = {str(((pr or {}).get("base") or {}).get("ref") or "") for pr in (run.get("pull_requests") or []) if isinstance(pr, dict)}
    if str(run.get("head_branch") or "") == production or (production in bases and not on_io_word):
        raise _fail(
            403, "PRODUCTION_IS_IOS",
            f"run {run.get('id')} is a run of the production branch ({production}) or of a pull request into it; the desk does not {what} it. "
            + PRODUCTION_RUN_RULE,
            production_branch=production,
        )


def _refuse_fork_run(caller: Caller, run: Mapping[str, Any], what: str) -> None:
    """The run's code must come from the task's own repo. Unknown counts as not its own."""
    head_repo = str(((run.get("head_repository") or {}) if isinstance(run.get("head_repository"), dict) else {}).get("full_name") or "")
    if head_repo.lower() != str(caller.repo).lower():
        raise _fail(
            403, "FORK_RUN_IS_IOS",
            f"run {run.get('id')} comes from {head_repo or 'a repository the desk could not identify'}, not from {caller.repo}; the desk does not {what} it. "
            + FORK_RUN_RULE,
            run_repository=head_repo or None,
        )


def _working_branch(deps: Deps, caller: Caller) -> str:
    working = str(caller.entry.get("default_ref") or "")
    return working or _dw._repo_default_branch(deps, caller, RUN_WRITE_PERMISSIONS)


def _refuse_stale_push_run(deps: Deps, caller: Caller, run: Mapping[str, Any]) -> None:
    """Re-running an old push run of the working branch runs older code on that branch's deploy: refuse unless the
    run is on the branch's current tip."""
    if str(run.get("event") or "") != "push":
        return
    branch = _working_branch(deps, caller)
    if str(run.get("head_branch") or "") != branch:
        return
    data = _dw._expect_ok(
        *_gh(deps, caller, "GET", f"/repos/{caller.repo}/branches/{urllib.parse.quote(branch, safe='/')}"),
        f"the branch {branch}",
    )
    tip = str((((data or {}).get("commit") or {}) if isinstance((data or {}).get("commit"), dict) else {}).get("sha") or "")
    if not _SHA_RE.match(tip):
        raise _fail(502, "UPSTREAM_GITHUB", f"GitHub did not name the tip of {branch}")
    if str(run.get("head_sha") or "") != tip:
        raise _fail(
            409, "STALE_RUN",
            f"run {run.get('id')} is a push run of {branch} at {str(run.get('head_sha') or '')[:12]}, but the branch is now at {tip}; "
            f"re-running it would put older code back. The tip is {tip}: its own run is the one to re-run, or push again.",
            branch=branch, branch_tip=tip,
        )


def _write_audit(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any], caller: Caller, tag: str, what: str) -> None:
    """One audit line on the caller's task BEFORE the GitHub write, ids only. Refuses the verb if it cannot be written."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"[INFO] [{tag}] session {caller.provider} on {caller.repo}: {what}, at {stamp}."
    failure = _fail(503, "AUDIT_WRITE_FAILED", f"the audit line could not be written on {task_id}; nothing was done")
    if deps.log is None:
        raise failure
    try:
        status, _ = deps.log(project_id, task_id, line, caller.provider, body.get("governance_hash"))
    except Exception:  # noqa: BLE001 - any failure of the write refuses the verb
        raise failure
    if status not in (200, 201):
        raise failure


def _map_actions_error(status: int, data: Any, what: str) -> DeskWriteError:
    """GitHub's refusal of an Actions write, in the desk's own words."""
    text = _dw._github_text(data)
    lowered = text.lower()
    if status == 404:
        return _fail(404, "NOT_FOUND", f"GitHub answered 404 for {what}", upstream_status=status)
    if status == 403 and "not accessible" in lowered:
        return _fail(
            403, "ACTIONS_WRITE_NOT_GRANTED",
            "GitHub refused because the Enceladus GitHub App has no Actions write permission on this repo. That is a setting of the App, "
            "and it is io's. Nothing was done.",
            upstream_status=status,
        )
    if status in (403, 409, 422):
        return _fail(409, "NOT_ALLOWED_NOW", f"GitHub will not do that now ({what}): {text[:300]}", upstream_status=status)
    return _dw._map_github_error(status, data, what)


# ---------------------------------------------------------------------------
# The verbs
# ---------------------------------------------------------------------------

def _run_workflow_file(run: Mapping[str, Any]) -> str:
    """The file name of the workflow a run belongs to, from the run's own path ('.github/workflows/x.yml@refs/heads/main')."""
    path = str(run.get("path") or "").split("@", 1)[0]
    name = path.rsplit("/", 1)[-1]
    if not path.startswith(".github/workflows/") or not _WORKFLOW_RE.match(name) or name.isdigit():
        raise _fail(502, "UPSTREAM_GITHUB", f"GitHub did not name the workflow file of run {run.get('id')}")
    return name


def _is_production_run(run: Mapping[str, Any], production: Optional[str]) -> Optional[str]:
    """The production branch name when ``run`` is a run OF it (not a pull request into it), else None."""
    if production and str(run.get("head_branch") or "") == production and str(run.get("event") or "") != "pull_request":
        return production
    return None


def _check_production_head(deps: Deps, caller: Caller, production: str, run: Mapping[str, Any], asked: str) -> None:
    """The run's head must be the head the caller read and the production branch's tip (older code is never put back)."""
    data = _dw._expect_ok(
        *_gh(deps, caller, "GET", f"/repos/{caller.repo}/branches/{urllib.parse.quote(production, safe='/')}"), f"the branch {production}",
    )
    tip = str((((data or {}).get("commit") or {}) if isinstance((data or {}).get("commit"), dict) else {}).get("sha") or "")
    if not _SHA_RE.match(tip):
        raise _fail(502, "UPSTREAM_GITHUB", f"GitHub did not name the tip of {production}")
    head = str(run.get("head_sha") or "")
    if asked != head:
        raise _fail(
            409, "HEAD_MOVED",
            f"the run's head is {head[:12] or 'unknown'}, not the head_sha you gave ({asked[:12]}); nothing was done. Read the run again.",
            head_sha=head or None,
        )
    if head != tip:
        raise _fail(
            409, "STALE_RUN",
            f"run {run.get('id')} is a run of {production} at {head[:12]}, but the branch is now at {tip}; acting on it would touch older code. "
            f"The tip is {tip}.", branch=production, branch_tip=tip,
        )


def _production_run_decision(
    deps: Deps, caller: Caller, run: Mapping[str, Any], production: str,
) -> Dict[str, Any]:
    """Deny-list, then gate proven, then run_mark. Inputs of an existing run are not known: expressions that read them refuse."""
    workflow_file = _run_workflow_file(run)
    _refuse_ios_workflow(workflow_file, {})
    default = _dw._repo_default_branch(deps, caller, RUN_WRITE_PERMISSIONS)
    return _gates.decide_production_run(deps, caller, workflow_file, production, default, None, str(run.get("event") or ""))


def _prod_word_head(body: Mapping[str, Any]) -> str:
    """io_word true AND a 40-hex head_sha, for a production run. Raises INVALID_INPUT with the next step otherwise."""
    on_word, head = _dw._io_word_args(body)
    if not on_word:
        raise _fail(
            403, "PRODUCTION_IS_IOS",
            "this is a run of the production branch; the desk acts on it only on io's word: call again with io_word true and the head_sha you read, "
            "when io, or the session coordinating you, told you to. " + PRODUCTION_RUN_RULE,
        )
    return head


def rerun_run(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    on_word = _io_word(body)
    caller = check_caller(deps, project_id, task_id, body, skip_lease=on_word)
    run_id = _run_id(body)
    failed_only = _failed_only(body)
    run = _load_run(deps, caller, run_id)
    view = _run_view(run)
    production_branch = _production_branch_name(deps, caller)
    production = _is_production_run(run, production_branch)
    decision: Optional[Dict[str, Any]] = None
    if production and run.get("status") != "waiting":
        asked = _prod_word_head(body)  # a production run needs io's word with the head, or it is refused here
        _refuse_fork_run(caller, run, "re-run")
        _check_production_head(deps, caller, production, run, asked)
        decision = _production_run_decision(deps, caller, run, production)
    elif on_word and str(run.get("event") or "") != "pull_request":
        # io_word means nothing for a push or dispatch run of a working branch: the lease applies after all.
        caller = check_caller(deps, project_id, task_id, body)
        on_word = False
    if run.get("status") == "waiting":
        raise _fail(
            403, "ENVIRONMENT_GATE_IS_IOS",
            f"run {run_id} is waiting (at an Environment gate or for a reviewer); the desk cannot re-run it. " + ENVIRONMENT_GATE_RULE,
            run=view,
        )
    _refuse_fork_run(caller, run, "re-run")
    if decision is None:
        _refuse_production_run(deps, caller, run, "re-run", on_io_word=on_word, production=production_branch)
    if run.get("status") != "completed":
        raise _fail(409, "NOT_RERUNNABLE", f"run {run_id} is {run.get('status')}; only a finished run can be re-run", run=view)
    if failed_only and str(run.get("conclusion")) not in RERUN_FAILED_CONCLUSIONS:
        raise _fail(
            409, "NOT_RERUNNABLE",
            f"run {run_id} ended {run.get('conclusion')}, so it has no failed jobs to re-run; call with failed_only false to run it all again",
            run=view,
        )
    _refuse_stale_push_run(deps, caller, run)
    _write_audit(
        deps, project_id, task_id, body, caller, "RUN-RERUN",
        f"re-run of run {run_id} ({'failed jobs only' if failed_only else 'all jobs'})"
        + (", on io's word as the session stated it (io_word true)" if on_word else "")
        + (f", of a run of the production branch {production}, allowed by rule {decision['rule']}: {decision['text']}" if decision else ""),
    )
    path = f"/repos/{caller.repo}/actions/runs/{run_id}/" + ("rerun-failed-jobs" if failed_only else "rerun")
    status, data = _gh(deps, caller, "POST", path, {})
    if not 200 <= status < 300:
        raise _map_actions_error(status, data, "the re-run")
    extra: Dict[str, Any] = {"on_io_word": True} if on_word else {}
    if decision:
        extra.update(on_io_word=True, production_rule=decision["rule"])
    return 200, _ok("run_rerun", caller, run_id=run_id, failed_only=failed_only, rerun_requested=True, run=view, **extra)


def start_run(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    on_word = _io_word(body)
    caller = check_caller(deps, project_id, task_id, body, skip_lease=on_word)
    run_id = _run_id(body)
    run = _load_run(deps, caller, run_id)
    view = _run_view(run)
    if on_word and str(run.get("event") or "") != "pull_request":
        caller = check_caller(deps, project_id, task_id, body)
        on_word = False
    if run.get("status") == "waiting":
        raise _fail(
            403, "ENVIRONMENT_GATE_IS_IOS",
            f"run {run_id} is waiting at an Environment gate or for a reviewer, which is not the approval this verb gives. " + ENVIRONMENT_GATE_RULE,
            run=view,
        )
    if str(run.get("conclusion")) != "action_required":
        raise _fail(
            409, "NOT_STARTABLE",
            f"run {run_id} is {run.get('status')} with conclusion {run.get('conclusion')}; this verb only starts a run GitHub holds as action_required",
            run=view,
        )
    _refuse_fork_run(caller, run, "start")
    _refuse_production_run(deps, caller, run, "start", on_io_word=on_word)
    _write_audit(
        deps, project_id, task_id, body, caller, "RUN-START",
        f"start of run {run_id} held as action_required" + (", on io's word as the session stated it (io_word true)" if on_word else ""),
    )
    status, data = _gh(deps, caller, "POST", f"/repos/{caller.repo}/actions/runs/{run_id}/approve", {})
    if not 200 <= status < 300:
        raise _map_actions_error(status, data, "starting the run")
    extra = {"on_io_word": True} if on_word else {}
    return 200, _ok("run_start", caller, run_id=run_id, started=True, run=view, **extra)


def cancel_run(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """github.run.cancel (ENC-TSK-U07): cancel a queued or running run. Never one that waits at an Environment gate."""
    on_word = _io_word(body)
    caller = check_caller(deps, project_id, task_id, body, skip_lease=on_word)
    run_id = _run_id(body)
    run = _load_run(deps, caller, run_id)
    view = _run_view(run)
    if run.get("status") == "waiting":
        raise _fail(
            403, "ENVIRONMENT_GATE_IS_IOS",
            f"run {run_id} is waiting at an Environment gate or for a reviewer; the desk does not cancel it, which would reject the deployment. "
            + ENVIRONMENT_GATE_RULE,
            run=view,
        )
    production_branch = _production_branch_name(deps, caller)
    production = _is_production_run(run, production_branch)
    decision: Optional[Dict[str, Any]] = None
    if production:
        asked = _prod_word_head(body)
        _refuse_fork_run(caller, run, "cancel")
        if str(run.get("status")) not in CANCELLABLE_STATUSES:
            raise _fail(409, "NOT_CANCELLABLE", f"run {run_id} is {run.get('status')}; only a queued or running run can be cancelled", run=view)
        head = str(run.get("head_sha") or "")
        if asked != head:
            raise _fail(409, "HEAD_MOVED", f"the run's head is {head[:12] or 'unknown'}, not the head_sha you gave ({asked[:12]}); nothing was done", head_sha=head or None)
        decision = _production_run_decision(deps, caller, run, production)
    else:
        if on_word:  # io's word does not stand in for the lease on a run that is not a production-branch run
            caller = check_caller(deps, project_id, task_id, body)
            on_word = False
        _refuse_fork_run(caller, run, "cancel")
        _refuse_production_run(deps, caller, run, "cancel", production=production_branch)
        if str(run.get("status")) not in CANCELLABLE_STATUSES:
            raise _fail(409, "NOT_CANCELLABLE", f"run {run_id} is {run.get('status')}; only a queued or running run can be cancelled", run=view)
    _write_audit(
        deps, project_id, task_id, body, caller, "RUN-CANCEL",
        f"cancel of run {run_id}"
        + (f", of a run of the production branch {production}, on io's word as the session stated it (io_word true), allowed by rule {decision['rule']}: {decision['text']}" if decision else ""),
    )
    status, data = _gh(deps, caller, "POST", f"/repos/{caller.repo}/actions/runs/{run_id}/cancel", {})
    if not 200 <= status < 300:
        raise _map_actions_error(status, data, "the cancel")
    extra: Dict[str, Any] = {"on_io_word": True, "production_rule": decision["rule"]} if decision else {}
    return 200, _ok("run_cancel", caller, run_id=run_id, cancel_requested=True, run=view, **extra)


def _newest_run_id(deps: Deps, caller: Caller, workflow: str, ref: str) -> int:
    status, data = _gh(
        deps, caller, "GET",
        f"/repos/{caller.repo}/actions/workflows/{urllib.parse.quote(workflow, safe='')}/runs?event=workflow_dispatch"
        f"&branch={urllib.parse.quote(ref, safe='')}&per_page=5",
    )
    if status != 200 or not isinstance(data, dict):
        return 0
    return max([int(r.get("id") or 0) for r in (data.get("workflow_runs") or []) if isinstance(r, dict)] or [0])


def _workflow_file(deps: Deps, caller: Caller, workflow: str) -> str:
    """The workflow's file name. A numeric id is resolved through GitHub; one that cannot be resolved is refused,
    so an id never gets round the io-only list."""
    if not workflow.isdigit():
        return workflow
    status, data = _gh(deps, caller, "GET", f"/repos/{caller.repo}/actions/workflows/{workflow}")
    if status == 404:
        raise _fail(404, "WORKFLOW_NOT_FOUND", f"workflow {workflow} was not found in {caller.repo}", upstream_status=status)
    data = _dw._expect_ok(status, data, f"workflow {workflow}")
    name = str((data or {}).get("path") or "").rsplit("/", 1)[-1] if isinstance(data, dict) else ""
    if not name:
        raise _fail(502, "UPSTREAM_GITHUB", f"GitHub did not name the file of workflow {workflow}")
    return name


def _refuse_ios_workflow(workflow_file: str, inputs: Mapping[str, str]) -> None:
    lowered = workflow_file.lower()
    if lowered in IOS_WORKFLOWS or lowered.startswith(IOS_WORKFLOW_PREFIXES):
        raise _fail(
            403, "WORKFLOW_IS_IOS",
            f"{workflow_file} is not a workflow the desk dispatches. " + WORKFLOW_RULE,
            workflow=workflow_file,
        )
    if lowered in DRY_RUN_ONLY_WORKFLOWS and str(inputs.get("dry_run", "")).lower() != "true":
        raise _fail(
            403, "WORKFLOW_IS_IOS",
            f"{workflow_file} publishes a build when it is not a dry run; the desk dispatches it only with the input dry_run true. " + WORKFLOW_RULE,
            workflow=workflow_file,
        )


def dispatch_workflow(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    on_word, asked = _dw._io_word_args(body)  # io_word true with head_sha together, or neither
    caller = check_caller(deps, project_id, task_id, body, skip_lease=on_word)
    workflow = _workflow(body)
    ref = _ref(body)
    inputs = _inputs(body)
    workflow_file = _workflow_file(deps, caller, workflow)
    _refuse_ios_workflow(workflow_file, inputs)  # step 1 of the order: the deny-list
    production = _production_branch_name(deps, caller)
    decision: Optional[Dict[str, Any]] = None
    if production is not None and ref == production:
        if not on_word:
            raise _fail(
                403, "PRODUCTION_IS_IOS",
                f"{ref} is the production branch of {caller.repo}; the desk dispatches a workflow on it only on io's word: call again with io_word true "
                "and the head_sha of the branch you read. " + PRODUCTION_RUN_RULE,
                production_branch=production,
            )
        tip_data = _dw._expect_ok(
            *_gh(deps, caller, "GET", f"/repos/{caller.repo}/branches/{urllib.parse.quote(production, safe='/')}"), f"the branch {production}",
        )
        tip = str((((tip_data or {}).get("commit") or {}) if isinstance((tip_data or {}).get("commit"), dict) else {}).get("sha") or "")
        if not _SHA_RE.match(tip):
            raise _fail(502, "UPSTREAM_GITHUB", f"GitHub did not name the tip of {production}")
        if tip != asked:
            raise _fail(
                409, "HEAD_MOVED",
                f"{production} is at {tip[:12]}, not at the head_sha you gave ({asked[:12]}); nothing was dispatched. Read the branch again.", head_sha=tip,
            )
        default = _dw._repo_default_branch(deps, caller, RUN_WRITE_PERMISSIONS)
        decision = _gates.decide_production_run(deps, caller, workflow_file, production, default, inputs, "workflow_dispatch")
    elif on_word:
        raise _fail(400, "INVALID_INPUT", "io_word applies to a dispatch on the production branch only. " + IO_WORD_RULE_RUN)
    before = _newest_run_id(deps, caller, workflow, ref)
    _write_audit(
        deps, project_id, task_id, body, caller, "RUN-DISPATCH",
        f"dispatch of workflow {workflow} on {ref} with {len(inputs)} input(s)"
        + (f", on the production branch on io's word as the session stated it (io_word true), allowed by rule {decision['rule']}: {decision['text']}" if decision else ""),
    )
    payload: Dict[str, Any] = {"ref": ref}
    if inputs:
        payload["inputs"] = inputs
    status, data = _gh(
        deps, caller, "POST", f"/repos/{caller.repo}/actions/workflows/{urllib.parse.quote(workflow, safe='')}/dispatches", payload,
    )
    if not 200 <= status < 300:
        if status == 404:
            raise _fail(404, "WORKFLOW_NOT_FOUND", f"{workflow} was not found in {caller.repo} (workflow files are listed by github.run.list)", upstream_status=status)
        raise _map_actions_error(status, data, "the dispatch")
    started: Optional[Dict[str, Any]] = None
    for attempt in range(DISPATCH_FIND_TRIES):
        if attempt:
            _sleep(DISPATCH_FIND_PAUSE_SECONDS)
        s2, d2 = _gh(
            deps, caller, "GET",
            f"/repos/{caller.repo}/actions/workflows/{urllib.parse.quote(workflow, safe='')}/runs?event=workflow_dispatch"
            f"&branch={urllib.parse.quote(ref, safe='')}&per_page=5",
        )
        if s2 == 200 and isinstance(d2, dict):
            fresh = [r for r in (d2.get("workflow_runs") or []) if isinstance(r, dict) and int(r.get("id") or 0) > before]
            if fresh:
                started = _run_view(max(fresh, key=lambda r: int(r.get("id") or 0)))
                break
    extra: Dict[str, Any] = {"workflow": workflow, "ref": ref, "inputs_sent": len(inputs), "dispatched": True, "run": started}
    if decision:
        extra.update(on_io_word=True, production_rule=decision["rule"], environments=decision["environments"])
    if started is None:
        extra["note"] = (
            "GitHub accepted the dispatch but the run was not listed yet; read github.run.list with the ref and the workflow "
            "to find it. Do not dispatch again."
        )
    return 200, _ok("run_dispatch", caller, **extra)


# ---------------------------------------------------------------------------
# The route entry
# ---------------------------------------------------------------------------

VERBS = {"run_rerun": rerun_run, "run_start": start_run, "run_dispatch": dispatch_workflow, "run_cancel": cancel_run}


def run(verb: str, deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Run one verb; every refusal becomes (status, {success: False, code, message, ...}). Same envelope as desk_writes.run."""
    try:
        if not deps.lease_repos or not str(deps.lease_api_base or "").strip():
            missing = [n for n, v in (("DELIVERY_LEASE_REPOS", deps.lease_repos), ("DELIVERY_LEASE_API_BASE", deps.lease_api_base)) if not v or not str(v).strip()]
            raise _fail(
                503, "DESK_NOT_CONFIGURED",
                "the desk write verbs are not configured on this plane (" + ", ".join(missing) + " unset); nothing was done",
                missing=missing,
            )
        return VERBS[verb](deps, project_id, task_id, body or {})
    except DeskWriteError as exc:
        out = {"success": False, "verb": verb, "code": exc.code, "message": exc.message}
        out.update({k: v for k, v in exc.details.items() if v is not None})
        return exc.status, out
    except Exception as exc:  # noqa: BLE001 - nothing escapes as a bare 500
        logger.exception("[ERROR] desk run verb %s stopped on an unexpected %s", verb, type(exc).__name__)
        return 500, {
            "success": False, "verb": verb, "code": "DESK_INTERNAL",
            "message": "the verb stopped on an unexpected error after its checks passed; it may or may not have changed "
                       "GitHub, so read github.run.list before retrying",
            "error_type": type(exc).__name__,
        }
