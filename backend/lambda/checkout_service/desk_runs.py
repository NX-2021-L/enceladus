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

Nothing returned carries a log, a token, a workflow input value or a pull request title or body.
"""

from __future__ import annotations

import logging
import re
import time
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Tuple

import desk_writes as _dw
from desk_writes import Caller, DeskWriteError, Deps, _fail, _ok, _perm, check_caller

logger = logging.getLogger(__name__)

#: What the one token may do: Actions on the one repo. Nothing else, and never ``deployments`` or ``environments``.
RUN_WRITE_PERMISSIONS: Mapping[str, str] = {"actions": "write"}

ENVIRONMENT_GATE_RULE = (
    "A run waiting at an Environment gate, production or any other, is io's: the desk never approves, rejects or "
    "reviews a deployment. io decides it on GitHub himself, and the run waits until he does."
)
PRODUCTION_RUN_RULE = (
    "A run on the repo's production branch, or on a pull request into it, is io's: the desk never re-runs, starts "
    "or dispatches one. The promotion relay and io decide production."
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


def _workflow(body: Mapping[str, Any]) -> str:
    text = str(body.get("workflow") or "").strip()
    if not _WORKFLOW_RE.match(text):
        raise _fail(400, "INVALID_INPUT", "workflow must be a workflow file name such as deploy.yml, or its numeric id")
    return text


def _ref(body: Mapping[str, Any]) -> str:
    text = str(body.get("ref") or "").strip()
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


def _refuse_production_run(deps: Deps, caller: Caller, run: Mapping[str, Any], what: str) -> None:
    """Refuse a run of the production branch, or of a pull request whose base is it (the head branch of a pull
    request run is the pull request's, so the pull requests list on the run is read as well)."""
    production = _production_branch_name(deps, caller)
    if production is None:
        return
    bases = {str(((pr or {}).get("base") or {}).get("ref") or "") for pr in (run.get("pull_requests") or []) if isinstance(pr, dict)}
    if str(run.get("head_branch") or "") == production or production in bases:
        raise _fail(
            403, "PRODUCTION_IS_IOS",
            f"run {run.get('id')} is a run of the production branch ({production}) or of a pull request into it; the desk does not {what} it. "
            + PRODUCTION_RUN_RULE,
            production_branch=production,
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

def rerun_run(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    caller = check_caller(deps, project_id, task_id, body)
    run_id = _run_id(body)
    failed_only = _failed_only(body)
    run = _load_run(deps, caller, run_id)
    view = _run_view(run)
    if run.get("status") == "waiting":
        raise _fail(
            403, "ENVIRONMENT_GATE_IS_IOS",
            f"run {run_id} is waiting (at an Environment gate or for a reviewer); the desk cannot re-run it. " + ENVIRONMENT_GATE_RULE,
            run=view,
        )
    _refuse_production_run(deps, caller, run, "re-run")
    if run.get("status") != "completed":
        raise _fail(409, "NOT_RERUNNABLE", f"run {run_id} is {run.get('status')}; only a finished run can be re-run", run=view)
    if failed_only and str(run.get("conclusion")) not in RERUN_FAILED_CONCLUSIONS:
        raise _fail(
            409, "NOT_RERUNNABLE",
            f"run {run_id} ended {run.get('conclusion')}, so it has no failed jobs to re-run; call with failed_only false to run it all again",
            run=view,
        )
    _write_audit(
        deps, project_id, task_id, body, caller, "RUN-RERUN",
        f"re-run of run {run_id} ({'failed jobs only' if failed_only else 'all jobs'})",
    )
    path = f"/repos/{caller.repo}/actions/runs/{run_id}/" + ("rerun-failed-jobs" if failed_only else "rerun")
    status, data = _gh(deps, caller, "POST", path, {})
    if not 200 <= status < 300:
        raise _map_actions_error(status, data, "the re-run")
    return 200, _ok("run_rerun", caller, run_id=run_id, failed_only=failed_only, rerun_requested=True, run=view)


def start_run(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    caller = check_caller(deps, project_id, task_id, body)
    run_id = _run_id(body)
    run = _load_run(deps, caller, run_id)
    view = _run_view(run)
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
    _refuse_production_run(deps, caller, run, "start")
    _write_audit(deps, project_id, task_id, body, caller, "RUN-START", f"start of run {run_id} held as action_required")
    status, data = _gh(deps, caller, "POST", f"/repos/{caller.repo}/actions/runs/{run_id}/approve", {})
    if not 200 <= status < 300:
        raise _map_actions_error(status, data, "starting the run")
    return 200, _ok("run_start", caller, run_id=run_id, started=True, run=view)


def _newest_run_id(deps: Deps, caller: Caller, workflow: str, ref: str) -> int:
    status, data = _gh(
        deps, caller, "GET",
        f"/repos/{caller.repo}/actions/workflows/{urllib.parse.quote(workflow, safe='')}/runs?event=workflow_dispatch"
        f"&branch={urllib.parse.quote(ref, safe='')}&per_page=5",
    )
    if status != 200 or not isinstance(data, dict):
        return 0
    return max([int(r.get("id") or 0) for r in (data.get("workflow_runs") or []) if isinstance(r, dict)] or [0])


def dispatch_workflow(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    caller = check_caller(deps, project_id, task_id, body)
    workflow = _workflow(body)
    ref = _ref(body)
    inputs = _inputs(body)
    production = _production_branch_name(deps, caller)
    if production is not None and ref == production:
        raise _fail(
            403, "PRODUCTION_IS_IOS",
            f"{ref} is the production branch of {caller.repo}; the desk does not dispatch a workflow on it. " + PRODUCTION_RUN_RULE,
            production_branch=production,
        )
    before = _newest_run_id(deps, caller, workflow, ref)
    _write_audit(
        deps, project_id, task_id, body, caller, "RUN-DISPATCH",
        f"dispatch of workflow {workflow} on {ref} with {len(inputs)} input(s)",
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
    if started is None:
        extra["note"] = (
            "GitHub accepted the dispatch but the run was not listed yet; read github.run.list with the ref and the workflow "
            "to find it. Do not dispatch again."
        )
    return 200, _ok("run_dispatch", caller, **extra)


# ---------------------------------------------------------------------------
# The route entry
# ---------------------------------------------------------------------------

VERBS = {"run_rerun": rerun_run, "run_start": start_run, "run_dispatch": dispatch_workflow}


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
