"""The MCP side of the pull request desk reads (ENC-TSK-T65-0B, BRD DOC-DAA271DB76AF section 5.4 and surface S2).

Four read-only actions under the search tool:

    github.pr.status      state, base, head, mergeable, one line per Actions run on the head commit
    github.pr.list        open pull requests with head, base and linked task
    github.ci.failure     failing job, failing step, the tail of that step's log (6 KB at most), annotations
    github.deploy.status  recent deploy runs for a ref with conclusion and run link

Each is one GET on the github_integration API with the internal key the server already holds
(``/api/v1/github/pr/status``, ``pr/list``, ``ci/failure``, ``deploy/status``, ENC-TSK-T65-0A). That
function resolves the repo from the registry, mints one token narrowed to pull_requests read and actions
read on it, and answers; no token comes back. A repo that is read-excluded but keeps the desk is answered
with names, states and links only (D-28), which that function enforces and this module only passes on.

This module does what the MCP server owns: it refuses an argument the action does not know before any call
is spent (ENC-ISS-940), checks the arguments it can, maps every refusal to a message that names the rule and
whose step is next, and scrubs every response of token-shaped text a second time (T-5).

No network and no AWS here: the transport is passed in, so the tests run with none.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from .code_read import (
    CodeReadError,
    SnapshotTimeout,
    error_payload,
    refusal,
    scrub,
    unknown_argument_refusal,
    unknown_arguments,
)

DESK_ACTIONS: Tuple[str, ...] = (
    "github.pr.status", "github.pr.list", "github.ci.failure", "github.deploy.status",
    "github.run.jobs", "github.run.list",  # ENC-TSK-T66-0R
    "github.deploy.lambda",  # ENC-TSK-T66-0P
)

# action -> route path under the github API base
ROUTES: Dict[str, str] = {
    "github.pr.status": "/pr/status",
    "github.pr.list": "/pr/list",
    "github.ci.failure": "/ci/failure",
    "github.deploy.status": "/deploy/status",
    "github.run.jobs": "/run/jobs",
    "github.run.list": "/run/list",
    "github.deploy.lambda": "/deploy/lambda",
}

# The MCP function has 30 s. The failure digest reads a log, the others are one or a few GitHub calls.
TIMEOUT_SECONDS: Dict[str, float] = {
    "github.pr.status": 20.0,
    "github.pr.list": 20.0,
    "github.ci.failure": 26.0,
    "github.deploy.status": 20.0,
    "github.run.jobs": 26.0,
    "github.run.list": 20.0,
    "github.deploy.lambda": 26.0,
}

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_FUNCTION_RE = re.compile(r"^[A-Za-z0-9_.-]{1,140}$")
_WORKFLOW_RE = re.compile(r"^(?:[A-Za-z0-9_.-]{1,100}\.ya?ml|[0-9]{1,12})$")

# fetch(path, query, timeout) -> (http status, body). Raises SnapshotTimeout when it does not answer in time.
Fetch = Callable[[str, Dict[str, str], float], Tuple[int, Dict[str, Any]]]


def _positive_int(args: Mapping[str, Any], name: str) -> Optional[int]:
    value = args.get(name)
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise refusal(400, "INVALID_INPUT", f"{name} must be a positive integer.")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise refusal(400, "INVALID_INPUT", f"{name} must be a positive integer.") from None
    if number < 1 or number > 10**12:
        raise refusal(400, "INVALID_INPUT", f"{name} must be a positive integer.")
    return number


def _flag(args: Mapping[str, Any], name: str) -> bool:
    """An optional true/false argument: absent or false is false; anything but a boolean is refused."""
    value = args.get(name)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise refusal(400, "INVALID_INPUT", f"{name} must be true or false.")
    return value


def build_query(action: str, args: Mapping[str, Any]) -> Dict[str, str]:
    """Check the arguments and return the query string of the route. Nothing is spent on a bad request."""
    repo = args.get("repo")
    if repo is None or repo == "":
        raise refusal(400, "INVALID_INPUT", "repo is required (owner/name; code.repos lists the repos).")
    if not isinstance(repo, str) or not _REPO_RE.match(repo.strip()):
        raise refusal(400, "INVALID_INPUT", "repo must be 'owner/name'.")
    query: Dict[str, str] = {"repo": repo.strip()}
    if action == "github.pr.status":
        number = _positive_int(args, "number")
        if number is None:
            raise refusal(400, "INVALID_INPUT", "number (the pull request number) is required; github.pr.list lists the open ones.")
        query["number"] = str(number)
        if _flag(args, "include_body"):
            query["include_body"] = "true"
    elif action == "github.ci.failure":
        number, run_id = _positive_int(args, "number"), _positive_int(args, "run_id")
        if (number is None) == (run_id is None):
            raise refusal(400, "INVALID_INPUT", "give exactly one of number (a pull request) or run_id.")
        query["number" if number is not None else "run_id"] = str(number if number is not None else run_id)
    elif action == "github.deploy.status":
        ref = args.get("ref")
        if not isinstance(ref, str) or not ref.strip():
            raise refusal(400, "INVALID_INPUT", "ref (a branch or tag name) is required.")
        ref = ref.strip()
        if not _REF_RE.match(ref) or ".." in ref or ref.startswith(("/", "-")):
            raise refusal(400, "INVALID_INPUT", "ref is not a plain branch or tag name.")
        query["ref"] = ref
    elif action == "github.run.jobs":
        run_id, job_id = _positive_int(args, "run_id"), _positive_int(args, "job_id")
        if (run_id is None) == (job_id is None):
            raise refusal(400, "INVALID_INPUT", "give exactly one of run_id (a workflow run: github.run.list lists them) or job_id (one job).")
        query["run_id" if run_id is not None else "job_id"] = str(run_id if run_id is not None else job_id)
        if _flag(args, "log_tail"):
            if job_id is None:
                raise refusal(400, "INVALID_INPUT", "log_tail reads one job's log: give job_id (github.run.jobs with run_id lists the jobs), not run_id.")
            query["log_tail"] = "true"
    elif action == "github.deploy.lambda":
        job_id = _positive_int(args, "job_id")
        if job_id is None:
            raise refusal(400, "INVALID_INPUT", "job_id (the Gen2 deploy job: github.run.list, then github.run.jobs) is required.")
        function_name = args.get("function_name")
        if not isinstance(function_name, str) or not _FUNCTION_RE.match(function_name.strip()):
            raise refusal(400, "INVALID_INPUT", "function_name must be a plain Lambda function name, for example enceladus-checkout-service-gamma.")
        query["job_id"] = str(job_id)
        query["function_name"] = function_name.strip()
    elif action == "github.run.list":
        ref, head_sha = args.get("ref"), args.get("head_sha")
        has_ref = ref is not None and ref != ""
        has_sha = head_sha is not None and head_sha != ""
        if has_ref == has_sha:
            raise refusal(400, "INVALID_INPUT", "give exactly one of ref (a branch or tag name) or head_sha (a 40-hex commit, for example a merge commit).")
        if has_ref:
            if isinstance(ref, str) and ref.strip().startswith(("refs/", "heads/", "tags/")):
                raise refusal(400, "INVALID_INPUT", "ref must be the bare branch or tag name (v4/main, not refs/heads/v4/main).")
            if not isinstance(ref, str) or not _REF_RE.match(ref.strip()) or ".." in ref or ref.strip().startswith(("/", "-")):
                raise refusal(400, "INVALID_INPUT", "ref is not a plain branch or tag name.")
            query["ref"] = ref.strip()
        else:
            if not isinstance(head_sha, str) or not _SHA_RE.match(head_sha.strip().lower()):
                raise refusal(400, "INVALID_INPUT", "head_sha must be a 40-hex commit.")
            query["head_sha"] = head_sha.strip().lower()
        workflow = args.get("workflow")
        if workflow is not None and workflow != "":
            if not isinstance(workflow, str) or not _WORKFLOW_RE.match(workflow.strip()):
                raise refusal(400, "INVALID_INPUT", "workflow must be a workflow file name such as deploy.yml, or its numeric id.")
            query["workflow"] = workflow.strip()
    return query


@dataclass
class DeskReadClient:
    fetch: Fetch

    def read(self, action: str, args: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            unknown = unknown_arguments(action, args)
            if unknown:
                raise unknown_argument_refusal(action, unknown)
            query = build_query(action, args)
            try:
                status, body = self.fetch(ROUTES[action], query, TIMEOUT_SECONDS[action])
            except SnapshotTimeout:
                raise refusal(504, "READ_TIMEOUT", f"{action} did not answer in time.") from None
            if status != 200 or not isinstance(body, dict) or body.get("success") is False:
                err = body.get("error") if isinstance(body, dict) else None
                code, message, details = _route_error(err, status)
                raise refusal(_status(code, status), code, message, **details)
            out = {k: v for k, v in body.items() if k not in ("status", "statusCode")}
            out["success"] = True
            return scrub(out)
        except CodeReadError as exc:
            return scrub(error_payload(exc))


def _status(code: str, http_status: int) -> int:
    table = {
        "NOT_FOUND": 404,
        "LOG_NOT_AVAILABLE": 404,
        "REPO_NOT_REGISTERED": 404,
        "REPO_EXCLUDED": 403,
        "UPSTREAM_GITHUB": 502,
        "DESK_READ_ERROR": 500,
        "PERMISSION_DENIED": 403,
        "INVALID_INPUT": 400,
    }
    if code in table:
        return table[code]
    return http_status if isinstance(http_status, int) and http_status >= 400 else 500


def _route_error(error: Any, http_status: int) -> Tuple[str, str, Dict[str, Any]]:
    from .code_read import _REFUSALS  # the one table of rules and next steps

    code, message, details = "", "", {}
    if isinstance(error, dict):
        code = str(error.get("code") or "").strip().upper()
        message = str(error.get("message") or "").strip()
        if isinstance(error.get("upstream_status"), int):
            details["upstream_status"] = error["upstream_status"]
    elif isinstance(error, str):
        message = error.strip()
    if code not in _REFUSALS:
        code = "INTERNAL_ERROR"
    return code, (message or f"the request failed with status {http_status}."), details
