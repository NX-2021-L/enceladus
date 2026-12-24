"""The MCP side of the Actions run desk writes (ENC-TSK-T66-0R, lane B; BRD DOC-DAA271DB76AF sections 5.4, 5.5, 5.8).

Three actions under the execute tool:

    github.run.rerun     re-run a finished run (its failed jobs by default, or all of it)
    github.run.start     start a run GitHub holds as action_required
    github.run.dispatch  start a workflow_dispatch workflow on a ref; answers with the run it started when it can be found

Each is a thin client of one checkout-service route (``POST /api/v1/checkout/{project}/task/{task}/run_rerun | run_start |
run_dispatch``, checkout_service/desk_runs.py). The route does all of the work and all of the deciding: the same caller
checks as the pull request verbs (a live server-minted session with a valid Session Claim ID that holds the checkout on
the task, the repo's registry entry and write flag, the delivery lease where the repo needs one), one token with
``actions: write`` on the one repo and nothing else, one audit line on the task before the call. This module only:

* refuses an argument the action does not know before any call is spent, with a hint at the likely intended name;
* checks the few arguments it needs to build the call (the task id, run_id, workflow, ref, inputs) and passes
  ``provider``, ``sci`` and ``governance_hash`` through untouched, so the server judges the caller;
* returns the server's refusal as it is plus the rule it comes from and whose step is next;
* never answers with a title, a body, a log or a token (the same cleaning as the pull request verbs);
* never retries: an answer that did not arrive may mean the run was started, so the error says the outcome is unknown and
  to read ``github.run.list`` first.

It has no path to an Environment approval: there is no such action, no argument that names a deployment or an
environment, and a run that waits at a production gate simply waits (the refusal says the gate is io's).

No network and no AWS here: the transport is passed in, so the tests run with none.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Tuple

from . import desk_write as _dw
from .code_read import CodeReadError

RUN_WRITE_ACTIONS: Tuple[str, ...] = ("github.run.rerun", "github.run.start", "github.run.dispatch", "github.run.cancel")

VERBS: Dict[str, str] = {
    "github.run.rerun": "run_rerun",
    "github.run.start": "run_start",
    "github.run.dispatch": "run_dispatch",
    "github.run.cancel": "run_cancel",  # ENC-TSK-U07
}

_COMMON = ("record_id", "provider", "sci", "governance_hash")
ACCEPTED_ARGS: Dict[str, Tuple[str, ...]] = {
    "github.run.rerun": _COMMON + ("run_id", "failed_only", "io_word", "head_sha"),
    "github.run.start": _COMMON + ("run_id", "io_word"),
    "github.run.dispatch": _COMMON + ("workflow", "ref", "inputs", "io_word", "head_sha"),
    "github.run.cancel": _COMMON + ("run_id", "io_word", "head_sha"),  # ENC-TSK-U07
}

NEAR_MISSES: Dict[str, str] = {
    "task": "record_id", "task_id": "record_id", "taskid": "record_id", "id": "record_id", "record": "record_id",
    "session": "provider", "session_id": "provider", "agent_session_id": "provider", "active_agent_session_id": "provider",
    "claim": "sci", "claim_id": "sci", "session_claim_id": "sci", "hash": "governance_hash",
    "run": "run_id", "runid": "run_id", "job": "run_id", "job_id": "run_id", "attempt": "run_id",
    "failed": "failed_only", "only_failed": "failed_only", "failed_jobs": "failed_only", "all": "failed_only",
    "workflow_file": "workflow", "workflow_id": "workflow", "workflow_name": "workflow", "file": "workflow",
    "branch": "ref", "tag": "ref", "head": "ref", "input": "inputs", "parameters": "inputs", "params": "inputs",
    "repo": "record_id", "repository": "record_id", "pr_number": "run_id", "number": "run_id",
    "io": "io_word", "ioword": "io_word", "io_said": "io_word", "word": "io_word",
}

# The route does the caller checks, a run read and (for dispatch) a short look for the started run. The MCP function has 30 s.
TIMEOUT_SECONDS: Dict[str, float] = {
    "github.run.rerun": 24.0,
    "github.run.start": 24.0,
    "github.run.dispatch": 26.0,
    "github.run.cancel": 24.0,
}

_ENV_GATE = (
    "A run waiting at an Environment gate, production or any other, is io's: the desk never approves, rejects or reviews a "
    "deployment. io decides it on GitHub himself, and the run waits until he does. Report that the run is waiting and stop."
)
_PRODUCTION_RUN = (
    "A run on the production branch, or on a pull request into it, is io's: the desk never re-runs, starts or dispatches one. "
    "The promotion relay and io decide production; report the run and stop."
)
_WORKFLOW_IS_IOS = (
    "Workflows that change IAM, governance or production infrastructure, and any workflow that runs without an Environment gate "
    "to approve it, are io's: the desk does not dispatch them (shared-layer-build.yml only with the input dry_run true). "
    "Report it and stop; io runs them himself."
)
_FORK_RUN = (
    "A run whose code comes from another repository (a fork) runs someone else's code. Starting or re-running it is io's "
    "decision, never the desk's. Report the run and stop."
)
_STALE_RUN = (
    "That push run is older than the branch's tip, and re-running it would put older code back. The message names the tip: "
    "read github.run.list for the run on that commit, or push again."
)
_PRODUCTION_PR_RUN = (
    "A run on the production branch is io's, and so is a run of a pull request into it. If io, or the session coordinating you, told "
    "you to merge that pull request, call again with io_word true (pull_request runs). For a run OF the production branch (a push or "
    "dispatch run) and for a dispatch on it, io's word comes with the head_sha you read, and the desk then acts only on a workflow "
    "whose gate it can prove or on a repo io has marked run_mark io_word; a run waiting at an Environment is never touched. "
    "Otherwise report the run and stop."
)
_GATE_NOT_PROVEN = (
    "On the production branch the desk acts only on a workflow whose gate it can prove at call time: every job that deploys must "
    "wait at an Environment with required reviewers and no admin bypass. The message names what is missing. Do not run the workflow "
    "another way; report it to io (or the session coordinating you) and stop."
)
_GATE_UNAVAILABLE = (
    "The desk could not read the workflow or its Environments (the Enceladus GitHub App may lack contents, environments or variables "
    "read on this repo, which is io's setting). Nothing was done; report it and stop."
)
_RUN_MARK_OFF = (
    "This repo has no separate working branch and io has not switched the desk on for production runs (run_mark io_word on the repo's "
    "registry entry), and the workflow's gate was not proven. Only io sets the mark. Report it and stop."
)
_READ_FIRST = "Read github.run.list (and github.run.jobs for the jobs) before trying again."

# code -> (rule, next-step owner, next step). Added to the pull request verbs' table; a code that is already there keeps its row.
_RUN_REFUSALS: Dict[str, Tuple[str, str, str]] = {
    "ENVIRONMENT_GATE_IS_IOS": (_dw._R7, "io", _ENV_GATE),
    "GATE_NOT_PROVEN": (_dw._R7, "io", _GATE_NOT_PROVEN),
    "GATE_CHECK_UNAVAILABLE": (_dw._R7, "io", _GATE_UNAVAILABLE),
    "RUN_MARK_OFF": (_dw._R7, "io", _RUN_MARK_OFF),
    "NOT_CANCELLABLE": (_dw._R9, "caller", "Only a queued or running run can be cancelled. " + _READ_FIRST),
    "NOT_RERUNNABLE": (_dw._R9, "caller", "Only a finished run can be re-run, and a run that did not fail has no failed jobs: call with failed_only false to run it all again. " + _READ_FIRST),
    "NOT_STARTABLE": (_dw._R9, "caller", "github.run.start only starts a run GitHub holds as action_required. " + _READ_FIRST),
    "NOT_ALLOWED_NOW": (_dw._R9, "caller", "GitHub will not do that now (its reason is in the message). " + _READ_FIRST),
    "WORKFLOW_NOT_FOUND": (_dw._R9, "caller", "Check the workflow file name (github.run.list shows workflow_file for each run) and that the workflow has a workflow_dispatch trigger."),
    "WORKFLOW_IS_IOS": (_dw._R6, "io", _WORKFLOW_IS_IOS),
    "FORK_RUN_IS_IOS": (_dw._R6, "io", _FORK_RUN),
    "STALE_RUN": (_dw._R9, "caller", _STALE_RUN),
    "ACTIONS_WRITE_NOT_GRANTED": (_dw._R7, "io", "The Enceladus GitHub App has no Actions write permission on this repo: that is a setting of the App and it is io's. Report it and stop; do not start the run another way."),
    "DESK_INTERNAL": (_dw._R9, "caller", "The write stopped after its checks passed and may or may not have taken effect. Read github.run.list before doing anything else; do not repeat it blind."),
}
for _code, _row in _RUN_REFUSALS.items():
    _dw._REFUSALS.setdefault(_code, _row)

# The pull request verbs' wording for a production refusal is about pull requests; for a run say what a run needs.
_PRODUCTION_RUN_ROW: Tuple[str, str, str] = (_dw._R6, "io", _PRODUCTION_RUN)
_PRODUCTION_RUN_ROW_WITH_WORD: Tuple[str, str, str] = (_dw._R6, "io", _PRODUCTION_PR_RUN)

refusal = _dw.refusal
error_payload = _dw.error_payload
clean = _dw.clean
WriteOutcomeUnknown = _dw.WriteOutcomeUnknown
RouteRefusal = _dw.RouteRefusal


def unknown_arguments(action: str, args: Mapping[str, Any]) -> list:
    accepted = set(ACCEPTED_ARGS.get(action, ()))
    return sorted(str(k) for k, v in args.items() if k not in accepted and v is not None)


def unknown_argument_refusal(action: str, unknown: list) -> CodeReadError:
    """Same words and hints as the pull request verbs, with this action's accepted names."""
    import difflib

    accepted = ACCEPTED_ARGS.get(action, ())
    names = [_dw._echoable(n) for n in unknown]
    parts = []
    for name in names:
        guess = NEAR_MISSES.get(name.lower())
        if guess not in accepted:
            close = difflib.get_close_matches(name, accepted, n=1, cutoff=0.7)
            guess = close[0] if close else None
        parts.append(f"'{name}'" + (f" (did you mean '{guess}'?)" if guess else ""))
    message = f"{action} does not accept {', '.join(parts)}. Nothing was written. Accepted arguments: {', '.join(accepted)}."
    return refusal(400, "UNKNOWN_ARGUMENT", message, action=action, unknown=", ".join(names), accepted=", ".join(accepted))


_WORKFLOW_RE = re.compile(r"^(?:[A-Za-z0-9_.-]{1,100}\.ya?ml|[0-9]{1,12})$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_INPUT_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")


def _head_payload(value: Any) -> Dict[str, Any]:
    if not isinstance(value, str) or not _SHA_RE.match(value.strip()):
        raise refusal(400, "INVALID_INPUT", "head_sha must be the 40-hex head commit as you read it (the run's head, or the branch tip for a dispatch). Nothing was written.")
    return {"head_sha": value.strip().lower()}


def _run_id(args: Mapping[str, Any]) -> int:
    value = args.get("run_id")
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise refusal(400, "INVALID_INPUT", "run_id is required and must be a positive integer (github.run.list lists the runs of a branch or commit). Nothing was written.")
    return value


@dataclass
class RunWriteClient(_dw.DeskWriteClient):
    """The same client as the pull request verbs, with this module's action tables."""

    _word_allowed: bool = False

    def write(self, action: str, args: Mapping[str, Any]) -> Dict[str, Any]:
        self._word_allowed = action in ("github.run.rerun", "github.run.start", "github.run.dispatch", "github.run.cancel")
        try:
            if action not in VERBS:
                raise refusal(400, "INVALID_INPUT", f"{action} is not an Actions run write action.")
            unknown = unknown_arguments(action, args)
            if unknown:
                raise unknown_argument_refusal(action, unknown)
            path, payload = self._build(action, args)
            try:
                status, body = self.post(path, payload, TIMEOUT_SECONDS[action])
            except WriteOutcomeUnknown:
                raise refusal(
                    504, "WRITE_OUTCOME_UNKNOWN",
                    f"{action} was sent and no answer came back, so the outcome is unknown. Read github.run.list before doing anything else; do not repeat it blind.",
                    action=action,
                ) from None
            return self._answer(action, status, body)
        except CodeReadError as exc:
            return self._run_payload(exc)

    def _run_payload(self, exc: CodeReadError) -> Dict[str, Any]:
        # A production refusal is worded for pull requests in the shared table; a run needs its own words.
        if exc.code == "PRODUCTION_IS_IOS":
            rule, owner, step = _PRODUCTION_RUN_ROW_WITH_WORD if self._word_allowed else _PRODUCTION_RUN_ROW
            head = exc.message.split(" Rule: ", 1)[0]
            nested = getattr(exc, "nested", None)
            base = CodeReadError(exc.status, exc.code, f"{head} Rule: {rule} Next step ({owner}): {step}", retryable=False,
                                 rule=rule, next_step_owner=owner, next_step=step,
                                 **{k: v for k, v in exc.details.items() if k not in ("rule", "next_step_owner", "next_step")})
            exc = RouteRefusal(base, nested) if nested else base
        return error_payload(exc)

    def _build(self, action: str, args: Mapping[str, Any]) -> Tuple[str, Dict[str, Any]]:
        record_id = args.get("record_id")
        if not isinstance(record_id, str) or not record_id.strip():
            raise refusal(400, "INVALID_INPUT", "record_id is required: the id of the task you are delivering (for example ENC-TSK-T66-0R). Nothing was written.")
        try:
            project_id, record_type, rid = self.parse_record_id(record_id.strip())
        except ValueError:
            raise refusal(400, "INVALID_INPUT", "record_id is not a record id. Pass the task id, for example ENC-TSK-T66-0R. Nothing was written.") from None
        if record_type != "task":
            raise refusal(400, "INVALID_INPUT", "record_id must be a task: the desk writes for the task you are delivering. Nothing was written.")

        payload: Dict[str, Any] = {}
        for name in ("provider", "sci", "governance_hash"):
            value = _dw._pass_through(args, name)
            if value is not None and value.strip():
                payload[name] = value.strip()
        for name, hint in (("provider", "the ENC-SES id of your server-minted session"), ("sci", "its Session Claim ID from agent.claim")):
            if name not in payload:
                raise refusal(
                    400, "INVALID_INPUT",
                    f"{name} is required: {hint}. Register and claim a session (coordination agent.register, agent.claim) and check the task out with it first. Nothing was written.",
                )

        if action in ("github.run.rerun", "github.run.start", "github.run.cancel"):
            payload["run_id"] = _run_id(args)
            word = args.get("io_word")
            if word is not None:
                if not isinstance(word, bool):
                    raise refusal(400, "INVALID_INPUT", "io_word must be true or false. Send true only when io, or the session coordinating you, told you to start, re-run or cancel this run. Nothing was written.")
                if word:
                    payload["io_word"] = True
            head = args.get("head_sha")
            if head is not None and action != "github.run.start":
                payload.update(_head_payload(head))
            if action == "github.run.rerun" and args.get("failed_only") is not None:
                if not isinstance(args["failed_only"], bool):
                    raise refusal(400, "INVALID_INPUT", "failed_only must be true or false (default true). Nothing was written.")
                payload["failed_only"] = args["failed_only"]
        else:
            workflow, ref = args.get("workflow"), args.get("ref")
            if not isinstance(workflow, str) or not _WORKFLOW_RE.match(workflow.strip()):
                raise refusal(400, "INVALID_INPUT", "workflow is required: a workflow file name such as deploy.yml, or its numeric id (github.run.list shows workflow_file). Nothing was written.")
            if isinstance(ref, str) and ref.strip().startswith(("refs/", "heads/", "tags/")):
                raise refusal(400, "INVALID_INPUT", "ref must be the bare branch or tag name (v4/main, not refs/heads/v4/main or heads/v4/main). Nothing was written.")
            if not isinstance(ref, str) or not _REF_RE.match(ref.strip()) or ".." in ref or ref.strip().startswith(("/", "-")) or _SHA_RE.match(ref.strip()):
                raise refusal(400, "INVALID_INPUT", "ref is required: a branch or tag name (not a commit sha). Nothing was written.")
            payload["workflow"], payload["ref"] = workflow.strip(), ref.strip()
            word = args.get("io_word")
            if word is not None:
                if not isinstance(word, bool):
                    raise refusal(400, "INVALID_INPUT", "io_word must be true or false. Nothing was written.")
                if word:
                    payload["io_word"] = True
            if args.get("head_sha") is not None:
                payload.update(_head_payload(args["head_sha"]))
            inputs = args.get("inputs")
            if inputs is not None:
                if not isinstance(inputs, dict):
                    raise refusal(400, "INVALID_INPUT", "inputs must be an object of names to values. Nothing was written.")
                if len(inputs) > 25:
                    raise refusal(400, "INVALID_INPUT", "inputs may have at most 25 names. Nothing was written.")
                for key, value in inputs.items():
                    if not isinstance(key, str) or not _INPUT_KEY_RE.match(key):
                        raise refusal(400, "INVALID_INPUT", "an input name must be letters, digits, underscores or dashes and start with a letter or underscore. Nothing was written.")
                    if isinstance(value, (dict, list)) or value is None:
                        raise refusal(400, "INVALID_INPUT", "an input value must be a string, number or true/false. Nothing was written.")
                payload["inputs"] = dict(inputs)
        return f"/{project_id}/{record_type}/{rid}/{VERBS[action]}", payload


__all__ = ["ACCEPTED_ARGS", "NEAR_MISSES", "RUN_WRITE_ACTIONS", "RunWriteClient", "TIMEOUT_SECONDS", "VERBS"]
