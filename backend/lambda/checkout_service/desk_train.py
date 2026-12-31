"""desk_train.py -- trains: several finished tasks of one repository on one server-built branch and one pull request.

ENC-TSK-V47 (ENC-PLN-118 lane C; BRD DOC-90586B972525 sections 3.1, 3.2.1 and 3.7; where its section 9.1 differs, 9.1
governs). This lane holds the state of the trains and the verbs that never write to GitHub:

* ``train_board`` / ``train_leave``: the session that holds a committed task puts it in the queue of its repository, or takes
  it out again before departure. Boarding is also the builder's consent for the server to move this one task to ``pr`` and to
  ``merged-main`` with the train it rides on. The task keeps its checkout, its CCI, its worklog and its own close.
* ``train_seat``: the conductor's seat, one for each repository and base branch. It is taken by the session that holds a plan
  checkout, or given by it to one registered session as merge clerk (ruling A-3). The seat never carries a right to merge.
* ``status``: the whole record, so that a new conductor needs nothing from a chat.

Trains are off for every repository until io marks its registry entry (``code_repos.trains_enabled``), and never on for
enceladus. With the mark off a verb answers TRAINS_NOT_ENABLED; only what winds down a queue or a train that exists still works.

State. Three kinds of item in the existing checkout tokens table, no new table and no new grant (get and put, as the service
does already; the condition on a put needs no permission of its own):

* ``TRAIN_YARD#<repo>#<base>``: the seat, the queue (ids and times only), the number of the last train and the train in flight;
* ``TRAIN_TASK#<task id>``: what one task boarded with, and where it is: ``queued``, ``riding`` or ``none``;
* ``TRAIN#<train id>``: one train.

Each holds one JSON document and a revision. A write names the revision it read and fails when another call was first, so two
callers cannot both take a seat or move a train. The yard decides who is in the queue and which train is in flight; a task's
own item is written before the yard, so a call that stops half way leaves an item the same call repairs.

Nothing here returns the content of a file. Paths are left out for a repository whose registry entry is not readable (D-28).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import desk_writes as _dw
import scope_store as _scope_store

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)  # production's root logger drops INFO

_code_repos = _dw._code_repos

#: The same table as in lambda_function.py. Named here so that the write guards can see which table this module writes.
CHECKOUT_TOKENS_TABLE = os.environ.get("CHECKOUT_TOKENS_TABLE", "enceladus-checkout-tokens")

# ---------------------------------------------------------------------------------------------------------------
# The numbers of the design, in this one place (rulings A-2 and A-3). Gate G3 resets the first three from measurement.
# ---------------------------------------------------------------------------------------------------------------
MIN_LANES = 3
MAX_LANES = 5
MAX_WAIT_SECONDS = 20 * 60
#: A seat whose holder has made no call for this long is free. A train's checks run for up to half of it.
SEAT_IDLE_SECONDS = 60 * 60

#: A lane is one item of the table (400 KB at most); a larger one, or one with more commits, does not board.
MAX_LANE_BYTES = 300_000
MAX_LANE_COMMITS = 1000
MAX_SHOWN_PATHS = 100
COMMITS_PAGE = 100
MAX_TEXT_CHARS = 500
STATE_TRIES = 4

READ_PERMISSIONS: Mapping[str, str] = {"contents": "read", "pull_requests": "read"}
WORKFLOW_DIR = ".github/workflows/"
BRANCH_PREFIX = "train/"

QUEUED, RIDING, NONE = "queued", "riding", "none"
#: A train in one of these states is over: it blocks nothing and its tasks are free.
FINISHED_STATES = frozenset({"merged", "abandoned"})

#: The one name under which the server itself writes on a task of a train.
ACTOR = "system:train"

BUILDER, CONDUCTOR, IO = "the task's builder", "the conductor", "io"

#: code -> (HTTP status, who acts next, the next step). Every refusal of this module carries both.
REFUSALS: Dict[str, Tuple[int, str, str]] = {
    "TRAINS_NOT_ENABLED": (409, BUILDER, "Ship the task by itself with github.pr.open. Only io turns trains on for a repository."),
    "WORKFLOW_LANE_NOT_ALLOWED": (409, BUILDER, "Ship this task by itself with github.pr.open; a change to a workflow file never rides on a train."),
    "TEST_STATEMENT_REQUIRED": (400, BUILDER, "Run the tests on the validated commit and send test_statement {command, exit_code: 0, ran_at, commit_sha}, or {cannot_run: <reason>}; the lane then rides alone."),
    "ALREADY_BOARDED": (409, BUILDER, "Nothing to do: read github.train.status. To ship the task another way, take it out first with github.train.leave."),
    "NOT_BOARDED": (409, BUILDER, "Board the task with github.train.board, or ship it with github.pr.open."),
    "TASK_ON_TRAIN": (409, CONDUCTOR, "Wait until the train merges, or ask the conductor to drop this lane; then commit again."),
    "NOT_CONDUCTOR": (409, CONDUCTOR, "Take the seat with github.train.seat once it is free, or ask the session that holds it."),
    "PLAN_CHECKOUT_REQUIRED": (403, CONDUCTOR, "Check the plan out (plan.checkout) with this session, or have the plan's holder name this session as merge clerk."),
    "SESSION_NOT_LIVE": (409, CONDUCTOR, "Name a session that is registered and claimed now."),
    "CCI_INVALID": (409, BUILDER, "Advance the task to committed again, then board with the new commit-complete id."),
    "LANE_TOO_LARGE": (422, BUILDER, "Ship this task by itself with github.pr.open."),
    "COMMIT_ALREADY_ON_BASE": (409, BUILDER, "Nothing is left to merge. Check which pull request carried the commit and advance the task with that one."),
    "TRAIN_STATE_UNAVAILABLE": (503, CONDUCTOR, "Nothing was changed on GitHub by this step. Send the same call again in a moment."),
    "TRAIN_NOT_FOUND": (404, CONDUCTOR, "Read github.train.status for the repository without train_id."),
}


def refuse(code: str, message: str, **details: Any) -> "_dw.DeskWriteError":
    status, owner, step = REFUSALS[code]
    details.setdefault("owner", owner)
    details.setdefault("next_step", step)
    return _dw.DeskWriteError(status, code, f"{message} {details['next_step']}", **details)


def _bad(message: str) -> "_dw.DeskWriteError":
    return _dw.DeskWriteError(400, "INVALID_INPUT", message)


# ---------------------------------------------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------------------------------------------


class RevisionConflict(Exception):
    """Another call wrote the item first."""


class DynamoStore:
    """The train items of the checkout tokens table: one JSON document and one revision number each."""

    def __init__(self, ddb: Any, finished_ttl_seconds: int):
        self.ddb, self.finished_ttl_seconds = ddb, finished_ttl_seconds

    def get(self, pk: str) -> Tuple[int, Optional[Dict[str, Any]]]:
        """(revision, document); (0, None) when there is no item. Any failure raises."""
        item = self.ddb.get_item(TableName=CHECKOUT_TOKENS_TABLE, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
        if not item:
            return 0, None
        return int(item["rev"]["N"]), json.loads(item["doc"]["S"])

    def put(self, pk: str, doc: Mapping[str, Any], expected: int, *, expires: bool = False) -> int:
        """Write the document as revision ``expected`` + 1, only if the stored one is still ``expected`` (0: no item yet)."""
        item = {
            "pk": {"S": pk}, "token_type": {"S": pk.split("#", 1)[0]}, "rev": {"N": str(expected + 1)},
            "doc": {"S": json.dumps(doc, separators=(",", ":"), sort_keys=True)},
        }
        if expires:
            item["ttl"] = {"N": str(int(time.time()) + self.finished_ttl_seconds)}
        condition: Dict[str, Any] = {"ConditionExpression": "attribute_not_exists(pk)"}
        if expected:
            condition = {
                "ConditionExpression": "#r = :r", "ExpressionAttributeNames": {"#r": "rev"},
                "ExpressionAttributeValues": {":r": {"N": str(expected)}},
            }
        try:
            self.ddb.put_item(TableName=CHECKOUT_TOKENS_TABLE, Item=item, **condition)
        except Exception as exc:  # noqa: BLE001 - botocore's class is not imported here
            code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code")
            if code == "ConditionalCheckFailedException":
                raise RevisionConflict(pk) from exc
            raise
        return expected + 1


def yard_key(repo: str, base: str) -> str:
    return f"TRAIN_YARD#{repo.lower()}#{base}"


def task_key(task_id: str) -> str:
    return f"TRAIN_TASK#{task_id}"


def train_key(train_id: str) -> str:
    return f"TRAIN#{train_id}"


def _read(deps: "Deps", pk: str) -> Tuple[int, Optional[Dict[str, Any]]]:
    try:
        return deps.store.get(pk)
    except Exception as exc:  # noqa: BLE001
        raise refuse("TRAIN_STATE_UNAVAILABLE", "The train record could not be read.", error_type=type(exc).__name__)


def _update(deps: "Deps", pk: str, change: Callable[[Dict[str, Any]], Any], new: Callable[[], Dict[str, Any]],
            *, expires: Callable[[Mapping[str, Any]], bool] = lambda _: False) -> Tuple[Dict[str, Any], Any]:
    """Read, ``change(document)``, write on the revision that was read; again when another call was first. ``change`` raises
    to refuse, and may run more than once. Returns (the document written, what ``change`` returned)."""
    for _ in range(STATE_TRIES):
        rev, doc = _read(deps, pk)
        doc = new() if doc is None else doc
        out = change(doc)
        try:
            deps.store.put(pk, doc, rev, expires=expires(doc))
            return doc, out
        except RevisionConflict:
            continue
        except Exception as exc:  # noqa: BLE001
            raise refuse("TRAIN_STATE_UNAVAILABLE", "The train record could not be written.", error_type=type(exc).__name__)
    raise refuse("TRAIN_STATE_UNAVAILABLE", "Other calls kept changing the same train record.")


def new_yard(repo: str, base: str) -> Dict[str, Any]:
    return {"repo": repo, "base": base, "seat": None, "queue": [], "last_number": 0, "current_train_id": None, "last_train_id": None}


# ---------------------------------------------------------------------------------------------------------------
# What a verb touches
# ---------------------------------------------------------------------------------------------------------------


@dataclass
class Deps:
    """The desk's own Deps, plus what trains need. The Lambda builds one; tests build fakes."""

    desk: "_dw.Deps"
    store: Any  # DynamoStore, or a fake with the same two methods
    get_plan: Callable[[str, str], Tuple[int, Dict[str, Any]]]
    #: (project_id, plan_id, text, provider, governance_hash) -> (status, body)
    log_plan: Callable[[str, str, str, str, Optional[str]], Tuple[int, Any]]
    #: session id -> why it has ended, "" while it is live. Raises when the session cannot be read.
    session_ended: Callable[[str], str]
    now: Callable[[], float] = time.time
    clock: Callable[[], float] = time.monotonic


def stamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entry(deps: Deps, repo: Any) -> Tuple[str, Dict[str, Any], str]:
    """(repo, registry entry, owning project) of a repository named by a conductor or a reader."""
    name = _code_repos.normalize_repo(repo) if isinstance(repo, str) else None
    if not name:
        raise _bad("repo is required, as owner/name")
    try:
        registry = deps.desk.load_registry()
    except Exception as exc:  # noqa: BLE001
        raise _dw.DeskWriteError(503, "REGISTRY_UNAVAILABLE", "the repo registry could not be read; nothing was done", error_type=type(exc).__name__)
    found = _code_repos.lookup(registry, name)
    if not found:
        raise _dw.DeskWriteError(404, "REPO_NOT_REGISTERED", _code_repos.unclassified_refusal(name))
    entry = found["entry"]
    if entry.get("write") is not True:
        raise _dw.DeskWriteError(403, "REPO_NOT_WRITABLE", f"{entry['repo']} does not carry the desk's write flag in the repo registry")
    return entry["repo"], entry, str(found.get("project_id") or "")


def _default_branch(deps: Deps, repo: str) -> str:
    data = _dw._expect_ok(*deps.desk.gh("GET", f"/repos/{repo}", dict(READ_PERMISSIONS), None), f"the repository {repo}")
    name = str((data or {}).get("default_branch") or "")
    if not name:
        raise _dw.DeskWriteError(502, "UPSTREAM_GITHUB", f"GitHub named no default branch for {repo}")
    return name


def base_of(deps: Deps, repo: str, entry: Mapping[str, Any]) -> str:
    """The one branch trains of this repository go into: its working branch, else its default branch. A repository that has
    both sends its production pull requests through io, so production never gets a train."""
    return str(entry.get("default_ref") or "") or _default_branch(deps, repo)


def _not_enabled(repo: str) -> "_dw.DeskWriteError":
    return refuse("TRAINS_NOT_ENABLED", f"Trains are off for {repo}.", repo=repo)


def _lease(deps: Deps, repo: str, provider: str) -> None:
    """On a repository that needs io's delivery lease, a train verb needs it too."""
    if repo.lower() not in deps.desk.lease_repos:
        return
    try:
        answer = deps.desk.lease(repo, provider)
    except Exception as exc:  # noqa: BLE001
        raise _dw.DeskWriteError(503, "LEASE_CHECK_FAILED", f"the delivery lease could not be read ({type(exc).__name__}); nothing was done")
    if not (isinstance(answer, dict) and answer.get("allowed") is True):
        raise _dw.DeskWriteError(403, "WRITE_VERB_NOT_ALLOWED", _dw.WRITE_VERB_RULE)


# ---------------------------------------------------------------------------------------------------------------
# Boarding
# ---------------------------------------------------------------------------------------------------------------


def _text(value: Any, name: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not text or len(text) > MAX_TEXT_CHARS or "\n" in text or "\r" in text:
        raise _bad(f"{name} must be one line of 1 to {MAX_TEXT_CHARS} characters")
    if _dw._desk_reads.scrub(text) != text:
        raise _dw.DeskWriteError(422, "TEXT_LOOKS_LIKE_A_SECRET", f"{name} contains text shaped like a credential, so nothing was written")
    return text


def parse_statement(value: Any, commit_sha: str, now: float) -> Dict[str, Any]:
    """The builder's local test statement: a claim, stored as one. The train's checks are the proof."""
    if not isinstance(value, Mapping):
        raise refuse("TEST_STATEMENT_REQUIRED", "The call carries no local test statement.")
    if "cannot_run" in value:
        if set(value) != {"cannot_run"}:
            raise refuse("TEST_STATEMENT_REQUIRED", "A statement says either what ran or why nothing could, not both.")
        return {"claim": True, "cannot_run": _text(value["cannot_run"], "test_statement.cannot_run")}
    command = _text(value.get("command"), "test_statement.command")
    code = value.get("exit_code")
    if isinstance(code, bool) or code != 0:
        raise refuse("TEST_STATEMENT_REQUIRED", "The stated test run did not end with exit code 0.")
    if str(value.get("commit_sha") or "").strip().lower() != commit_sha:
        raise refuse("TEST_STATEMENT_REQUIRED", f"The stated test run is not of the validated commit {commit_sha}.")
    ran_at = str(value.get("ran_at") or "").strip()
    when = _dw._epoch(ran_at)
    if when is None or when > now + 300:
        raise refuse("TEST_STATEMENT_REQUIRED", "test_statement.ran_at must be the time of the run, as 2026-12-31T08:00:00Z.")
    return {"claim": True, "command": command, "exit_code": 0, "ran_at": ran_at, "commit_sha": commit_sha}


def _change_set(deps: Deps, repo: str, base: str, sha: str) -> Tuple[List[str], List[str]]:
    """(every path the lane changes, every commit it brings) against the base branch. A list that may be cut is a refusal."""
    commits: List[str] = []

    def transport(path: str) -> Tuple[int, Any]:
        status, body = deps.desk.gh("GET", path, dict(READ_PERMISSIONS), None)
        if status == 200 and "/compare/" in path and isinstance(body, Mapping):
            commits[:] = [str(c.get("sha")) for c in body.get("commits") or [] if isinstance(c, Mapping)]
        return status, body

    try:
        change = _scope_store.read_change_set(transport, repo, sha, base=base)
    except _scope_store.ScopeUnavailable as exc:
        raise _dw.DeskWriteError(503, "GITHUB_UNAVAILABLE", f"the change of {sha[:12]} could not be read in full ({exc.reason}); nothing was done. Send the call again")
    ahead = change["ahead_by"]
    if not ahead:
        raise refuse("COMMIT_ALREADY_ON_BASE", f"{base} already contains {sha[:12]}.")
    if ahead > MAX_LANE_COMMITS:
        raise refuse("LANE_TOO_LARGE", f"The lane has {ahead} commits; a lane may have {MAX_LANE_COMMITS}.")
    if len(commits) < ahead:
        commits.clear()
        for page in range(1, ahead // COMMITS_PAGE + 2):
            status, body = deps.desk.gh(
                "GET", f"/repos/{repo}/compare/{change['merge_base']}...{sha}?per_page={COMMITS_PAGE}&page={page}", dict(READ_PERMISSIONS), None)
            commits.extend(str(c.get("sha")) for c in (_dw._expect_ok(status, body, "the lane's commits") or {}).get("commits") or [])
            if len(commits) >= ahead:
                break
    if sha not in commits:
        raise _dw.DeskWriteError(503, "GITHUB_UNAVAILABLE", f"GitHub did not list every commit of {sha[:12]}; nothing was done. Send the call again")
    return change["paths"], commits


def _one_branch(deps: Deps, repo: str, sha: str, base: str) -> str:
    found = _dw._expect_ok(
        *deps.desk.gh("GET", f"/repos/{repo}/commits/{sha}/branches-where-head", dict(READ_PERMISSIONS), None), f"the branches at {sha}")
    heads = sorted(str(b["name"]) for b in found or [] if isinstance(b, dict) and b.get("name") and b["name"] != base)
    if not heads:
        raise _dw.DeskWriteError(409, "NOT_COMMITTED", f"no branch of {repo} has {sha} as its tip: push it, or advance the task to committed again with the branch's new tip", commit_sha=sha)
    if len(heads) > 1:
        raise _dw.DeskWriteError(409, "HEAD_AMBIGUOUS", f"{len(heads)} branches end at {sha}: {', '.join(heads)}; keep one", commit_sha=sha)
    return heads[0]


def cci_is_current(deps: Deps, project_id: str, task_id: str, task: Mapping[str, Any], cci: str, sha: str) -> bool:
    """The CCI is the task's current one, was issued for this task, is not superseded, and stands for this commit."""
    if str(task.get("commit_complete_id") or "") != cci or str(task.get("commit_sha") or "").lower() != sha:
        return False
    record = deps.desk.lookup_cci(cci) if deps.desk.lookup_cci else None
    return bool(
        record and record.get("token_type") == "CCI" and record.get("task_id") == task_id
        and record.get("project_id") == project_id and (record.get("status") or "active") == "active")


def _active_train(deps: Deps, item: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """The train a task item says it rides on, while that train is not over."""
    if not item or item.get("state") != RIDING:
        return None
    _, train = _read(deps, train_key(str(item.get("train_id"))))
    return train if train and train.get("state") not in FINISHED_STATES else None


def board(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    caller = _dw._pr_caller(deps.desk, project_id, task_id, body, skip_lease=True)
    if not _code_repos.trains_enabled(caller.entry):
        raise _not_enabled(caller.repo)
    _lease(deps, caller.repo, caller.provider)
    task, repo = caller.task, caller.repo
    _, item = _read(deps, task_key(task_id))
    train = _active_train(deps, item)
    if train:
        raise refuse("ALREADY_BOARDED", f"{task_id} is on train {train['train_id']}.", train_id=train["train_id"], next_step="Nothing to do: read github.train.status.")

    status_now = str(task.get("status") or "").lower()
    sha, cci = str(task.get("commit_sha") or "").lower(), str(task.get("commit_complete_id") or "")
    if status_now == "pr":
        raise refuse("ALREADY_BOARDED", f"{task_id} is at pr with its own pull request.", next_step="Merge that pull request, or close it and move the task back to committed.")
    if status_now != "committed" or not _dw.SHA_RE.match(sha) or not _dw.CCI_RE.fullmatch(cci):
        raise _dw.DeskWriteError(409, "NOT_COMMITTED", f"{task_id} is '{status_now}'; a lane boards when its task is committed, with a validated commit and a commit-complete id")
    if not cci_is_current(deps, project_id, task_id, task, cci, sha):
        raise refuse("CCI_INVALID", f"{task_id}'s commit-complete id is not a current one of this task and commit.")
    now = deps.now()
    statement = parse_statement(body.get("test_statement"), sha, now)
    urgent = body.get("urgent", False)
    if not isinstance(urgent, bool):
        raise _bad("urgent must be true or false")

    default_branch = _default_branch(deps, repo)
    base = _dw._base_for(task, caller.entry, default_branch)
    if _dw.is_production_base(caller.entry, default_branch, base):
        raise _dw.DeskWriteError(403, "PRODUCTION_IS_IOS", _dw.PRODUCTION_RULE, base=base)
    branch = _one_branch(deps, repo, sha, base)
    own = _dw._expect_ok(
        *deps.desk.gh("GET", f"/repos/{repo}/pulls?head={caller.owner}:{branch}&state=open&per_page=10", dict(READ_PERMISSIONS), None),
        "the open pull requests on that branch")
    if own:
        raise refuse("ALREADY_BOARDED", f"{task_id}'s branch has its own open pull request #{own[0].get('number')}.", pr_number=own[0].get("number"), next_step="Merge that pull request, or close it, then board.")
    paths, commits = _change_set(deps, repo, base, sha)
    workflows = [p for p in paths if p.startswith(WORKFLOW_DIR)]
    if workflows:
        raise refuse("WORKFLOW_LANE_NOT_ALLOWED", f"The lane changes {len(workflows)} file(s) under .github/workflows.", workflow_files=workflows[:20])

    lane = {
        "state": QUEUED, "task_id": task_id, "project_id": project_id, "title": str(task.get("title") or "")[:200],
        "repo": repo, "base": base, "branch": branch, "commit_sha": sha, "cci": cci,
        "deploy_target": str(task.get("deploy_target")).strip().lower(), "paths": paths, "commits": commits,
        "components": sorted(str(c) for c in task.get("checkout_components") or []),
        "test_statement": statement, "rides_alone": "cannot_run" in statement,
        "priority": str(task.get("priority") or ""), "urgent": urgent or str(task.get("priority") or "").upper() == "P0",
        "boarded_at": stamp(now), "boarded_by": caller.provider, "suspect": False, "logged": False,
    }
    if len(json.dumps(lane)) > MAX_LANE_BYTES:
        raise refuse("LANE_TOO_LARGE", f"The lane changes {len(paths)} paths, more than the queue can record.")
    place = {k: lane[k] for k in ("task_id", "cci", "urgent", "boarded_at")}
    yard_pk = yard_key(repo, base)
    _, yard = _read(deps, yard_pk)
    waiting = any(q["task_id"] == task_id and q["cci"] == cci for q in (yard or {}).get("queue") or [])
    if item and item.get("state") == QUEUED and item.get("cci") == cci and waiting:
        if item.get("logged"):
            raise refuse("ALREADY_BOARDED", f"{task_id} is already in the queue of {repo}, since {item['boarded_at']}.", boarded_at=item["boarded_at"])
        lane, place = item, None  # it is in the queue; only its worklog line is missing
    else:
        def take_item(doc: Dict[str, Any]) -> None:
            if doc.get("state") == RIDING and _active_train(deps, doc):
                raise refuse("ALREADY_BOARDED", f"{task_id} is on train {doc['train_id']}.", train_id=doc["train_id"])
            doc.clear()
            doc.update(lane)

        _update(deps, task_key(task_id), take_item, dict)
        _update(deps, yard_pk, lambda y: y.__setitem__("queue", [q for q in y["queue"] if q["task_id"] != task_id] + [place]), lambda: new_yard(repo, base))

    line = (
        f"[INFO] [TRAIN-BOARDED] {task_id} waits for a train of {repo} into {base}: branch {branch}, commit {sha}, boarded by "
        f"{caller.provider} at {lane['boarded_at']}. The server may move this task to pr and merged-main with that train; the checkout, the "
        f"evidence and the close stay with the builder. " + _say_statement(lane["test_statement"]))
    logged = _log(deps, project_id, task_id, line, caller.provider, body)
    if logged:
        try:
            _update(deps, task_key(task_id), lambda d: d.__setitem__("logged", True) if d.get("cci") == cci else None, lambda: dict(lane))
        except _dw.DeskWriteError:
            pass  # the task is boarded and its line is written; a second board call would only write the line again
    _, yard = _read(deps, yard_pk)
    return 200, _dw._ok(
        "train_board", caller, task_id=task_id, boarded=True, base=base, branch=branch, commit_sha=sha, boarded_at=lane["boarded_at"],
        urgent=lane["urgent"], rides_alone=lane["rides_alone"], changed_paths=len(paths), waiting=len((yard or {}).get("queue") or []),
        worklog_written=logged, **({} if logged else {"next_step": "The task is boarded but its worklog line was not written: send the same call again."}))


def _say_statement(statement: Mapping[str, Any]) -> str:
    if "cannot_run" in statement:
        return f"The builder states that the tests could not be run here ({statement['cannot_run']}), so the lane rides alone."
    return f"The builder states, unproven: `{statement['command']}` ended with exit code 0 at {statement['ran_at']} on this commit."


def _log(deps: Deps, project_id: str, task_id: str, line: str, provider: str, body: Mapping[str, Any]) -> bool:
    try:
        status, _ = deps.desk.log(project_id, task_id, line, provider, body.get("governance_hash"))  # type: ignore[misc]
        return status in (200, 201)
    except Exception as exc:  # noqa: BLE001
        logger.warning("[TRAIN] worklog line not written on %s: %s", task_id, type(exc).__name__)
        return False


def leave(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Out of the queue, by the builder, until departure begins. Works with trains switched off too: it only empties a queue."""
    caller = _dw.check_caller(deps.desk, project_id, task_id, body, skip_lease=True)
    _, item = _read(deps, task_key(task_id))
    train = _active_train(deps, item)
    if train:
        raise refuse("TASK_ON_TRAIN", f"{task_id} is on train {train['train_id']}, which has begun its departure.", train_id=train["train_id"])
    if not item or item.get("state") != QUEUED:
        if not _code_repos.trains_enabled(caller.entry):
            raise _not_enabled(caller.repo)
        raise refuse("NOT_BOARDED", f"{task_id} is in no queue.")
    unqueue(deps, item)
    logged = _log(deps, project_id, task_id, f"[INFO] [TRAIN-LEFT] {task_id} left the queue of {item['repo']} into {item['base']}, by its builder {caller.provider}.", caller.provider, body)
    return 200, _dw._ok("train_leave", caller, task_id=task_id, left=True, base=item["base"], worklog_written=logged)


def unqueue(deps: Deps, item: Mapping[str, Any]) -> None:
    """Take a queued lane out: the yard first, since it decides. Refused when a departure took the lane in between."""
    task_id = str(item["task_id"])

    def out_of_queue(yard: Dict[str, Any]) -> None:
        rest = [q for q in yard["queue"] if q["task_id"] != task_id]
        if len(rest) == len(yard["queue"]):
            _, now_item = _read(deps, task_key(task_id))
            train = _active_train(deps, now_item)
            if train:
                raise refuse("TASK_ON_TRAIN", f"{task_id} is on train {train['train_id']}, which has begun its departure.", train_id=train["train_id"])
        yard["queue"] = rest

    def clear(doc: Dict[str, Any]) -> None:
        if doc.get("state") == QUEUED:
            doc.clear()
            doc.update({"state": NONE, "task_id": task_id})

    _update(deps, yard_key(str(item["repo"]), str(item["base"])), out_of_queue, lambda: new_yard(str(item["repo"]), str(item["base"])))
    _update(deps, task_key(task_id), clear, lambda: {"state": NONE, "task_id": task_id}, expires=lambda d: d.get("state") == NONE)


# ---------------------------------------------------------------------------------------------------------------
# What the other verbs of the service ask
# ---------------------------------------------------------------------------------------------------------------


def commit_refusal(deps: Deps, task_id: str) -> Optional[Dict[str, Any]]:
    """checkout.advance asks before a task gets another commit or moves back: a refusal while it rides, else None."""
    _, item = _read(deps, task_key(task_id))
    train = _active_train(deps, item)
    if not train:
        return None
    err = refuse("TASK_ON_TRAIN", f"{task_id} is on train {train['train_id']}: its commit is fixed until the train is over.", train_id=train["train_id"])
    return {"status": err.status, "code": err.code, "message": err.message, "details": err.details}


def commit_replaced(deps: Deps, task_id: str, current_cci: str) -> bool:
    """A task has a new commit-complete id, or none any more: the queue entry of the old one goes. True when one went."""
    _, item = _read(deps, task_key(task_id))
    if not item or item.get("state") != QUEUED or item.get("cci") == current_cci:
        return False
    unqueue(deps, item)
    return True


def boarded_refusal(deps: Deps, task_id: str) -> Optional[Dict[str, Any]]:
    """github.pr.open asks: a task that waits for a train, or rides on one, opens no pull request of its own."""
    _, item = _read(deps, task_key(task_id))
    train = _active_train(deps, item)
    if train:
        err = refuse("ALREADY_BOARDED", f"{task_id} is on train {train['train_id']}.", train_id=train["train_id"], next_step="Nothing to do: the train's pull request carries this task.")
    elif item and item.get("state") == QUEUED:
        err = refuse("ALREADY_BOARDED", f"{task_id} waits for a train of {item['repo']}.", next_step="Take it out with github.train.leave, then open its own pull request.")
    else:
        return None
    return {"status": err.status, "code": err.code, "message": err.message, "details": err.details}


# ---------------------------------------------------------------------------------------------------------------
# The seat
# ---------------------------------------------------------------------------------------------------------------


def _plan_holder(deps: Deps, project_id: str, plan_id: str) -> str:
    """The session that holds the plan's checkout, "" when none does."""
    try:
        status, plan = deps.get_plan(project_id, plan_id)
    except Exception as exc:  # noqa: BLE001
        raise _dw.DeskWriteError(503, "TRACKER_UNAVAILABLE", "the plan could not be read; nothing was done", error_type=type(exc).__name__)
    if status == 404:
        return ""
    if status != 200 or not isinstance(plan, dict):
        raise _dw.DeskWriteError(502, "UPSTREAM_TRACKER", f"the tracker answered {status} for plan {plan_id}")
    return str(plan.get("active_agent_session_id") or "") if plan.get("active_agent_session") else ""


def seat_is_free(deps: Deps, seat: Optional[Mapping[str, Any]]) -> str:
    """Why nobody holds the seat, "" while somebody does. A session or plan that cannot be read frees no seat."""
    if not seat:
        return "never taken"
    if deps.now() - float(seat["last_call"]) >= SEAT_IDLE_SECONDS:
        return "no call by its holder for an hour"
    if _plan_holder(deps, seat["plan_project_id"], seat["plan_id"]) != seat["plan_holder"]:
        return f"plan {seat['plan_id']} was released"
    try:
        ended = deps.session_ended(seat["session_id"])
    except Exception as exc:  # noqa: BLE001
        raise refuse("TRAIN_STATE_UNAVAILABLE", "The session that holds the seat could not be read.", error_type=type(exc).__name__)
    return f"its session ended ({ended})" if ended else ""


def _claimed_caller(deps: Deps, body: Mapping[str, Any]) -> str:
    provider = str(body.get("provider") or "").strip()
    if not _dw.SESSION_RE.match(provider):
        raise _dw.DeskWriteError(403, "CALLER_NOT_A_SESSION", "train verbs are for server-minted sessions: provider must be an ENC-SES id")
    try:
        deps.desk.strict_claim(provider, body.get("sci"))
    except _dw.DeskWriteError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _dw.DeskWriteError(503, "CLAIM_CHECK_UNAVAILABLE", "the session claim could not be checked; nothing was done", error_type=type(exc).__name__)
    return provider


def not_conductor(repo: str, seat: Optional[Mapping[str, Any]], free: str) -> "_dw.DeskWriteError":
    if free:
        return refuse("NOT_CONDUCTOR", f"This session does not hold the seat of {repo}; nobody does ({free}).", seat_holder=None, next_step="Take the seat with github.train.seat, then send this call again.")
    return refuse("NOT_CONDUCTOR", f"The seat of {repo} is held by {seat['session_id']} for plan {seat['plan_id']}.", seat_holder=seat["session_id"], seat_plan_id=seat["plan_id"])


def seat(deps: Deps, project_id: str, plan_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Take the seat, give it to one named session (``merge_clerk``), or give it up (``release``)."""
    provider = _claimed_caller(deps, body)
    repo, entry, _ = _entry(deps, body.get("repo"))
    clerk = body.get("merge_clerk")
    release = body.get("release", False)
    if not isinstance(release, bool) or (release and clerk is not None):
        raise _bad("release must be true or false, and is not sent together with merge_clerk")
    if clerk is not None and not (isinstance(clerk, str) and _dw.SESSION_RE.match(clerk)):
        raise _bad("merge_clerk must be the ENC-SES id of one registered session")
    enabled = _code_repos.trains_enabled(entry)
    base = base_of(deps, repo, entry)
    pk = yard_key(repo, base)
    _, yard = _read(deps, pk)
    if not enabled and not (yard or {}).get("current_train_id"):
        raise _not_enabled(repo)  # with the mark off a seat is only for finishing the train that is in flight
    _lease(deps, repo, provider)
    held = (yard or {}).get("seat") or {}
    holds_plan = _plan_holder(deps, project_id, plan_id) == provider

    if release:
        def drop_seat(y: Dict[str, Any]) -> None:
            s = y["seat"]
            if not s or not (s["session_id"] == provider or (holds_plan and s["plan_id"] == plan_id)):
                raise not_conductor(repo, s, seat_is_free(deps, s))
            y["seat"] = None

        _update(deps, pk, drop_seat, lambda: new_yard(repo, base))
        return 200, {"success": True, "verb": "train_seat", "repo": repo, "base": base, "seat": None}

    if not holds_plan and not (held.get("session_id") == provider and held.get("plan_id") == plan_id and clerk is None):
        raise refuse("PLAN_CHECKOUT_REQUIRED", f"Session {provider} does not hold the checkout of plan {plan_id}.", plan_id=plan_id)
    if clerk is not None and clerk != provider:
        try:
            ended = deps.session_ended(clerk)
        except Exception as exc:  # noqa: BLE001
            raise refuse("TRAIN_STATE_UNAVAILABLE", "The named session could not be read.", error_type=type(exc).__name__)
        if ended:
            raise refuse("SESSION_NOT_LIVE", f"Session {clerk} cannot be merge clerk ({ended}).")

    def take(y: Dict[str, Any]) -> Dict[str, Any]:
        now, s = deps.now(), y["seat"]
        free = seat_is_free(deps, s)
        same_plan = bool(s) and s["plan_id"] == plan_id and s["plan_project_id"] == project_id
        if not free and not (same_plan and (holds_plan or s["session_id"] == provider)):
            raise not_conductor(repo, s, "")
        if not holds_plan and free:  # a clerk keeps a live seat; an expired one comes from the plan's holder again
            raise refuse("PLAN_CHECKOUT_REQUIRED", f"The seat this session was given is over ({free}).", plan_id=plan_id)
        session = clerk or provider
        kept = same_plan and not free and s["session_id"] == session
        y["seat"] = {
            "session_id": session, "plan_id": plan_id, "plan_project_id": project_id,
            "plan_holder": provider if holds_plan else s["plan_holder"],
            "taken_at": s["taken_at"] if kept else stamp(now), "last_call": int(now), "last_call_at": stamp(now),
        }
        return {"before": None if kept else (s or {}).get("session_id"), "freed": free if s and free else None, "kept": kept}

    if clerk is not None and clerk != provider:
        # the naming is on the plan's record, with both ids, before the seat is given; a seat that is taken is refused first
        if held:
            free = seat_is_free(deps, held)
            if not free and held["plan_id"] != plan_id:
                raise not_conductor(repo, held, "")
        line = f"[INFO] [TRAIN-SEAT] session {provider}, which holds {plan_id}, names session {clerk} as merge clerk for the trains of {repo} into {base}. The seat gives no right to merge without io's word."
        try:
            status, _ = deps.log_plan(project_id, plan_id, line, provider, body.get("governance_hash"))
        except Exception:  # noqa: BLE001
            status = 0
        if status not in (200, 201):
            raise _dw.DeskWriteError(503, "AUDIT_WRITE_FAILED", f"the naming of a merge clerk could not be written on {plan_id}; the seat was not given")
    yard, how = _update(deps, pk, take, lambda: new_yard(repo, base))
    logger.info("[TRAIN] seat repo=%s base=%s session=%s plan=%s kept=%s", repo, base, yard["seat"]["session_id"], plan_id, how["kept"])
    out = {"success": True, "verb": "train_seat", "repo": repo, "base": base, "seat": _seat_view(yard["seat"]), "current_train_id": yard["current_train_id"], "waiting": len(yard["queue"])}
    if how["before"]:
        out["taken_from"] = how["before"]
        out["taken_because"] = how["freed"] or "the plan's holder gave it"
    if yard["current_train_id"]:
        out["next_step"] = f"Train {yard['current_train_id']} is in flight: read github.train.status and carry on from its next step."
    return 200, out


def _seat_view(s: Mapping[str, Any]) -> Dict[str, Any]:
    view = {k: s[k] for k in ("session_id", "plan_id", "plan_project_id", "plan_holder", "taken_at", "last_call_at")}
    view["expires_at"] = stamp(float(s["last_call"]) + SEAT_IDLE_SECONDS)
    return view


@dataclass
class Conductor:
    provider: str
    plan_id: str
    repo: str
    entry: Dict[str, Any]
    base: str
    yard_pk: str


def conductor(deps: Deps, project_id: str, plan_id: str, body: Mapping[str, Any], *, winding_down: bool = False) -> Conductor:
    """The caller checks of every conductor verb: a claimed session that holds the seat for this plan. Each call keeps the
    seat. ``winding_down``: the verb also works with trains switched off, for a train that is in flight."""
    provider = _claimed_caller(deps, body)
    repo, entry, _ = _entry(deps, body.get("repo"))
    enabled = _code_repos.trains_enabled(entry)
    base = base_of(deps, repo, entry)
    pk = yard_key(repo, base)
    _, yard = _read(deps, pk)
    if not enabled and not (winding_down and (yard or {}).get("current_train_id")):
        raise _not_enabled(repo)
    _lease(deps, repo, provider)

    def keep(y: Dict[str, Any]) -> None:
        s = y["seat"]
        free = seat_is_free(deps, s)
        if free or s["session_id"] != provider or s["plan_id"] != plan_id or s["plan_project_id"] != project_id:
            raise not_conductor(repo, s, free)
        s["last_call"], s["last_call_at"] = int(deps.now()), stamp(deps.now())

    _update(deps, pk, keep, lambda: new_yard(repo, base))
    return Conductor(provider, plan_id, repo, entry, base, pk)


# ---------------------------------------------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------------------------------------------


def status(deps: Deps, query: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """The seat, the queue and the train of one repository, whole. A read: it changes nothing and calls no builder."""
    repo, entry, _ = _entry(deps, query.get("repo"))
    enabled = _code_repos.trains_enabled(entry)
    show_paths = entry.get("read_class") == "readable"
    base = base_of(deps, repo, entry)
    _, yard = _read(deps, yard_key(repo, base))
    if not enabled and not yard:
        raise _not_enabled(repo)
    yard = yard or new_yard(repo, base)

    def lane_view(lane: Mapping[str, Any]) -> Dict[str, Any]:
        paths = lane.get("paths") or []
        view = {k: v for k, v in lane.items() if k not in ("commits", "logged", "paths")}
        return {**view, "changed_paths": len(paths), **({"paths": paths[:MAX_SHOWN_PATHS]} if show_paths else {})}

    queue = []
    for place in yard["queue"]:
        _, item = _read(deps, task_key(place["task_id"]))
        if item and item.get("state") == QUEUED and item.get("cci") == place["cci"]:
            waited = int(max(0, deps.now() - (_dw._epoch(place["boarded_at"]) or 0)))
            queue.append({**lane_view(item), "waited_seconds": waited})
    train_id = str(query.get("train_id") or "").strip() or yard["current_train_id"] or yard["last_train_id"]
    train = None
    if train_id:
        _, train = _read(deps, train_key(train_id))
        if (not train or train.get("repo") != repo) and query.get("train_id"):
            raise refuse("TRAIN_NOT_FOUND", f"{repo} has no train {train_id} on record.")
    free = seat_is_free(deps, yard["seat"])
    return 200, {
        "success": True, "verb": "train_status", "repo": repo, "base": base, "trains_enabled": enabled,
        "seat": {**_seat_view(yard["seat"]), "live": not free, **({"free_because": free} if free else {})} if yard["seat"] else None,
        "queue": queue, "current_train_id": yard["current_train_id"], "train": train,
        "rules": {"min_lanes": MIN_LANES, "max_lanes": MAX_LANES, "max_wait_seconds": MAX_WAIT_SECONDS, "seat_idle_seconds": SEAT_IDLE_SECONDS},
    }


# ---------------------------------------------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------------------------------------------

#: On the task route, by the task's builder; on the plan route, by the conductor.
TASK_VERBS: Dict[str, Callable[..., Tuple[int, Dict[str, Any]]]] = {"train_board": board, "train_leave": leave}
PLAN_VERBS: Dict[str, Callable[..., Tuple[int, Dict[str, Any]]]] = {"train_seat": seat}


def _guard(verb: str, deps: Deps, call: Callable[[], Tuple[int, Dict[str, Any]]]) -> Tuple[int, Dict[str, Any]]:
    """Every refusal as (status, {success: False, code, message, ...}); nothing escapes as a bare 500."""
    try:
        if not deps.desk.lease_repos or not str(deps.desk.lease_api_base or "").strip():
            raise _dw.DeskWriteError(503, "DESK_NOT_CONFIGURED", "the desk write verbs are not configured on this plane; nothing was done")
        return call()
    except _dw.DeskWriteError as exc:
        return exc.status, {"success": False, "verb": verb, "code": exc.code, "message": exc.message, **{k: v for k, v in exc.details.items() if v is not None}}
    except Exception as exc:  # noqa: BLE001
        logger.exception("[ERROR] train verb %s stopped on an unexpected %s", verb, type(exc).__name__)
        return 500, {
            "success": False, "verb": verb, "code": "DESK_INTERNAL", "error_type": type(exc).__name__,
            "message": "the verb stopped on an unexpected error; read github.train.status before sending it again",
        }


def run(verb: str, deps: Deps, project_id: str, record_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    fn = TASK_VERBS.get(verb) or PLAN_VERBS[verb]
    return _guard(verb, deps, lambda: fn(deps, project_id, record_id, body or {}))


def run_status(deps: Deps, query: Optional[Mapping[str, Any]]) -> Tuple[int, Dict[str, Any]]:
    return _guard("train_status", deps, lambda: status(deps, query or {}))
