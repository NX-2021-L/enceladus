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

#: A red train is rebuilt this often, then it is over and its lanes ride singly (BRD 3.4 rule 5).
MAX_REBUILDS = 3
#: A call stops starting steps after this long and says ``in_progress``; the same call goes on from there (30 s limit).
CALL_SECONDS = 20.0
#: How long a call that died without a word keeps the next one off the train.
WORKING_SECONDS = 35
#: The checks of one task at merged-main can take 15 s, so after this long a call starts no further task.
ADVANCE_SECONDS = 12.0
MAX_CLOSED_PULL_PAGES = 3
MAX_BRANCH_TRIES = 20
MOVE_BACK_TRIES = 3

READ_PERMISSIONS: Mapping[str, str] = {"contents": "read", "pull_requests": "read"}
WORKFLOW_DIR = ".github/workflows/"
BRANCH_PREFIX = "train/"
CONTENTS_WRITE: Mapping[str, str] = {"contents": "write"}
RECORD_RE = re.compile(r"\b[A-Z]{2,5}-TSK-[0-9A-Z]{3}(?:-[0-9A-Z]{2})?\b")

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
    "TRAIN_IN_FLIGHT": (409, CONDUCTOR, "Merge that train, or end it with github.train.drop (abandon), before another one departs."),
    "TRAIN_NOT_READY": (409, CONDUCTOR, "Send the call again once a third lane is there or the oldest has waited 20 minutes; an urgent task leaves at once."),
    "NO_TRAIN": (409, CONDUCTOR, "Read github.train.status; github.train.depart starts a train."),
    "LANE_NOT_FOUND": (404, CONDUCTOR, "Read github.train.status and name lanes that are on the train or in the queue."),
    "SAME_TRAIN_RETRY": (409, CONDUCTOR, "Drop a lane or bisect. If the failure came from outside the lanes, name it with outside_cause; that allows one re-run."),
    "TRAIN_NOT_RED": (409, CONDUCTOR, "Wait for the checks to finish, or name the lanes to drop and why."),
    "TRAIN_BRANCH_CHANGED": (409, CONDUCTOR, "Somebody pushed to the train's branch. End the train with github.train.drop (abandon) and depart again."),
    "COMMIT_NOT_IN_HEAD": (409, CONDUCTOR, "Drop the named lane with github.train.drop; the train is then built again without it."),
    "UNRECORDED_MERGE_ON_BASE": (409, IO, "Show io the named merges. When io says to go on, send the same call with accept_merges naming them and io_word true."),
    "TRAIN_BASE_MOVED": (409, CONDUCTOR, "Build the train again on the new base with github.train.drop (rebuild), wait for the checks, and ask io again with the new head."),
    "TRAIN_BODY_MISMATCH": (409, CONDUCTOR, "Somebody edited the train's pull request. Build it again with github.train.drop: name a lane, or abandon and depart again."),
    "IO_WORD_REQUIRED": (403, IO, "Show io the tasks and the check result. When io says to merge this pull request, send io_word true with pr_number and the head_sha you showed."),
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
    #: The server's own actor on a task of a train (BRD 3.3.3, ruling A-4): (train, lane, target status, evidence) ->
    #: (status, body). Only pr, merged-main, and committed again for a lane that is dropped.
    move: Optional[Callable[[Mapping[str, Any], Mapping[str, Any], str, Mapping[str, Any]], Tuple[int, Any]]] = None
    #: The same actor's worklog line: (train, lane, text) -> (status, body).
    note: Optional[Callable[[Mapping[str, Any], Mapping[str, Any], str], Tuple[int, Any]]] = None
    #: scope_gate.train_head_refusal: the scope check's refusal of a whole train before it merges, or None (ENC-TSK-V51).
    scope_head: Optional[Callable[[Mapping[str, Any]], Optional[Dict[str, Any]]]] = None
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
    """The train a task item says it rides on, while that train is not over and has not let the task go. The item of a task the
    server could not move back keeps naming the train; its builder moves the task, so it must not count as riding."""
    if not item or item.get("state") != RIDING:
        return None
    _, train = _read(deps, train_key(str(item.get("train_id"))))
    if not train or train.get("state") in FINISHED_STATES:
        return None
    mine = [lane for lane in train.get("lanes") or [] if lane["task_id"] == item.get("task_id")]
    return None if mine and mine[0]["result"] not in ("waiting", "merged") else train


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


def train_context(deps: Deps, task_id: str, repo: str, *, head: str = "", pr_number: int = 0) -> Optional[Dict[str, Any]]:
    """The train that carries this task at this head or in this pull request, for the scope check: its base, its head and the
    commit of each lane (ENC-TSK-V51, BRD 3.5.3). None for every other head and pull request. A pull request counts only once
    the record holds its merge, which the desk writes for a merge at the head it built and for no other: what somebody pushed on
    top and merged in the browser is judged as a whole, for every task."""
    _, item = _read(deps, task_key(task_id))
    train_id = (item or {}).get("train_id") or (item or {}).get("last_train_id")
    train = _read(deps, train_key(str(train_id)))[1] if train_id else None
    if not train or train["repo"].lower() != repo.lower() or not train.get("head_sha"):
        return None
    if (head and head.lower() != train["head_sha"]) or (pr_number and pr_number != train["pr_number"]) or not (head or pr_number):
        return None
    if pr_number and not (train.get("merge") or {}).get("merge_sha"):
        return None
    return scope_view(train) if any(lane["task_id"] == task_id for lane in in_train(train)) else None


def owns_branch(deps: Deps, repo: str, branch: str) -> bool:
    """Whether a branch named like a train's is one: the desk gave out its number for that repository and base."""
    base, _, number = branch[len(BRANCH_PREFIX):].rpartition("-")
    _, yard = _read(deps, yard_key(repo, base))
    return bool(yard) and int(number) <= int(yard["last_number"])


def scope_view(train: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "train_id": train["train_id"], "repo": train["repo"], "base_sha": train["base_sha"], "head_sha": train["head_sha"],
        "lanes": [{k: lane[k] for k in ("task_id", "project_id", "commit_sha")} for lane in in_train(train)],
    }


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
    project_id: str = ""
    governance_hash: Optional[str] = None


def conductor(deps: Deps, project_id: str, plan_id: str, body: Mapping[str, Any], *, winding_down: bool = False,
              finishing: bool = False, dry_run: bool = False) -> Conductor:
    """The caller checks of every conductor verb: a claimed session that holds the seat for this plan. Each call keeps the
    seat, except a ``dry_run``, which writes nothing. ``winding_down``: the verb also works with trains switched off, for a
    train that is in flight. ``finishing``: also for the last one, whose merge may have left a task behind."""
    provider = _claimed_caller(deps, body)
    repo, entry, _ = _entry(deps, body.get("repo"))
    enabled = _code_repos.trains_enabled(entry)
    base = base_of(deps, repo, entry)
    pk = yard_key(repo, base)
    _, yard = _read(deps, pk)
    if not enabled and not (winding_down and ((yard or {}).get("current_train_id") or (finishing and (yard or {}).get("last_train_id")))):
        raise _not_enabled(repo)
    _lease(deps, repo, provider)
    writes = not dry_run
    yard = yard or new_yard(repo, base)

    def keep(y: Dict[str, Any]) -> None:
        s = y["seat"]
        free = seat_is_free(deps, s)
        if free or s["session_id"] != provider or s["plan_id"] != plan_id or s["plan_project_id"] != project_id:
            raise not_conductor(repo, s, free)
        s["last_call"], s["last_call_at"] = int(deps.now()), stamp(deps.now())

    if writes:
        _update(deps, pk, keep, lambda: new_yard(repo, base))
    else:
        keep(yard)
    return Conductor(provider, plan_id, repo, entry, base, pk, project_id, body.get("governance_hash"))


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
        "train_is": _say_state(train) if train else None,
        "rules": {"min_lanes": MIN_LANES, "max_lanes": MAX_LANES, "max_wait_seconds": MAX_WAIT_SECONDS, "seat_idle_seconds": SEAT_IDLE_SECONDS},
    }


# ---------------------------------------------------------------------------------------------------------------
# Departure: which lanes (BRD 3.2.2)
# ---------------------------------------------------------------------------------------------------------------


def _waiting(deps: Deps, yard: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The lanes of the queue in riding order: urgent first, then boarding time."""
    lanes = []
    for place in yard["queue"]:
        _, item = _read(deps, task_key(place["task_id"]))
        if item and item.get("state") == QUEUED and item.get("cci") == place["cci"]:
            lanes.append(item)
    return sorted(lanes, key=lambda i: (not i["urgent"], i["boarded_at"], i["task_id"]))


def _needs(lane: Mapping[str, Any], others: List[Dict[str, Any]]) -> List[str]:
    """The other lanes whose validated commit this lane's own commit already contains."""
    inside = set(lane["commits"])

    def before(o: Mapping[str, Any]) -> bool:  # two tasks may name one commit; the one that boarded first counts as the older
        return o["commit_sha"] != lane["commit_sha"] or (o["boarded_at"], o["task_id"]) < (lane["boarded_at"], lane["task_id"])

    return [o["task_id"] for o in others if o["task_id"] != lane["task_id"] and o["commit_sha"] in inside and before(o)]


def _linked(lane: Mapping[str, Any], needs: Mapping[str, List[str]], *, older_only: bool = False) -> List[str]:
    """The lane and every lane tied to it by ancestry: in either direction, or only those it is built on."""
    seen, todo = [], [lane["task_id"]]
    while todo:
        task_id = todo.pop()
        if task_id not in seen:
            seen.append(task_id)
            todo.extend(needs[task_id])
            if not older_only:
                todo.extend(t for t, n in needs.items() if task_id in n)
    return seen


def _build(lead: Dict[str, Any], lanes: List[Dict[str, Any]], needs: Mapping[str, List[str]], together: Mapping[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """(the train that ``lead`` leads, the others with a reason each, why it leaves at once). An empty train: it cannot lead."""
    by_id = {lane["task_id"]: lane for lane in lanes}
    group = lead.get("suspect") or None
    room = MAX_LANES
    if group:
        room = (sum(1 for lane in lanes if lane.get("suspect") == group) + 1) // 2
    chosen: List[Dict[str, Any]] = []

    def why_not(ids: List[str]) -> str:
        """Why these lanes, tied together by ancestry, cannot join the train as it stands; "" when they can."""
        new = [by_id[i] for i in ids]
        for one in new:
            if one["deploy_target"] != lead["deploy_target"]:
                return f"another deploy target ({one['deploy_target']})"
            if (one.get("suspect") or None) != group:
                return "it is under suspicion after a red train, and such lanes ride in halves" if one.get("suspect") else "this train tests lanes that are under suspicion"
            if one["rides_alone"] and chosen:
                return "its tests could not be run before boarding, so it rides alone"
            for other in chosen:
                same = set(one["paths"]) & set(other["paths"])
                if same and not {one["task_id"], other["task_id"]} <= set(together.get("task_ids") or []):
                    return f"it changes {len(same)} file(s) that {other['task_id']} changes too"
        if len(chosen) + len(new) > room:
            return "the train is full" if len(new) == 1 else f"{', '.join(ids)} are built on each other and ride together or not at all, and there is no room for all of them"
        return ""

    def add(ids: List[str]) -> None:
        chosen.extend(sorted((by_id[i] for i in ids), key=lambda i: (len(needs[i["task_id"]]), i["boarded_at"], i["task_id"])))

    ids = _linked(lead, needs)
    if why_not(ids):  # not all that is tied to it can ride: then what it is built on, which it cannot leave without
        ids = _linked(lead, needs, older_only=True)
        if why_not(ids):
            return [], [], ""
    add(ids)
    at_once = "an urgent task leaves alone" if lead["urgent"] else f"{lead['task_id']} rides alone" if any(c["rides_alone"] for c in chosen) else ""
    left = []
    for lane in lanes:
        if any(c["task_id"] == lane["task_id"] for c in chosen):
            continue
        ids = _linked(lane, needs)
        reason = at_once or ("it is tied by ancestry to a lane of this train that has no room for it" if any(c["task_id"] in ids for c in chosen) else why_not(ids))
        if reason:
            left.append({"task_id": lane["task_id"], "reason": reason})
        else:
            add(ids)
    aboard = {c["task_id"] for c in chosen}
    if group and not at_once:
        at_once = "lanes under suspicion are tested as soon as the track is free"
    return chosen, [entry for entry in left if entry["task_id"] not in aboard], at_once


def select(lanes: List[Dict[str, Any]], now: float, together: Mapping[str, Any]) -> Dict[str, Any]:
    """{chosen, left_behind, ready, why}: the lanes of the next train and a reason for every lane that stays. Pure."""
    needs = {lane["task_id"]: _needs(lane, lanes) for lane in lanes}
    chosen, left, at_once = [], [], ""
    for lead in lanes:
        chosen, left, at_once = _build(lead, lanes, needs, together)
        if chosen:
            break
    if not chosen:
        return {"chosen": [], "left_behind": [{"task_id": lane["task_id"], "reason": "it is tied to lanes it cannot ride with"} for lane in lanes], "ready": False, "why": "no waiting lane can ride" if lanes else "nobody waits"}
    waited = int(now - min(_dw._epoch(lane["boarded_at"]) or now for lane in lanes))
    if at_once:
        ready, why = True, at_once
    elif len(chosen) >= MIN_LANES:
        ready, why = True, f"{len(chosen)} lanes are ready"
    elif waited >= MAX_WAIT_SECONDS:
        ready, why = True, f"the oldest lane has waited {waited // 60} minutes"
    else:
        ready, why = False, f"{len(chosen)} lane(s) can ride and the oldest has waited {waited // 60} of {MAX_WAIT_SECONDS // 60} minutes"
    return {"chosen": chosen, "left_behind": left, "ready": ready, "why": why}


# ---------------------------------------------------------------------------------------------------------------
# Merges made outside the desk (ruling A-7)
# ---------------------------------------------------------------------------------------------------------------


class OutOfTime(Exception):
    """The call has used its time; what it did is saved."""


def _read_gh(deps: Deps, path: str, what: str) -> Any:
    return _dw._expect_ok(*deps.desk.gh("GET", path, dict(READ_PERMISSIONS), None), what)


def branch_tip(deps: Deps, repo: str, branch: str) -> Optional[str]:
    status, data = deps.desk.gh("GET", f"/repos/{repo}/git/ref/heads/{branch}", dict(READ_PERMISSIONS), None)
    if status == 404:
        return None
    found = _dw._expect_ok(status, data, f"branch {branch}")
    # GitHub answers a list of refs that begin with the name when none has it exactly
    if not isinstance(found, Mapping) or found.get("ref") not in (None, f"refs/heads/{branch}"):
        return None
    return str((found.get("object") or {}).get("sha") or "").lower() or None


def _base_tip(deps: Deps, c: "Conductor") -> str:
    tip = branch_tip(deps, c.repo, c.base)
    if not tip or not _dw.SHA_RE.match(tip):
        raise _dw.DeskWriteError(409, "BASE_UNRESOLVED", f"{c.repo} has no branch {c.base}; nothing was done")
    return tip


def _first_parents(deps: Deps, repo: str, since: str, tip: str) -> Tuple[List[str], bool]:
    """(the commits the base branch itself gained after ``since``, newest first; whether its history was rewritten)."""
    parents: Dict[str, str] = {}
    page = 1
    while True:
        body = _read_gh(deps, f"/repos/{repo}/compare/{since}...{tip}?per_page={COMMITS_PAGE}&page={page}", "what the base branch gained") or {}
        batch = body.get("commits") or []
        parents.update({str(k.get("sha")): str(((k.get("parents") or [{}])[0] or {}).get("sha") or "") for k in batch})
        if len(parents) >= int(body.get("ahead_by") or 0) or not batch:
            break
        page += 1
    line, at = [], tip
    while at in parents:
        line.append(at)
        at = parents[at]
    return line, bool(body.get("behind_by"))


def _word_is_recorded(deps: Deps, c: "Conductor", owner_project: str, pull: Mapping[str, Any]) -> bool:
    """Does a task of this pull request carry the desk's line of a merge on io's word for it?"""
    phrase = f"{c.repo}#{pull.get('number')} on io's word".lower()
    text = str(pull.get("body") or "")
    where: List[Tuple[str, str]] = []
    for cci in dict.fromkeys(_dw.CCI_RE.findall(text)):
        record = deps.desk.lookup_cci(cci) if deps.desk.lookup_cci else None
        if record:
            where.append((str(record.get("project_id") or ""), str(record.get("task_id") or "")))
    named = RECORD_RE.findall(" ".join([str(pull.get("title") or ""), str((pull.get("head") or {}).get("ref") or "").upper(), text]))
    for task_id in dict.fromkeys(named):
        where.extend((project, task_id) for project in dict.fromkeys([owner_project, c.project_id]) if project)
    for project, task_id in list(dict.fromkeys(where))[:12]:
        status, task = deps.desk.get_task(project, task_id)
        if status == 200 and any(phrase in str(h.get("description") or "").lower() for h in (task or {}).get("history") or [] if isinstance(h, Mapping)):
            return True
        if status not in (200, 400, 404):
            raise _dw.DeskWriteError(502, "UPSTREAM_TRACKER", f"the tracker answered {status} for task {task_id}; nothing was done")
    return False


def unrecorded_merges(deps: Deps, c: "Conductor", since: str, tip: str, known: Dict[str, bool], out_of_time: Callable[[], bool]) -> List[Dict[str, Any]]:
    """Every merge the base branch got after ``since`` that no task records as made on io's word. ``known`` keeps what was
    settled already, by commit, so an interrupted check goes on where it stopped."""
    if since == tip:
        return []
    line, rewritten = _first_parents(deps, c.repo, since, tip)
    found: List[Dict[str, Any]] = [{"commit_sha": tip, "what": f"the history of {c.base} was rewritten"}] if rewritten else []
    todo = [sha for sha in line if not known.get(sha)]
    if not todo:
        return found
    pulls: Dict[str, Mapping[str, Any]] = {}
    for page in range(1, MAX_CLOSED_PULL_PAGES + 1):
        batch = _read_gh(deps, f"/repos/{c.repo}/pulls?state=closed&base={c.base}&sort=updated&direction=desc&per_page=100&page={page}", "the merged pull requests") or []
        pulls.update({str(p.get("merge_commit_sha")): p for p in batch if isinstance(p, Mapping) and p.get("merged_at")})
        if len(batch) < 100 or all(sha in pulls for sha in todo):
            break
    owner_project = str((_code_repos.lookup(deps.desk.load_registry(), c.repo) or {}).get("project_id") or "")
    for sha in todo:
        if out_of_time():
            raise OutOfTime()
        pull = pulls.get(sha)
        if pull is None:
            of_commit = _read_gh(deps, f"/repos/{c.repo}/commits/{sha}/pulls", f"the pull request of {sha[:12]}") or []
            pull = next((p for p in of_commit if p.get("merged_at") and str((p.get("base") or {}).get("ref") or "") == c.base), None)
        if pull is None:
            found.append({"commit_sha": sha, "what": "a push without a pull request"})
        elif _word_is_recorded(deps, c, owner_project, pull):
            known[sha] = True
        else:
            found.append({"commit_sha": sha, "pr_number": pull.get("number"), "what": f"pull request #{pull.get('number')} was merged without a recorded word"})
    return found


def _accepted(body: Mapping[str, Any]) -> List[str]:
    """The merges io has seen and accepted: commit ids, sent together with io_word true."""
    given = body.get("accept_merges")
    if given is None:
        return []
    if body.get("io_word") is not True or not isinstance(given, list) or not all(isinstance(g, str) and _dw.SHA_RE.match(g.strip().lower()) for g in given):
        raise _bad("accept_merges is a list of the 40-hex commits of the refusal, sent together with io_word true")
    return [g.strip().lower() for g in given]


def check_base(deps: Deps, c: "Conductor", since: Optional[str], tip: str, body: Mapping[str, Any], out_of_time: Callable[[], bool], *, dry_run: bool = False) -> None:
    """Refuse with UNRECORDED_MERGE_ON_BASE, or return. What was settled is kept on the yard."""
    if not since:
        return  # the first train: from here on the base is watched
    accepted = _accepted(body)
    _, yard = _read(deps, c.yard_pk)
    known: Dict[str, bool] = dict((yard or {}).get("settled_merges") or {})

    def keep() -> None:
        if not dry_run:
            _update(deps, c.yard_pk, lambda y: y.__setitem__("settled_merges", known), lambda: new_yard(c.repo, c.base))

    try:
        found = unrecorded_merges(deps, c, since, tip, known, out_of_time)
    except OutOfTime:
        keep()
        raise
    open_ones = [f for f in found if f["commit_sha"] not in accepted]
    if open_ones:
        keep()
        first = open_ones[0]
        raise refuse(
            "UNRECORDED_MERGE_ON_BASE", f"{c.base} of {c.repo} changed outside the desk since the last train: " + "; ".join(f"{f['what']} ({f['commit_sha'][:12]})" for f in open_ones[:10]) + ".",
            pr_number=first.get("pr_number"), merges=open_ones[:20])
    if found and not dry_run:
        line = (
            f"[INFO] [TRAIN-MERGES-ACCEPTED] session {c.provider} states io's word (not verified by the desk) for merges on {c.base} of {c.repo} that no task records: "
            + "; ".join(f"{f['what']} ({f['commit_sha']})" for f in found) + ".")
        _log_plan_or_refuse(deps, c, line, "the accepted merges")
        known.update({f["commit_sha"]: True for f in found})
        keep()


def _log_plan_or_refuse(deps: Deps, c: "Conductor", line: str, what: str) -> None:
    try:
        status, _ = deps.log_plan(c.project_id, c.plan_id, line, c.provider, c.governance_hash)
    except Exception:  # noqa: BLE001
        status = 0
    if status not in (200, 201):
        raise _dw.DeskWriteError(503, "AUDIT_WRITE_FAILED", f"the line about {what} could not be written on {c.plan_id}; nothing was done")


# ---------------------------------------------------------------------------------------------------------------
# A train in motion: one saved step after another (BRD 3.2.3, 3.2.4)
# ---------------------------------------------------------------------------------------------------------------

#: step -> what it says as the next step of a train
STEP_TEXT = {
    "take_lanes": "take the chosen lanes out of the queue",
    "branch": "create the train's branch",
    "merge_lanes": "merge the next lane into the train's branch",
    "verify": "check that every lane's commit is in the train",
    "open_pr": "open the train's pull request",
    "move_tasks": "move the tasks to pr",
    "close_pr": "close the train's pull request",
    "return_lanes": "return the lanes that do not ride again",
    "advance_tasks": "move the tasks to merged-main",
    "succeed": "build the train again with the lanes that stay",
    "over": "end the train",
}


def in_train(train: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [lane for lane in train["lanes"] if lane.get("result") == "merged"]


class Ride:
    """One call's work on one train record. Every ``save`` is a write on the revision this call read."""

    def __init__(self, deps: Deps, c: Conductor, train_id: str, started: float, body: Mapping[str, Any]):
        self.deps, self.c, self.started, self.body = deps, c, started, body
        self.pk = train_key(train_id)
        self.rev, doc = _read(deps, self.pk)
        if not doc:
            raise refuse("TRAIN_NOT_FOUND", f"The record of train {train_id} is missing.")
        self.doc: Dict[str, Any] = doc
        self.tip_checked = False

    def out_of_time(self) -> bool:
        return self.deps.clock() - self.started >= CALL_SECONDS

    def save(self) -> None:
        try:
            self.rev = self.deps.store.put(self.pk, self.doc, self.rev, expires=self.doc["state"] in FINISHED_STATES)
        except RevisionConflict:
            raise refuse("TRAIN_IN_FLIGHT", f"Another call is working on train {self.doc['train_id']}.", train_id=self.doc["train_id"], next_step="Read github.train.status, then send the call again.")
        except Exception as exc:  # noqa: BLE001
            raise refuse("TRAIN_STATE_UNAVAILABLE", "The train record could not be written.", error_type=type(exc).__name__)

    def claim(self) -> None:
        now = self.deps.now()
        if self.doc.get("working_until", 0) > now:
            wait = int(self.doc["working_until"] - now) + 1
            raise refuse("TRAIN_IN_FLIGHT", f"Another call is working on train {self.doc['train_id']}.", train_id=self.doc["train_id"], retry_after_seconds=wait, next_step=f"Send the call again in {wait} seconds.")
        self.doc["working_until"] = int(now) + WORKING_SECONDS
        self.doc["conductor_session"], self.doc["plan_id"] = self.c.provider, self.c.plan_id
        self.save()

    def release(self) -> None:
        self.doc["working_until"] = 0
        try:
            self.save()
        except _dw.DeskWriteError:
            logger.warning("[TRAIN] %s: the end of a call was not saved; the next call waits up to %s s", self.doc["train_id"], WORKING_SECONDS)

    def go(self, step: Optional[str]) -> None:
        self.doc["step"] = step
        self.save()

    def gh(self, method: str, path: str, perms: Mapping[str, str], body: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
        return self.deps.desk.gh(method, f"/repos/{self.doc['repo']}{path}", dict(perms), body)

    def note(self, lane: Dict[str, Any], tag: str, text: str) -> None:
        """One worklog line by the server's own actor. A line that cannot be written is kept and tried again; it stops nothing."""
        line = f"[INFO] [{tag}] {text} Train {self.doc['train_id']}, conductor {self.c.provider} for {self.c.plan_id}."
        try:
            ok = bool(self.deps.note) and self.deps.note(self.doc, lane, line)[0] in (200, 201)
        except Exception as exc:  # noqa: BLE001
            logger.warning("[TRAIN] line %s not written on %s: %s", tag, lane["task_id"], type(exc).__name__)
            ok = False
        if not ok:
            self.doc["unwritten_lines"] = (self.doc.get("unwritten_lines") or [])[-19:] + [{"task_id": lane["task_id"], "line": line}]

    def move(self, lane: Dict[str, Any], target: str, evidence: Mapping[str, Any]) -> str:
        """Move one task with the server's own actor; "" when it moved, else why not."""
        try:
            status, body = self.deps.move(self.doc, lane, target, evidence) if self.deps.move else (501, {"error": "the server's own actor is not live here"})
        except _dw.DeskWriteError as exc:
            status, body = exc.status, {"code": exc.code, "error": exc.message}
        except Exception as exc:  # noqa: BLE001
            status, body = 503, {"error": type(exc).__name__}
        if status in (200, 201):
            lane["task_status"] = target
            lane.pop("not_moved", None)
            lane["checked"] = str((body or {}).get("checked") or "")[:1500] if isinstance(body, Mapping) else ""
            return ""
        body = body if isinstance(body, Mapping) else {}
        envelope = body.get("error_envelope") if isinstance(body.get("error_envelope"), Mapping) else {}
        why = f"{envelope.get('code') or body.get('code') or status}: {str(body.get('error') or body.get('message') or '')[:300]}"
        lane["not_moved"] = {"target": target, "why": why}
        return why


def _give_back(ride: Ride, lane: Dict[str, Any], reason: str) -> bool:
    """Take a task at pr back to committed. True when it is off the train for good, so its item can be freed: the tracker takes
    a task back only while the item names this train. A failure stops the call, and the same call tries again; after
    MOVE_BACK_TRIES the train goes on without it and the builder moves the task."""
    doc = ride.doc

    def ours(item: Dict[str, Any]) -> None:  # a rebuild that stopped before it took this lane: the item names the train before
        if item.get("state") == RIDING and item.get("train_id") == doc["previous_train_id"]:
            item["train_id"] = doc["train_id"]

    _update(ride.deps, task_key(lane["task_id"]), ours, lambda: {"state": NONE, "task_id": lane["task_id"]})
    if not ride.move(lane, "committed", {"revert_reason": reason}):
        return True
    lane["back_tries"] = lane.get("back_tries", 0) + 1
    ride.save()
    if lane["back_tries"] < MOVE_BACK_TRIES:
        raise _dw.DeskWriteError(503, "UPSTREAM_TRACKER", f"{lane['task_id']} could not be moved back to committed ({lane['not_moved']['why']}). Send the same call again", task_id=lane["task_id"], owner=CONDUCTOR)
    return False


def _by_hand(lane: Mapping[str, Any]) -> str:
    return (
        f"The task is still at pr: the server could not move it back ({lane['not_moved']['why']}). Next: its builder moves it to committed "
        "with checkout.advance, with the same commit_sha and a revert_reason, and boards it again with the new commit-complete id.")


def _off(ride: Ride, lane: Dict[str, Any], result: str, reason: str, advice: str) -> None:
    """Leave one lane off while the train is put together, and give the task back to its builder."""
    # The lane stays "waiting" until its task is back: a call that stops here finds it again.
    free = lane.get("task_status") != "pr" or _give_back(ride, lane, f"left off train {ride.doc['train_id']}: {reason}")  # at pr: from the train before
    ride.note(lane, "TRAIN-LEFT-OFF", f"{lane['task_id']} was left off: {reason}. {advice if free else _by_hand(lane)}")
    lane["result"], lane["reason"] = result, reason
    ride.save()
    if free:
        _free_item(ride, lane)


def _free_item(ride: Ride, lane: Mapping[str, Any]) -> None:
    mine = (ride.doc["train_id"], ride.doc.get("previous_train_id"))

    def clear(doc: Dict[str, Any]) -> None:
        if doc.get("state") == RIDING and doc.get("train_id") in mine:
            doc.clear()
            doc.update({"state": NONE, "task_id": lane["task_id"], "last_train_id": ride.doc["train_id"]})

    _update(ride.deps, task_key(lane["task_id"]), clear, lambda: {"state": NONE, "task_id": lane["task_id"]}, expires=lambda d: d.get("state") == NONE)


def _step_take_lanes(ride: Ride) -> None:
    doc = ride.doc
    for lane in doc["lanes"]:
        if lane["result"] != "waiting":
            continue

        def take(item: Dict[str, Any], lane: Dict[str, Any] = lane) -> bool:
            queued = item.get("state") == QUEUED
            riding = item.get("state") == RIDING and item.get("train_id") in (doc["train_id"], doc["previous_train_id"])
            if item.get("cci") != lane["cci"] or not (queued or riding):
                return False
            item["state"], item["train_id"] = RIDING, doc["train_id"]
            return True

        _, taken = _update(ride.deps, task_key(lane["task_id"]), take, lambda t=lane["task_id"]: {"state": NONE, "task_id": t})
        if not taken:
            lane["result"], lane["reason"] = "left", "its builder took it out, or committed again, as the train was called"
    if doc["previous_train_id"]:
        def retire(old: Dict[str, Any]) -> None:
            old["state"], old["step"], old["next_train_id"] = "abandoned", None, doc["train_id"]

        _update(ride.deps, train_key(doc["previous_train_id"]), retire, dict, expires=lambda _: True)
    ride.go("branch")


def _check_tip(ride: Ride) -> None:
    """The branch ends where this record says, or one merge further when a call died before it could save that merge."""
    doc = ride.doc
    tip = branch_tip(ride.deps, doc["repo"], doc["branch"])
    if tip == doc["head_sha"]:
        ride.tip_checked = True
        return
    waiting = next((lane for lane in doc["lanes"] if lane["result"] == "waiting"), None)
    if tip and waiting:
        if tip == waiting["commit_sha"]:
            ours = True
        else:
            commit = _read_gh(ride.deps, f"/repos/{doc['repo']}/git/commits/{tip}", "the train branch's tip") or {}
            ours = [str(p.get("sha")) for p in commit.get("parents") or []] == [doc["head_sha"], waiting["commit_sha"]]
        if ours:
            waiting["result"], doc["head_sha"] = "merged", tip
            ride.save()
            ride.tip_checked = True
            return
    raise refuse("TRAIN_BRANCH_CHANGED", f"Branch {doc['branch']} ends at {(tip or 'nothing')[:12]}, not at {doc['head_sha'][:12]}, which this train wrote.", train_id=doc["train_id"], head_sha=tip)


def _step_branch(ride: Ride) -> None:
    doc = ride.doc
    if branch_tip(ride.deps, doc["repo"], doc["branch"]) is None:
        status, data = ride.gh("POST", "/git/refs", CONTENTS_WRITE, {"ref": f"refs/heads/{doc['branch']}", "sha": doc["base_sha"]})
        if status != 422:  # 422: it was made a moment ago; _check_tip looks where it ends
            _dw._expect_ok(status, data, f"creating branch {doc['branch']}", (201,))
    doc["head_sha"] = doc["base_sha"]
    _check_tip(ride)
    ride.go("merge_lanes")


def _step_merge_lanes(ride: Ride) -> None:
    doc, deps = ride.doc, ride.deps
    if not ride.tip_checked:
        _check_tip(ride)
    lane = next((x for x in doc["lanes"] if x["result"] == "waiting"), None)
    if lane is None:
        ride.go("verify")
        return
    task_id = lane["task_id"]
    gone = [n for n in lane["needs"] if not any(x["task_id"] == n and x["result"] == "merged" for x in doc["lanes"])]
    if gone:
        _off(ride, lane, "conflict", f"it is built on {', '.join(gone)}, which is not on this train", "Board it again once that task has shipped, or together with it.")
        return
    status, task = deps.desk.get_task(lane["project_id"], task_id)
    if status != 200:
        raise _dw.DeskWriteError(502, "UPSTREAM_TRACKER", f"the tracker answered {status} for task {task_id}; the train waits. Send the same call again")
    lane["task_status"] = str(task.get("status") or "").lower()
    if lane["task_status"] not in ("committed", "pr") or not cci_is_current(deps, lane["project_id"], task_id, task, lane["cci"], lane["commit_sha"]):
        _off(ride, lane, "cci_invalid", f"CCI_INVALID: the task is at {lane['task_status']} and its commit-complete id is not a current one for {lane['commit_sha'][:12]}", "Advance the task to committed again and board it again.")
        return
    status, data = ride.gh("POST", "/merges", CONTENTS_WRITE, {
        "base": doc["branch"], "head": lane["commit_sha"], "commit_message": f"Train {doc['train_id']}: {task_id}\n\nCommit-complete: {lane['cci']}"})
    if status == 201:
        parents = [str(p.get("sha")) for p in (data or {}).get("parents") or [] if isinstance(p, Mapping)]
        if parents and parents[0] != doc["head_sha"] and str(data.get("sha")) != lane["commit_sha"]:
            raise refuse("TRAIN_BRANCH_CHANGED", f"Branch {doc['branch']} changed while {task_id} was merged into it.", train_id=doc["train_id"])
        lane["result"], doc["head_sha"] = "merged", str(data["sha"]).lower()
        ride.save()
    elif status == 204:  # the branch has it already: from the base, from a lane of the same commit, or from a call that was cut off
        if commit_in(deps, doc["repo"], lane["commit_sha"], doc["base_sha"]):
            _off(ride, lane, "refused", f"COMMIT_ALREADY_ON_BASE: {doc['base']} already contains {lane['commit_sha'][:12]}", "Check which pull request carried it and advance the task with that one.")
            return
        lane["result"] = "merged"
        ride.tip_checked = False
        ride.save()
    elif status == 409:
        with_whom = _conflicts_with(ride, lane)
        _off(ride, lane, "conflict", f"LANE_CONFLICT: commit {lane['commit_sha'][:12]} does not merge with {with_whom}", f"Merge {doc['base']} into {lane['branch']} once this train is in, solve the conflict, commit, and board again.")
    elif status in (403, 404, 422):
        text = _dw._github_text(data)[:200]
        _off(ride, lane, "refused", f"GitHub refused to merge commit {lane['commit_sha'][:12]} ({status}: {text})", f"Merge {doc['base']} into {lane['branch']}, commit, and board again; if it is refused again, ship it with github.pr.open.")
    else:
        raise _dw._map_github_error(status, data, f"merging {task_id} into {doc['branch']}")


def _conflicts_with(ride: Ride, lane: Mapping[str, Any]) -> str:
    _, item = _read(ride.deps, task_key(lane["task_id"]))
    mine = set((item or {}).get("paths") or [])
    found = []
    for other in in_train(ride.doc):
        _, theirs = _read(ride.deps, task_key(other["task_id"]))
        if mine & set((theirs or {}).get("paths") or []):
            found.append(other["task_id"])
    return ", ".join(found) if found else f"the base branch {ride.doc['base']} at {ride.doc['base_sha'][:12]}"


def commit_in(deps: Deps, repo: str, sha: str, head: str) -> bool:
    if sha == head:
        return True
    status, body = deps.desk.gh("GET", f"/repos/{repo}/compare/{sha}...{head}?per_page=1", dict(READ_PERMISSIONS), None)
    if status == 404:
        return False
    return str((_dw._expect_ok(status, body, "the train's commits") or {}).get("status")) in ("ahead", "identical")


def _step_verify(ride: Ride) -> None:
    doc = ride.doc
    if not in_train(doc):
        doc["ended_because"] = "no lane could be merged"
        ride.go("over")
        return
    for lane in in_train(doc):
        if not commit_in(ride.deps, doc["repo"], lane["commit_sha"], doc["head_sha"]):
            raise refuse("COMMIT_NOT_IN_HEAD", f"Commit {lane['commit_sha'][:12]} of {lane['task_id']} is not in the train's head {doc['head_sha'][:12]}.", task_id=lane["task_id"], train_id=doc["train_id"])
    ride.go("open_pr")


def _plain_title(text: Any) -> str:
    """A task's title as one harmless line of a pull request body: no commit-complete id, no credential, no markup of the block."""
    line = _dw.CCI_RE.sub("", " ".join(str(text or "").split())).replace("<!--", "").replace("-->", "").replace("enceladus-desk:", "")
    return line if _dw._desk_reads.scrub(line) == line else "(title left out)"


def train_block(train: Mapping[str, Any]) -> str:
    lines = [
        _dw.BLOCK_BEGIN, f"## Train {train['train_id']}", "",
        f"Repository {train['repo']}, base {train['base']} at {train['base_sha']}. {len(in_train(train))} task(s), one deploy.", "",
    ]
    for lane in in_train(train):
        lines += [f"- {lane['task_id']}: {_plain_title(lane['title'])}", f"  Commit-complete: {lane['cci']}"]
    lines += ["", f"Deploy target: {train['deploy_target']}", "", f"Written through the Enceladus desk by conductor session {train['block_by']} for {train['plan_id_at_departure']}.", _dw.BLOCK_END, ""]
    return "\n".join(lines)


def _step_open_pr(ride: Ride) -> None:
    doc = ride.doc
    _check_tip(ride)
    owner = doc["repo"].split("/", 1)[0]
    found = _read_gh(ride.deps, f"/repos/{doc['repo']}/pulls?head={owner}:{doc['branch']}&state=open&per_page=10", "the train's pull request") or []
    if found:
        pull = found[0]
    else:
        ids = [lane["task_id"] for lane in in_train(doc)]
        status, pull = ride.gh("POST", "/pulls", _dw.WRITE_PERMISSIONS, {
            "title": f"Train {doc['number']} into {doc['base']}: {', '.join(ids)}", "head": doc["branch"], "base": doc["base"], "body": train_block(doc)})
        _dw._expect_ok(status, pull, "opening the train's pull request", (201,))
    doc["pr_number"], doc["pr_url"] = pull.get("number"), pull.get("html_url")
    doc["state"], doc["departed_at"] = "open", stamp(ride.deps.now())
    ride.go("move_tasks")


def _step_move_tasks(ride: Ride) -> None:
    doc = ride.doc
    for lane in in_train(doc):
        if lane.get("told"):
            continue
        if ride.out_of_time():
            raise OutOfTime()
        if lane["task_status"] != "pr":
            status, task = ride.deps.desk.get_task(lane["project_id"], lane["task_id"])
            if status == 200 and str(task.get("status") or "").lower() == "pr":
                lane["task_status"] = "pr"  # an earlier call moved it and could not save that
            elif ride.move(lane, "pr", {"pr_url": doc["pr_url"], "pr_id": doc["pr_number"]}):
                ride.save()
                continue
        ride.note(lane, "TRAIN-DEPARTED", f"{lane['task_id']} left with pull request {doc['repo']}#{doc['pr_number']} ({doc['pr_url']}), head {doc['head_sha']}, base {doc['base']}. Its commit {lane['commit_sha'][:12]} is fixed until the train is over.")
        lane["told"] = True
        ride.save()
    ride.go(None)


# --- the way back: a train that is dropped from, halved, built again or ended -------------------------------------


def _step_close_pr(ride: Ride) -> None:
    doc = ride.doc
    if doc.get("pr_number"):
        pull = _read_gh(ride.deps, f"/repos/{doc['repo']}/pulls/{doc['pr_number']}", f"pull request #{doc['pr_number']}")
        if pull.get("merged"):  # outside the desk, or at this moment: the plan was made for a train that was not merged
            if _merged_as_built(doc, pull) or doc.get("choice") != "abandon":
                _take_plan_back(ride)
                raise _is_merged(doc, pull)
            _let_go_of_a_foreign_merge(doc, pull)
        elif pull.get("state") != "closed":
            _dw._expect_ok(*ride.gh("PATCH", f"/pulls/{doc['pr_number']}", _dw.WRITE_PERMISSIONS, {"state": "closed"}), f"closing pull request #{doc['pr_number']}")
    ride.go("return_lanes")


def _merged_as_built(doc: Mapping[str, Any], pull: Mapping[str, Any]) -> bool:
    """The pull request was merged at the head the desk built and into the train's base."""
    return bool(pull.get("merged")) and str((pull.get("head") or {}).get("sha") or "").lower() == doc["head_sha"] and str((pull.get("base") or {}).get("ref") or "") == doc["base"]


def _say_foreign(doc: Mapping[str, Any], pull: Mapping[str, Any]) -> str:
    return (f"pull request #{doc['pr_number']} was merged outside the desk, at head {str((pull.get('head') or {}).get('sha') or 'unknown')[:12]} into "
            f"{(pull.get('base') or {}).get('ref') or 'an unknown branch'}, and the train is head {doc['head_sha'][:12]} into {doc['base']}")


def _is_merged(doc: Mapping[str, Any], pull: Mapping[str, Any]) -> "_dw.DeskWriteError":
    if _merged_as_built(doc, pull):
        return refuse("TRAIN_IN_FLIGHT", f"Pull request #{doc['pr_number']} is merged, so the train can only be finished.", train_id=doc["train_id"], next_step="Finish it with github.train.merge.")
    return refuse("TRAIN_BRANCH_CHANGED", f"The desk cannot finish this train: {_say_foreign(doc, pull)}.", train_id=doc["train_id"], next_step="End the train with github.train.drop (abandon); each builder then says where its commit went.")


#: What a drop's plan writes over, kept so that the plan can be taken back.
PLANNED = ("step", "state", "failure", "clears_suspicion", "suspects_of", "counts", "then", "ended_because", "choice")


def _take_plan_back(ride: Ride) -> None:
    doc = ride.doc
    before = doc.pop("before_plan")
    for key in PLANNED:
        doc.pop(key, None)
    doc.update(before)
    for lane in doc["lanes"]:
        lane.pop("back", None)
    ride.save()


def _let_go_of_a_foreign_merge(doc: Mapping[str, Any], pull: Mapping[str, Any]) -> None:
    """Something else than this train was merged under its number. No task is called merged for it; each goes to its builder."""
    for lane in in_train(doc):
        lane["back"] = {
            "to": "builder", "reason": _say_foreign(doc, pull),
            "line": f"{lane['task_id']} left the train: {_say_foreign(doc, pull)}. The desk did not check that merge and moved no task for it.",
            "next": f"Next: look whether commit {lane['commit_sha'][:12]} is on {doc['base']}; if not, board again."}


def _step_return_lanes(ride: Ride) -> None:
    doc, deps = ride.doc, ride.deps
    for lane in doc["lanes"]:
        back = lane.get("back")
        if not back or lane.get("returned"):
            continue
        if ride.out_of_time():
            raise OutOfTime()
        lane["result"] = "dropped"
        lane["reason"] = back["reason"]
        ride.save()  # the tracker takes the task back only while this record says the lane is dropped
        status, task = deps.desk.get_task(lane["project_id"], lane["task_id"])
        if status == 200:
            lane["task_status"] = str((task or {}).get("status") or "").lower()
        free = lane["task_status"] != "pr" or _give_back(ride, lane, f"off train {doc['train_id']}: {back['reason']}")
        ride.note(lane, "TRAIN-DROPPED", f"{back['line']} {back['next'] if free else _by_hand(lane)}")
        if not free:
            pass  # the item keeps naming a train that let the task go, so nothing holds the builder back
        elif back["to"] == "queue":
            _requeue(ride, lane, back)
        else:
            _free_item(ride, lane)
        lane["returned"] = True
        ride.save()
    if doc.get("clears_suspicion"):
        _unsuspect(ride, doc["clears_suspicion"])
    ride.go("succeed" if doc["then"] == "rebuild" else "over")


def _requeue(ride: Ride, lane: Mapping[str, Any], back: Mapping[str, Any]) -> None:
    doc = ride.doc

    def queue_again(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if item.get("cci") != lane["cci"] or item.get("state") not in (RIDING, QUEUED):
            return None
        item.update(state=QUEUED, suspect=back.get("suspect", item["suspect"]) or False, rides_alone=item["rides_alone"] or bool(back.get("alone")), last_train_id=doc["train_id"])
        item.pop("train_id", None)
        return {k: item[k] for k in ("task_id", "cci", "urgent", "boarded_at")}

    _, place = _update(ride.deps, task_key(lane["task_id"]), queue_again, lambda: {"state": NONE, "task_id": lane["task_id"]})
    if place:
        _update(
            ride.deps, ride.c.yard_pk, lambda y: y.__setitem__("queue", [q for q in y["queue"] if q["task_id"] != lane["task_id"]] + [place]),
            lambda: new_yard(doc["repo"], doc["base"]))


def _unsuspect(ride: Ride, group: str) -> None:
    """The failure was in the other half: the lanes that waited under this suspicion are ordinary lanes again."""
    _, yard = _read(ride.deps, ride.c.yard_pk)
    for place in (yard or {}).get("queue") or []:
        def clear(item: Dict[str, Any]) -> None:
            if item.get("suspect") == group:
                item["suspect"] = False

        _update(ride.deps, task_key(place["task_id"]), clear, lambda t=place["task_id"]: {"state": NONE, "task_id": t})


def _step_succeed(ride: Ride) -> None:
    doc = ride.doc
    stay = [lane for lane in in_train(doc) if not lane.get("back")]
    tip = _base_tip(ride.deps, ride.c)
    _, yard = _read(ride.deps, ride.c.yard_pk)
    if yard and yard["current_train_id"] == doc["train_id"]:
        check_base(ride.deps, ride.c, yard.get("watermark"), tip, ride.body, ride.out_of_time)
        new = _new_train(ride.deps, ride.c, yard, stay, tip, previous=doc)
        _claim_track(ride.deps, ride.c, new, taken_from=doc["train_id"])
        doc["next_train_id"] = new["train_id"]
    elif yard and yard["current_train_id"]:
        doc["next_train_id"] = yard["current_train_id"]
    ride.go(None)


def _step_over(ride: Ride) -> None:
    """Nothing rides any more: the record is closed first, then the track is free."""
    doc = ride.doc
    for lane in in_train(doc):  # none in practice; a lane is never left locked
        _free_item(ride, lane)
    doc["state"], doc["ended_at"] = "abandoned", stamp(ride.deps.now())
    ride.go(None)
    _free_track(ride.deps, ride.c.yard_pk, doc)


def _free_track(deps: Deps, yard_pk: str, train: Mapping[str, Any]) -> None:
    merged = (train.get("merge") or {}).get("merge_sha")

    def free(y: Dict[str, Any]) -> None:
        if y["current_train_id"] == train["train_id"]:
            y["current_train_id"], y["last_train_id"] = None, train["train_id"]
            if merged:
                # Watched from the train's own base on, with its merge settled: a merge that slipped in between the last
                # look at the base and the train's merge is still seen by the next departure.
                y["watermark"], y["settled_merges"] = train["base_sha"], {**(y.get("settled_merges") or {}), merged: True}

    _update(deps, yard_pk, free, lambda: new_yard(train["repo"], train["base"]))


STEPS: Dict[str, Callable[[Ride], None]] = {
    "take_lanes": _step_take_lanes, "branch": _step_branch, "merge_lanes": _step_merge_lanes, "verify": _step_verify,
    "open_pr": _step_open_pr, "move_tasks": _step_move_tasks, "close_pr": _step_close_pr, "return_lanes": _step_return_lanes,
    "succeed": _step_succeed, "over": _step_over, "advance_tasks": lambda ride: _step_advance_tasks(ride),
}


def _run_train(deps: Deps, c: Conductor, train_id: str, started: float, body: Mapping[str, Any], prepare: Callable[[Ride], None] = lambda _: None) -> Tuple[Ride, bool]:
    """Carry the train on until it has no step left or the call has no time left: (the train it ended on, finished)."""
    while True:
        ride = Ride(deps, c, train_id, started, body)
        ride.claim()
        try:
            prepare(ride)
            prepare = lambda _: None  # noqa: E731 - only the train the call names
            while ride.doc["step"]:
                if ride.out_of_time():
                    return ride, False
                STEPS[ride.doc["step"]](ride)
        except OutOfTime:
            return ride, False
        finally:
            ride.release()
        following = ride.doc.get("next_train_id")
        if not following:
            return ride, True
        train_id = following


# ---------------------------------------------------------------------------------------------------------------
# github.train.depart
# ---------------------------------------------------------------------------------------------------------------


def _new_train(deps: Deps, c: Conductor, yard: Mapping[str, Any], lanes: List[Dict[str, Any]], base_sha: str, *, previous: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """The next number whose branch name is free, and the record under it."""
    number = int(yard["last_number"])
    for _ in range(MAX_BRANCH_TRIES):
        number += 1
        branch = f"{BRANCH_PREFIX}{c.base}-{number}"
        if branch_tip(deps, c.repo, branch) is None:
            break
    else:
        raise _dw.DeskWriteError(409, "TRAIN_BRANCH_CHANGED", f"{MAX_BRANCH_TRIES} branches after {BRANCH_PREFIX}{c.base}-{yard['last_number']} exist already; nothing was done")
    ids = {lane["task_id"] for lane in lanes}
    train = {
        "train_id": f"TRN-{c.repo.split('/', 1)[1]}-{c.base.replace('/', '-')}-{number}", "number": number, "repo": c.repo, "base": c.base,
        "deploy_target": lanes[0]["deploy_target"] if previous is None else previous["deploy_target"], "state": "assembling", "step": "take_lanes",
        "base_sha": base_sha, "branch": branch, "head_sha": base_sha, "pr_number": None, "pr_url": None,
        "rebuild_count": int(previous["rebuild_count"]) + (1 if previous.get("counts") else 0) if previous else 0,
        "previous_train_id": previous["train_id"] if previous else None,
        "suspects_of": (previous.get("suspects_of") if previous else lanes[0].get("suspect")) or None,
        "conductor_session": c.provider, "plan_id": c.plan_id, "block_by": c.provider, "plan_id_at_departure": c.plan_id,
        "lanes": [
            {
                "task_id": lane["task_id"], "project_id": lane["project_id"], "title": lane["title"], "branch": lane["branch"], "cci": lane["cci"],
                "commit_sha": lane["commit_sha"], "components": lane.get("components") or [], "order": n, "result": "waiting", "reason": None,
                "task_status": lane.get("task_status") or "committed",
                "needs": [i for i in (lane["needs"] if previous else _needs(lane, lanes)) if i in ids],
            } for n, lane in enumerate(lanes, 1)],
        "merge": None, "working_until": 0, "created_at": stamp(deps.now()),
    }
    rev, there = _read(deps, train_key(train["train_id"]))
    if there and there["state"] in FINISHED_STATES:
        raise refuse("TRAIN_STATE_UNAVAILABLE", f"Train {train['train_id']} exists already.")
    try:
        deps.store.put(train_key(train["train_id"]), train, rev)
    except RevisionConflict:
        raise refuse("TRAIN_IN_FLIGHT", "Another call is starting a train at this moment.", next_step="Read github.train.status.")
    except Exception as exc:  # noqa: BLE001
        raise refuse("TRAIN_STATE_UNAVAILABLE", "The train record could not be written.", error_type=type(exc).__name__)
    return train


def _claim_track(deps: Deps, c: Conductor, train: Mapping[str, Any], taken_from: Optional[str] = None) -> None:
    """The write that makes a train the one in flight. Before it, the record of the train means nothing."""
    ccis = {lane["task_id"]: lane["cci"] for lane in train["lanes"]}

    def claim(y: Dict[str, Any]) -> None:
        if y["current_train_id"] != taken_from:
            raise refuse("TRAIN_IN_FLIGHT", f"Train {y['current_train_id']} is in flight on {c.base} of {c.repo}.", train_id=y["current_train_id"])
        if y["last_number"] >= train["number"]:
            raise refuse("TRAIN_IN_FLIGHT", "Another call started a train at this moment.", next_step="Read github.train.status.")
        if not taken_from:
            queued = {q["task_id"]: q["cci"] for q in y["queue"]}
            changed = [t for t, cci in ccis.items() if queued.get(t) != cci]
            if changed:
                raise refuse("TRAIN_NOT_READY", f"{', '.join(changed)} left the queue at this moment.", next_step="Send the call again.")
            y["queue"] = [q for q in y["queue"] if q["task_id"] not in ccis]
        y.update(current_train_id=train["train_id"], last_number=train["number"], watermark=train["base_sha"], settled_merges={})

    _update(deps, c.yard_pk, claim, lambda: new_yard(c.repo, c.base))


def _together(body: Mapping[str, Any]) -> Dict[str, Any]:
    """The conductor's permission for named lanes that change the same file to ride together."""
    given = body.get("ride_together")
    if given is None:
        return {}
    ids = given.get("task_ids") if isinstance(given, Mapping) else None
    if not isinstance(ids, list) or len(ids) < 2 or not all(isinstance(i, str) for i in ids):
        raise _bad("ride_together is {task_ids: [two or more], reason}")
    return {"task_ids": ids, "reason": _text(given.get("reason"), "ride_together.reason")}


def _dry(body: Mapping[str, Any]) -> bool:
    dry = body.get("dry_run", False)
    if not isinstance(dry, bool):
        raise _bad("dry_run must be true or false")
    return dry


def depart(deps: Deps, project_id: str, plan_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Start the next train, or carry on with one that was interrupted."""
    started = deps.clock()
    dry = _dry(body)
    c = conductor(deps, project_id, plan_id, body, dry_run=dry)
    together = _together(body)
    _, yard = _read(deps, c.yard_pk)
    current = yard["current_train_id"]
    if current:
        _, train = _read(deps, train_key(current))
        if train and train["state"] in FINISHED_STATES:  # its last write was cut off
            if not dry:
                _free_track(deps, c.yard_pk, train)
            _, yard = _read(deps, c.yard_pk)
        elif dry or not train or not (train["step"] or _unmoved(train)):
            raise refuse("TRAIN_IN_FLIGHT", f"Train {current} is in flight on {c.base} of {c.repo}, {_say_state(train)}.", train_id=current, pr_number=(train or {}).get("pr_number"))
        else:
            return _answer("train_depart", *_run_train(deps, c, current, started, body, _tell_the_rest))

    picked = select(_waiting(deps, yard), deps.now(), together)
    view = {
        "lanes": [{"order": n, "task_id": lane["task_id"], "title": lane["title"], "commit_sha": lane["commit_sha"], "urgent": lane["urgent"]} for n, lane in enumerate(picked["chosen"], 1)],
        "left_behind": picked["left_behind"], "why": picked["why"],
    }
    refusal: Optional[_dw.DeskWriteError] = None
    tip = ""
    if not picked["ready"]:
        refusal = refuse("TRAIN_NOT_READY", f"No train leaves {c.repo} yet: {picked['why']}.", **view)
    else:
        tip = _base_tip(deps, c)
        try:
            check_base(deps, c, yard.get("watermark"), tip, body, lambda: deps.clock() - started >= CALL_SECONDS, dry_run=dry)
        except OutOfTime:
            return 200, _progress("train_depart", c, None, "go on checking the merges on the base branch")
        except _dw.DeskWriteError as exc:
            if exc.code != "UNRECORDED_MERGE_ON_BASE":
                raise
            refusal = exc
    if dry:
        return 200, {
            "success": True, "verb": "train_depart", "dry_run": True, "repo": c.repo, "base": c.base, **view, "would_depart": refusal is None,
            **({"would_refuse": {"code": refusal.code, "message": refusal.message}} if refusal else {})}
    if refusal:
        raise refusal
    if together and any(lane["task_id"] in together["task_ids"] for lane in picked["chosen"]):
        _log_plan_or_refuse(deps, c, f"[INFO] [TRAIN-RIDE-TOGETHER] session {c.provider} lets {', '.join(together['task_ids'])} ride together though they may change the same file: {together['reason']}.", "lanes that ride together")
    train = _new_train(deps, c, yard, picked["chosen"], tip)
    _claim_track(deps, c, train)
    logger.info("[TRAIN] depart train=%s lanes=%s base=%s session=%s", train["train_id"], len(train["lanes"]), tip[:12], c.provider)
    status, out = _answer("train_depart", *_run_train(deps, c, train["train_id"], started, body))
    return status, {**out, "left_behind": picked["left_behind"], "why": picked["why"]}


def _unmoved(train: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [lane for lane in in_train(train) if train["state"] == "open" and not lane.get("told")]


def _tell_the_rest(ride: Ride) -> None:
    if not ride.doc["step"] and _unmoved(ride.doc):
        ride.doc["step"] = "move_tasks"


def _say_state(train: Optional[Mapping[str, Any]]) -> str:
    if not train:
        return "and its record cannot be found"
    if train.get("step"):
        return f"with its next step to {STEP_TEXT[train['step']]}"
    return f"{train['state']}, pull request #{train.get('pr_number')}"


def _progress(verb: str, c: Conductor, train: Optional[Mapping[str, Any]], step: str) -> Dict[str, Any]:
    return {
        "success": True, "verb": verb, "repo": c.repo, "base": c.base, "in_progress": True, "train_id": (train or {}).get("train_id"),
        "next_step": f"Send the same call again: next is to {step}."}


def _answer(verb: str, ride: Ride, finished: bool) -> Tuple[int, Dict[str, Any]]:
    doc, c = ride.doc, ride.c
    if not finished:
        return 200, _progress(verb, c, doc, STEP_TEXT.get(doc["step"] or "", "finish"))
    out: Dict[str, Any] = {
        "success": True, "verb": verb, "repo": c.repo, "base": c.base, "in_progress": False, "train_id": doc["train_id"], "state": doc["state"],
        "pr_number": doc["pr_number"], "pr_url": doc["pr_url"], "head_sha": doc["head_sha"], "base_sha": doc["base_sha"], "rebuild_count": doc["rebuild_count"],
        "previous_train_id": doc["previous_train_id"],
        "lanes": [{k: lane.get(k) for k in ("order", "task_id", "result", "reason", "task_status", "not_moved") if lane.get(k) is not None} for lane in doc["lanes"]],
    }
    if doc.get("unwritten_lines"):
        out["unwritten_lines"] = len(doc["unwritten_lines"])
    refused = [lane["task_id"] for lane in in_train(doc) if lane.get("not_moved")]
    if (doc.get("merge") or {}).get("merge_sha"):
        out.update(merged=True, merge_sha=doc["merge"]["merge_sha"], merged_at=doc["merge"]["merged_at"], branch_kept=True)
        if refused:
            out["tasks_not_moved"] = [{"task_id": lane["task_id"], "why": lane["not_moved"]["why"]} for lane in in_train(doc) if lane.get("not_moved")]
            out["next_step"] = f"The merge is done. {', '.join(refused)} did not move to merged-main: clear what is named, then send the same github.train.merge again; it tries only those. The track is free."
        else:
            out["next_step"] = "Every task is at merged-main. Each builder records the deploy from the one deploy run of this merge, does its last checks and closes. The track is free."
    elif doc["state"] == "abandoned":
        out["ended_because"] = doc.get("ended_because")
        out["next_step"] = "The track is free. github.train.depart starts the next train."
    elif refused:
        out["tasks_not_moved"] = refused
        out["next_step"] = f"{', '.join(refused)} did not move to pr; send github.train.depart again to try only those."
    else:
        out["next_step"] = f"Wait for the checks of pull request #{doc['pr_number']}, show io the tasks, and merge with github.train.merge on io's word."
    return 200, out


# ---------------------------------------------------------------------------------------------------------------
# github.train.merge: one merge on io's word, then each task by itself (BRD 3.3)
# ---------------------------------------------------------------------------------------------------------------

#: A task in one of these states is past the merge, moved by an earlier call or by its own builder.
PAST_MERGE = frozenset({"merged-main", "deploy-init", "deploy-success", "coding-updates", "closed"})


def merge(deps: Deps, project_id: str, plan_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    started = deps.clock()
    number, word = _dw._pr_number(body), body.get("io_word")
    if word is not None and not isinstance(word, bool):
        raise _bad("io_word must be true or false")
    if word is not True:
        raise refuse("IO_WORD_REQUIRED", f"A train merges only on io's word for its pull request; #{number} was not merged.", pr_number=number)
    _, asked_head = _dw._io_word_args(body)
    c = conductor(deps, project_id, plan_id, body, winding_down=True, finishing=True)
    _, yard = _read(deps, c.yard_pk)
    train_id = str(body.get("train_id") or "").strip()
    for candidate in ([train_id] if train_id else [yard["current_train_id"], yard.get("last_train_id")]):
        _, train = _read(deps, train_key(candidate)) if candidate else (0, None)
        if train and train["pr_number"] == number and train["repo"] == c.repo and train["base"] == c.base:
            break
    else:
        raise refuse("NO_TRAIN", f"Pull request #{number} of {c.repo} is not a train's that is in flight or was the last one on {c.base}.", current_train_id=yard["current_train_id"])
    if train["state"] == "abandoned":
        raise refuse("NO_TRAIN", f"Train {train['train_id']} of pull request #{number} is over: {train.get('ended_because') or 'it was built again'}.", next_train_id=train.get("next_train_id"))
    return _answer("train_merge", *_run_train(deps, c, train["train_id"], started, body, lambda ride: _merge_once(ride, number, asked_head)))


def _merge_once(ride: Ride, number: int, asked_head: str) -> None:
    """The merge, unless the record says it is done; then only the tasks that have not moved are tried again."""
    doc, deps = ride.doc, ride.deps
    if doc["head_sha"] != asked_head:
        raise _dw.DeskWriteError(409, "HEAD_MOVED", f"the head of train {doc['train_id']} is {doc['head_sha'][:12]}, not the head_sha you gave ({asked_head[:12]}); nothing was merged. io's word covers one head: show io this one and ask again", head_sha=doc["head_sha"])
    if (doc.get("merge") or {}).get("merge_sha"):
        if any(lane["task_status"] not in PAST_MERGE for lane in in_train(doc)):
            doc["step"] = "advance_tasks"
        elif not doc["step"]:
            _free_track(deps, ride.c.yard_pk, doc)  # in case the call that moved the last task was cut off right there
        return
    if doc["step"] or doc["state"] not in ("open", "merging"):
        raise refuse("TRAIN_IN_FLIGHT", f"Train {doc['train_id']} is {_say_state(doc)}.", train_id=doc["train_id"], next_step="Finish that step first: send github.train.depart or github.train.drop again.")
    pull = _read_gh(deps, f"/repos/{doc['repo']}/pulls/{number}", f"pull request #{number}") or {}
    head = str((pull.get("head") or {}).get("sha") or "").lower()
    outside = doc["state"] != "merging"  # merged, if it is, by someone else than this desk
    if not _merged_as_built(doc, pull) and doc["state"] == "merging":
        doc["state"] = "open"  # an earlier call was cut off before GitHub merged: whatever is wrong now, the train can be dropped
        ride.save()
    if pull.get("merged") and not _merged_as_built(doc, pull):
        raise _is_merged(doc, pull)
    if head != asked_head:
        raise refuse("TRAIN_BRANCH_CHANGED", f"The head of pull request #{number} is {head[:12] or 'unknown'}, not the {asked_head[:12]} the desk built; nothing was merged.", head_sha=head or None)
    if not pull.get("merged"):
        _check_before_merge(ride, pull)
    _write_word_on_every_task(ride, already=bool(pull.get("merged")), outside=outside)
    if not pull.get("merged"):
        _check_base_is_still(ride)  # the checks and the lines above took seconds, and GitHub holds only the head
        doc["state"] = "merging"
        ride.save()
        status, data = ride.gh("PUT", f"/pulls/{number}/merge", _dw.WRITE_PERMISSIONS, {"merge_method": "merge", "sha": asked_head})
        if status != 200:
            _merge_refused(ride, number, status, data)
        pull = {"merged_at": None, "merge_commit_sha": (data or {}).get("sha")}
        again, fresh = ride.gh("GET", f"/pulls/{number}", READ_PERMISSIONS)
        if again == 200 and isinstance(fresh, Mapping) and fresh.get("merged_at"):
            pull["merged_at"] = fresh["merged_at"]
    doc["merge"] = {"merge_sha": str(pull.get("merge_commit_sha") or ""), "merged_at": pull.get("merged_at"), "head_sha": asked_head, "io_word_by": ride.c.provider}
    if not _dw.SHA_RE.match(doc["merge"]["merge_sha"]):
        doc["merge"] = None  # the state stays "merging": the next call reads the pull request again
        raise _dw.DeskWriteError(502, "UPSTREAM_GITHUB", f"GitHub merged pull request #{number} but did not name the merge commit. Send the same call again")
    logger.info("[TRAIN] merged train=%s pr=%s merge=%s session=%s", doc["train_id"], number, doc["merge"]["merge_sha"][:12], ride.c.provider)
    ride.go("advance_tasks")


def _merge_refused(ride: Ride, number: int, status: int, data: Any) -> None:
    """GitHub did not merge. The train is open again, unless GitHub gave no clear answer."""
    text = _dw._github_text(data)[:300]
    if status < 500:
        ride.doc["state"] = "open"
        ride.save()
    if status == 409:
        raise refuse("TRAIN_BRANCH_CHANGED", f"The head of pull request #{number} moved at this moment; nothing was merged.", upstream_message=text)
    if status == 405:
        raise _dw.DeskWriteError(409, "NOT_MERGEABLE", f"GitHub will not merge the train: {text}", upstream_status=status)
    raise _dw._map_github_error(status, data, "merging the train's pull request")


def _check_base_is_still(ride: Ride) -> None:
    doc, deps = ride.doc, ride.deps
    tip = _base_tip(deps, ride.c)
    if tip != doc["base_sha"]:
        _, yard = _read(deps, ride.c.yard_pk)
        try:
            check_base(deps, ride.c, (yard or {}).get("watermark") or doc["base_sha"], tip, ride.body, ride.out_of_time)
        except OutOfTime:
            pass  # not all of it was read; either way the train is built again, and the departure finishes the look
        raise refuse("TRAIN_BASE_MOVED", f"{doc['base']} is at {tip[:12]}; the train was built and checked on {doc['base_sha'][:12]}. Nothing was merged.", base_sha=doc["base_sha"], base_now=tip)


def _check_before_merge(ride: Ride, pull: Mapping[str, Any]) -> None:
    """The preconditions of BRD 3.3.1, read at this moment. Each refusal leaves everything as it was."""
    doc, deps = ride.doc, ride.deps
    number = doc["pr_number"]
    if str(pull.get("state")) != "open" or pull.get("draft"):
        raise _dw.DeskWriteError(409, "NOT_MERGEABLE", f"pull request #{number} is {'a draft' if pull.get('draft') else 'closed'}; end the train with github.train.drop (abandon)")
    if str((pull.get("base") or {}).get("ref") or "") != doc["base"]:
        raise refuse("TRAIN_BODY_MISMATCH", f"Pull request #{number} now goes into {(pull.get('base') or {}).get('ref')}, not {doc['base']}.")
    _check_body(doc, pull)
    _check_base_is_still(ride)
    runs, total = _dw._runs(deps.desk, _RepoOnly(doc["repo"]), doc["head_sha"])
    green, lines, reason = _dw.verdict_for_runs(runs, total)
    if not green and not runs and total == 0:
        green, why = _dw._no_runs_accepted(pull)
        reason = f"{reason}; on io's word that is accepted only when {why}"
    if not green:
        raise _dw.DeskWriteError(409, "CHECKS_NOT_GREEN", f"the merge is refused: {reason}. io's word stays good for this head; send the call again when the checks are green", head_sha=doc["head_sha"], runs=lines)
    workflows = _dw._workflow_files(deps.desk, _RepoOnly(doc["repo"]), number)
    if workflows:
        raise refuse("WORKFLOW_LANE_NOT_ALLOWED", f"The train changes {', '.join(workflows[:5])}; a workflow file never merges with a train.", workflow_files=workflows[:20], next_step="Drop the lane that changes it with github.train.drop.")
    refused = deps.scope_head(scope_view(doc)) if deps.scope_head else None
    if refused:
        raise _dw.DeskWriteError(refused["status"], refused["code"], f"{refused['message']} Nothing was merged. Drop the lane that brings the path with github.train.drop", **{**refused["details"], "owner": CONDUCTOR})
    for lane in in_train(doc):
        status, task = deps.desk.get_task(lane["project_id"], lane["task_id"])
        if status != 200:
            raise _dw.DeskWriteError(502, "UPSTREAM_TRACKER", f"the tracker answered {status} for task {lane['task_id']}; nothing was merged")
        if str(task.get("status") or "").lower() != "pr":
            raise refuse("TRAIN_NOT_READY", f"{lane['task_id']} is at '{task.get('status')}', not at pr; nothing was merged.", task_id=lane["task_id"], next_step="Send github.train.depart again, which moves it to pr, or drop the lane.")
        if not cci_is_current(deps, lane["project_id"], lane["task_id"], task, lane["cci"], lane["commit_sha"]):
            raise refuse("CCI_INVALID", f"The commit-complete id or the commit of {lane['task_id']} is not the one on the train; nothing was merged.", task_id=lane["task_id"], next_step="Drop the lane with github.train.drop; its builder boards the new commit.")
        if not commit_in(deps, doc["repo"], lane["commit_sha"], doc["head_sha"]):
            raise refuse("COMMIT_NOT_IN_HEAD", f"Commit {lane['commit_sha'][:12]} of {lane['task_id']} is not in the train's head {doc['head_sha'][:12]}; nothing was merged.", task_id=lane["task_id"])


def _check_body(doc: Mapping[str, Any], pull: Mapping[str, Any]) -> None:
    text = str(pull.get("body") or "").replace("\r\n", "\n")
    pairs = re.findall(r"^- (\S+): .*\n\s*Commit-complete: (CCI-[0-9a-f]{32})\s*$", text, re.M)
    want = [(lane["task_id"], lane["cci"]) for lane in in_train(doc)]
    if sorted(pairs) != sorted(want) or sorted(_dw.CCI_RE.findall(text)) != sorted(cci for _, cci in want):
        raise refuse("TRAIN_BODY_MISMATCH", f"The body of pull request #{doc['pr_number']} does not list exactly the {len(want)} task(s) of train {doc['train_id']}; nothing was merged.", expected=[t for t, _ in want], found=[t for t, _ in pairs][:20])


def _write_word_on_every_task(ride: Ride, *, already: bool, outside: bool) -> None:
    """io's word on every task, before the merge. One line that cannot be written stops it."""
    doc, c = ride.doc, ride.c
    word_for = f"{doc['head_sha']} {c.provider} {c.plan_id}"  # another session's word is a line of its own
    merged = "" if not already else " GitHub shows it merged already" + (", outside the desk: the desk read neither its checks nor its base before that merge." if outside else ".")
    for lane in in_train(doc):
        if lane.get("word_for") == word_for:
            continue
        line = (
            f"[INFO] [TRAIN-IO-WORD] session {c.provider} asked to merge {doc['repo']}#{doc['pr_number']} on io's word (io_word true, as stated by the session, not verified by the desk): "
            f"head {doc['head_sha']}, base {doc['base']}, at {stamp(ride.deps.now())}.{merged}"
            f" Train {doc['train_id']}, conductor {c.provider} for {c.plan_id}.")
        try:
            status = ride.deps.note(doc, lane, line)[0] if ride.deps.note else 0
        except Exception:  # noqa: BLE001 - any failure of the write refuses the merge
            status = 0
        if status not in (200, 201):
            raise _dw.DeskWriteError(503, "AUDIT_WRITE_FAILED", f"the line about io's word could not be written on {lane['task_id']}; {'no task was moved' if already else 'nothing was merged'}. Send the same call again", task_id=lane["task_id"])
        lane["word_for"] = word_for
        ride.save()


def _step_advance_tasks(ride: Ride) -> None:
    """Each task by itself: one that is refused stops no other, and the same call tries only what has not moved."""
    doc, deps = ride.doc, ride.deps
    if not doc["merge"].get("merged_at"):
        doc["merge"]["merged_at"] = (_read_gh(deps, f"/repos/{doc['repo']}/pulls/{doc['pr_number']}", f"pull request #{doc['pr_number']}") or {}).get("merged_at")
        if not doc["merge"]["merged_at"]:
            raise _dw.DeskWriteError(502, "UPSTREAM_GITHUB", "GitHub did not say when it merged the train. The merge is done; send the same call again to move the tasks")
        ride.save()
    tried = ride.__dict__.setdefault("tried", set())
    for lane in in_train(doc):
        if lane.get("merge_told") or lane["task_id"] in tried:
            continue
        if deps.clock() - ride.started >= ADVANCE_SECONDS and tried:
            raise OutOfTime()
        tried.add(lane["task_id"])
        status, task = deps.desk.get_task(lane["project_id"], lane["task_id"])
        now = str((task or {}).get("status") or "").lower() if status == 200 else ""
        if now in PAST_MERGE:
            lane["task_status"] = now
            lane.pop("not_moved", None)
        else:
            ride.move(lane, "merged-main", {"pr_id": doc["pr_number"], "merged_at": doc["merge"]["merged_at"], "merge_sha": doc["merge"]["merge_sha"]})
        if lane["task_status"] in PAST_MERGE:  # also when an earlier call moved it and was cut off before this line
            ride.note(lane, "TRAIN-MERGED", f"{lane['task_id']} is on {doc['base']} of {doc['repo']} with pull request #{doc['pr_number']}, merge {doc['merge']['merge_sha']}. Next, by its builder: record the deploy from the deploy run of this merge, which all tasks of the train share, then the last checks and the close.{' ' + lane['checked'] if lane.get('checked') else ''}")
            lane["merge_told"] = True
        _free_item(ride, lane)
        ride.save()
    doc["state"], doc["ended_at"] = "merged", doc.get("ended_at") or stamp(deps.now())
    ride.go(None)
    _free_track(deps, ride.c.yard_pk, doc)


# ---------------------------------------------------------------------------------------------------------------
# github.train.drop: red trains (BRD 3.4)
# ---------------------------------------------------------------------------------------------------------------


def _failure(deps: Deps, c: Conductor, train: Mapping[str, Any]) -> Dict[str, Any]:
    """{red, reason, jobs}: the failed jobs and steps of the newest runs on the train's head."""
    caller = _RepoOnly(c.repo)
    runs, total = _dw._runs(deps.desk, caller, train["head_sha"])  # type: ignore[arg-type]
    _, lines, reason = _dw.verdict_for_runs(runs, total)
    failed = [x for x in lines if x["status"] == "completed" and x["conclusion"] not in _dw.GREEN_CONCLUSIONS]
    jobs: List[Dict[str, Any]] = []
    for run in failed[:5]:
        status, data = deps.desk.gh("GET", f"/repos/{c.repo}/actions/runs/{run['run_id']}/jobs?filter=latest&per_page=100", dict(_dw.READ_PERMISSIONS), None)
        listed = [j for j in ((data or {}).get("jobs") or []) if j.get("conclusion") not in (None, "success", "skipped", "neutral")] if status == 200 and isinstance(data, Mapping) else []
        for job in listed[:5]:
            step = next((s.get("name") for s in job.get("steps") or [] if s.get("conclusion") == "failure"), None)
            jobs.append({"workflow": run["workflow"], "run_id": run["run_id"], "job_id": job.get("id"), "job": job.get("name"), "step": step, "url": job.get("html_url") or run["url"]})
        if not listed:
            jobs.append({"workflow": run["workflow"], "run_id": run["run_id"], "job_id": None, "job": None, "step": None, "url": run["url"]})
    return {"red": bool(failed), "reason": reason, "jobs": jobs, "run_ids": [x["run_id"] for x in failed]}


@dataclass
class _RepoOnly:
    """What the desk's run reader needs of a caller."""

    repo: str


def _name_lane(deps: Deps, train: Mapping[str, Any], failing_path: str) -> Optional[str]:
    """The one lane whose changed paths alone hold the failing test or path, if there is exactly one."""
    owners = []
    for lane in in_train(train):
        _, item = _read(deps, task_key(lane["task_id"]))
        if failing_path in ((item or {}).get("paths") or []):
            owners.append(lane["task_id"])
    return owners[0] if len(owners) == 1 else None


def drop(deps: Deps, project_id: str, plan_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """One choice about a train that should not merge as it is: ``task_ids`` (drop these lanes), ``bisect``, ``rebuild`` (the
    base moved), ``outside_cause`` (one re-run) or ``abandon``. With no choice, or a dry run: the failure and the lane it names.
    ``task_ids`` that wait in the queue are taken out of it."""
    started = deps.clock()
    dry = _dry(body)
    c = conductor(deps, project_id, plan_id, body, winding_down=True, dry_run=dry)
    choices = [k for k in ("task_ids", "bisect", "rebuild", "outside_cause", "abandon") if body.get(k) not in (None, False)]
    if len(choices) > 1:
        raise _bad(f"send one of task_ids, bisect, rebuild, outside_cause and abandon, not {' and '.join(choices)}")
    choice = choices[0] if choices else ""
    ids = body.get("task_ids") or []
    if choice == "task_ids" and (not isinstance(ids, list) or not all(isinstance(i, str) for i in ids)):
        raise _bad("task_ids must be a list of task ids")
    if choice in ("bisect", "rebuild", "abandon") and body.get(choice) is not True:
        raise _bad(f"{choice} must be true")
    reason = _text(body.get("reason"), "reason") if choice in ("task_ids", "abandon") and not dry else ""
    path = body.get("failing_path")
    if path is not None and not isinstance(path, str):
        raise _bad("failing_path must be the path of the failing test or file")

    _, yard = _read(deps, c.yard_pk)
    if choice == "task_ids":
        queued = [q["task_id"] for q in yard["queue"]]
        if all(i in queued for i in ids):
            return _drop_from_queue(deps, c, ids, reason, dry)
    if not yard["current_train_id"]:
        raise refuse("NO_TRAIN", f"No train of {c.repo} into {c.base} is in flight.")
    _, train = _read(deps, train_key(yard["current_train_id"]))
    if not train or train["state"] in FINISHED_STATES:
        raise refuse("NO_TRAIN", f"No train of {c.repo} into {c.base} is in flight.")
    if (train.get("merge") or {}).get("merge_sha"):
        raise refuse("TRAIN_IN_FLIGHT", f"Train {train['train_id']} is merged.", train_id=train["train_id"], next_step="Finish it with github.train.merge.")
    if train["step"] and not dry:
        if train["step"] in ("close_pr", "return_lanes", "succeed", "over"):
            return _answer("train_drop", *_run_train(deps, c, train["train_id"], started, body))  # an earlier drop goes on
        if choice != "abandon":
            if train["previous_train_id"] and choice:
                return _answer("train_drop", *_run_train(deps, c, train["train_id"], started, body))  # so does its rebuild
            raise refuse("TRAIN_IN_FLIGHT", f"Train {train['train_id']} is still being put together.", train_id=train["train_id"], next_step="Finish it with github.train.depart, or end it with abandon.")

    failure = _failure(deps, c, train) if train["pr_number"] else {"red": False, "reason": "it has no pull request yet", "jobs": [], "run_ids": []}
    proposed = _name_lane(deps, train, path) if path else None
    report = {"train_id": train["train_id"], "pr_number": train["pr_number"], "red": failure["red"], "checks": failure["reason"], "failed_jobs": failure["jobs"], "proposed_lane": proposed}
    if dry or not choice:
        step = f"Drop {proposed} with task_ids and a reason." if proposed else "Read the failure (github.ci.failure), then send failing_path to have a lane named, or drop named lanes, or bisect."
        return 200, {"success": True, "verb": "train_drop", "repo": c.repo, "base": c.base, **({"dry_run": True} if dry else {}), **report, "next_step": step if failure["red"] else "Nothing has failed."}

    aboard = in_train(train)
    names = [lane["task_id"] for lane in aboard]
    if choice == "outside_cause":
        return _rerun(deps, c, train, _text(body["outside_cause"], "outside_cause"), failure, started, body)
    if choice == "task_ids":
        missing = [i for i in ids if i not in names]
        if missing:
            raise refuse("LANE_NOT_FOUND", f"{', '.join(missing)} is not on train {train['train_id']}.")
        off = _with_dependents(aboard, ids)
    elif choice == "bisect":
        if not failure["red"]:
            raise refuse("TRAIN_NOT_RED", f"Train {train['train_id']} has no failed check: {failure['reason']}.")
        if len(aboard) < 2:
            raise refuse("SAME_TRAIN_RETRY", f"Train {train['train_id']} has one lane, {names[0]}, so that lane is the bad one.", next_step=f"Drop {names[0]} with task_ids and a reason.")
        off = names[(len(names) + 1) // 2:]
    elif choice == "rebuild":
        if _base_tip(deps, c) == train["base_sha"]:
            raise refuse("SAME_TRAIN_RETRY", f"Train {train['train_id']} would be built again with the same lanes on the same base {train['base_sha'][:12]}.")
        off = []
    else:
        off = names if aboard else []

    def plan(ride: Ride) -> None:
        _settle_a_cut_off_merge(ride)
        if (ride.doc["step"] and choice != "abandon") or ride.doc["state"] in FINISHED_STATES | {"merging"}:
            raise refuse("TRAIN_IN_FLIGHT", f"Train {ride.doc['train_id']} changed at this moment.", train_id=ride.doc["train_id"], next_step="Read github.train.status.")
        _plan_return(ride, choice, off, ids, reason, failure)

    logger.info("[TRAIN] drop train=%s choice=%s off=%s session=%s", train["train_id"], choice, ",".join(off), c.provider)
    status, out = _answer("train_drop", *_run_train(deps, c, train["train_id"], started, body, plan))
    return status, {**out, "dropped_from": train["train_id"], "off": off, "failed_jobs": failure["jobs"]}


def _settle_a_cut_off_merge(ride: Ride) -> None:
    """A merge call that got no answer leaves "merging". When GitHub did not merge, the conductor is free to choose again."""
    doc = ride.doc
    if doc["state"] != "merging" or doc["step"]:
        return
    pull = _read_gh(ride.deps, f"/repos/{doc['repo']}/pulls/{doc['pr_number']}", f"pull request #{doc['pr_number']}") or {}
    if _merged_as_built(doc, pull):
        raise _is_merged(doc, pull)
    doc["state"] = "open"
    ride.save()


def _with_dependents(aboard: List[Dict[str, Any]], ids: List[str]) -> List[str]:
    """The named lanes and every lane built on one of them."""
    off = list(ids)
    for lane in aboard:  # in ancestry order
        if lane["task_id"] not in off and any(n in off for n in lane["needs"]):
            off.append(lane["task_id"])
    return off


def _plan_return(ride: Ride, choice: str, off: List[str], named: List[str], reason: str, failure: Mapping[str, Any]) -> None:
    """Write down what becomes of every lane, before anything is touched."""
    doc = ride.doc
    doc["before_plan"] = {k: doc[k] for k in PLANNED if k in doc}
    doc["choice"] = choice
    where = f"pull request {doc['repo']}#{doc['pr_number']}" if doc["pr_number"] else "before it had a pull request"
    job = failure["jobs"][0] if failure["jobs"] else None
    what_failed = f" Failed: job {job['job'] or job['workflow']}, step {job['step'] or 'unknown'}, {job['url']}." if job else ""
    stay = [lane for lane in in_train(doc) if lane["task_id"] not in off]
    red = failure["red"] and choice in ("task_ids", "bisect")
    last = red and doc["rebuild_count"] >= MAX_REBUILDS and bool(stay)
    group = doc["train_id"] if choice == "bisect" and not last else None
    for lane in doc["lanes"]:
        if lane["result"] not in ("merged", "waiting") or not (lane["task_id"] in off or last or choice == "abandon"):
            continue
        task_id = lane["task_id"]
        if choice == "task_ids" and task_id in named:
            back = {"to": "builder", "reason": reason, "line": f"{task_id} was dropped from {where}: {reason}.{what_failed}", "next": "The task is at committed and its commit-complete id is still good. Next: fix it and commit again, then board again."}
        elif choice == "task_ids" and task_id in off:
            back = {"to": "builder", "reason": f"it is built on {', '.join(named)}, which was dropped", "line": f"{task_id} left {where}: it is built on {', '.join(named)}, which was dropped ({reason}).", "next": "Next: board it again together with that task, or rebuild it without."}
        elif choice == "bisect" and not last:
            back = {"to": "queue", "suspect": group, "reason": "the checks failed and named no lane, so the train was halved", "line": f"{task_id} was taken off {where}: the checks failed and named no lane, so the first half rides again.{what_failed}", "next": "It is back in the queue. Next: nothing to do; it rides again by itself."}
        elif last:
            back = {"to": "queue", "alone": True, "suspect": False, "reason": f"the train was still red after {MAX_REBUILDS} rebuilds", "line": f"{task_id} was taken off {where}: the train was still red after {MAX_REBUILDS} rebuilds.{what_failed}", "next": "It is back in the queue. Next: it rides alone, or ship it with github.pr.open after github.train.leave."}
        else:
            back = {"to": "queue", "reason": f"the train was ended: {reason}", "line": f"{task_id} was taken off {where}: the conductor ended the train ({reason}).", "next": "It is back in the queue. Next: nothing to do; it keeps its place."}
        lane["back"] = back
    if red:
        doc["state"] = "red"
        doc["failure"] = {"reason": failure["reason"][:500], "jobs": failure["jobs"][:10]}
        doc["clears_suspicion"] = doc["suspects_of"]
    if red or choice == "rebuild":
        doc["counts"] = red
    rebuild = choice != "abandon" and not last and any(not lane.get("back") for lane in in_train(doc))
    doc["then"] = "rebuild" if rebuild else "over"
    if group:
        doc["suspects_of"] = group  # the train built next is the first half: when it is red, the lanes that wait are cleared
    if not rebuild:
        doc["ended_because"] = f"still red after {MAX_REBUILDS} rebuilds" if last else reason or "no lane was left"
    ride.go("close_pr")


def _rerun(deps: Deps, c: Conductor, train: Mapping[str, Any], cause: str, failure: Mapping[str, Any], started: float, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """A failure from outside the lanes drops nobody and buys one re-run of the failed jobs."""
    if not failure["red"]:
        raise refuse("TRAIN_NOT_RED", f"Train {train['train_id']} has no failed check: {failure['reason']}.")
    if train.get("outside_cause"):
        raise refuse("SAME_TRAIN_RETRY", f"Train {train['train_id']} had its one re-run already ({train['outside_cause']}).", next_step="Drop a lane, bisect, or end the train with abandon.")

    def record(ride: Ride) -> None:
        _settle_a_cut_off_merge(ride)
        if ride.doc["step"] or ride.doc["state"] in FINISHED_STATES | {"merging"} or ride.doc.get("outside_cause"):
            raise refuse("SAME_TRAIN_RETRY", "The one re-run was asked for already.", next_step="Read github.train.status.")
        ride.doc["outside_cause"] = cause
        ride.save()
        for run_id in failure["run_ids"]:
            _dw._expect_ok(*ride.gh("POST", f"/actions/runs/{run_id}/rerun-failed-jobs", {"actions": "write"}), f"re-running run {run_id}", (201,))
        for lane in in_train(ride.doc):
            ride.note(lane, "TRAIN-RERUN", f"The failed jobs of pull request {ride.doc['repo']}#{ride.doc['pr_number']} run once more: the failure came from outside the tasks ({cause}).")

    status, out = _answer("train_drop", *_run_train(deps, c, train["train_id"], started, body, record))
    return status, {**out, "rerun_requested": failure["run_ids"], "outside_cause": cause}


def _drop_from_queue(deps: Deps, c: Conductor, ids: List[str], reason: str, dry: bool) -> Tuple[int, Dict[str, Any]]:
    """The conductor takes waiting lanes out, with a reason that is on the task before the lane goes."""
    out = {"success": True, "verb": "train_drop", "repo": c.repo, "base": c.base, "off": ids}
    if dry:
        return 200, {**out, "dry_run": True}
    for task_id in ids:
        _, item = _read(deps, task_key(task_id))
        if not item or item.get("state") != QUEUED:
            continue
        line = f"[INFO] [TRAIN-UNQUEUED] {task_id} was taken out of the queue of {c.repo} into {c.base} by conductor {c.provider} for {c.plan_id}: {reason}. The task stays at committed. Board it again, or ship it with github.pr.open."
        try:
            status = deps.note({"train_id": "", "repo": c.repo, "conductor_session": c.provider}, item, line)[0] if deps.note else 0
        except Exception:  # noqa: BLE001
            status = 0
        if status not in (200, 201):
            raise _dw.DeskWriteError(503, "AUDIT_WRITE_FAILED", f"the reason could not be written on {task_id}; it is still in the queue")
        unqueue(deps, item)
    return 200, {**out, "left_queue": True}


# ---------------------------------------------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------------------------------------------

#: On the task route, by the task's builder; on the plan route, by the conductor.
TASK_VERBS: Dict[str, Callable[..., Tuple[int, Dict[str, Any]]]] = {"train_board": board, "train_leave": leave}
PLAN_VERBS: Dict[str, Callable[..., Tuple[int, Dict[str, Any]]]] = {"train_seat": seat, "train_depart": depart, "train_drop": drop, "train_merge": merge}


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
