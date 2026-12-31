"""ENC-TSK-V49 (ENC-FTR-159, BRD DOC-90586B972525 3.3.3 and rulings A-4): the server's own actor on a task of a train.

A train is several finished tasks on one server-built branch with one pull request (checkout_service/desk_train.py). Its
tasks move together, also when the session that built one of them has ended, so the checkout service writes them under
one reserved name instead of the holder's. This module decides, from the task and from the train record itself, whether
one such write is allowed. It never takes the caller's word for what the train did.

Allowed, and nothing else:

* ``committed`` to ``pr``: the train is open and carries this task's commit, and the evidence names its pull request;
* ``pr`` to ``merged-main``: the train's one merge is recorded, and the evidence names it;
* ``pr`` to ``committed``, with a reason: the train is not merged and the task is off it. A task that rides a later train by
  now is not sent back by an earlier one;
* a worklog line on a task that is on the named train, or that waits in the queue.

No deploy state, no close, no other field, no other record, and no evidence but the few keys of each move. The record is
read before the write, not with it: the checkout service holds the train's own claim (``working_until``) while it moves
tasks, so no other call changes the train in between.

The checkout service also checks who holds the conductor's seat, and runs the commit rule and the required checks of each
task before it asks for merged-main. On the line of a waiting task the conductor is written as it was given: the queue names
none to compare it with.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Mapping, Optional, Tuple

#: The same name as checkout_service/desk_train.py ACTOR.
ACTOR = "system:train"

logger = logging.getLogger(__name__)

Refusal = Tuple[int, str, str]

#: The moves, and the evidence each may carry. The merge evidence that is stored comes from the train record.
MOVES: Dict[Tuple[str, str], frozenset] = {
    ("committed", "pr"): frozenset({"pr_id", "pr_url"}),
    ("pr", "merged-main"): frozenset({"pr_id", "merged_at", "merge_sha"}),
    ("pr", "committed"): frozenset({"revert_reason"}),
}


class TrainReadFailed(Exception):
    """The train record could not be read, which is not the same as 'there is no such train'."""


def claims_to_be(body: Optional[Mapping[str, Any]]) -> bool:
    """True when a write gives the reserved name as its provider or its channel."""
    body = body if isinstance(body, Mapping) else {}
    source = body.get("write_source") if isinstance(body.get("write_source"), Mapping) else {}
    return any(str(v or "").strip().lower() == ACTOR for v in (body.get("provider"), source.get("provider"), source.get("channel")))


def _read(ddb: Any, table: str, pk: str) -> Optional[Dict[str, Any]]:
    try:
        item = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
        doc = json.loads(item["doc"]["S"]) if item else None
    except Exception as exc:  # noqa: BLE001
        code = ((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code") or type(exc).__name__
        logger.error("[TRAIN] error=read_failed table=%s code=%s", table, code)  # a denied read stays denied: say which it is
        raise TrainReadFailed(type(exc).__name__) from exc
    return doc if isinstance(doc, dict) else None


def _no(message: str) -> Refusal:
    return 403, "TRAIN_ACTOR_REFUSED", f"The train actor may not write this: {message}."


def _lane_on(ddb: Any, table: str, body: Mapping[str, Any], project_id: str, task_id: str) -> Tuple[Optional[Refusal], Dict[str, Any], Dict[str, Any]]:
    """(refusal, train, lane) for the train the write names."""
    train_id = str(body.get("train_id") or "").strip()
    if not train_id:
        return _no("it names no train"), {}, {}
    train = _read(ddb, table, f"TRAIN#{train_id}")
    if not train:
        return _no(f"there is no train {train_id}"), {}, {}
    if not body.get("conductor_session") or body["conductor_session"] != train.get("conductor_session"):
        return _no(f"it does not name the conductor of train {train_id}"), {}, {}
    lane = next((x for x in train.get("lanes") or [] if x.get("task_id") == task_id and x.get("project_id") == project_id), None)
    if lane is None:
        return _no(f"{task_id} is not on train {train_id}"), {}, {}
    return None, train, lane


def judge_status(ddb: Any, table: str, body: Mapping[str, Any], task: Mapping[str, Any], project_id: str, task_id: str) -> Tuple[Optional[Refusal], Dict[str, Any]]:
    """(why this status write is refused or None, the evidence to write with it)."""
    now, target = str(task.get("status") or "").strip().lower(), body.get("value")
    allowed = MOVES.get((now, target)) if isinstance(target, str) else None
    if allowed is None:
        return _no(f"it does not move a task from {now or 'an unknown status'} to {str(target)[:40] or 'nothing'}"), {}
    evidence = body.get("transition_evidence")
    evidence = dict(evidence) if isinstance(evidence, Mapping) else {}
    if set(evidence) - allowed:
        return _no(f"the evidence of this move holds only {', '.join(sorted(allowed))}"), {}
    refused, train, lane = _lane_on(ddb, table, body, project_id, task_id)
    if refused:
        return refused, {}
    train_id, merge = body["train_id"], train.get("merge") or {}
    merge_sha = merge.get("merge_sha")
    if target != "merged-main":
        rides = _read(ddb, table, f"TRAIN_TASK#{task_id}") or {}
        if rides.get("state") != "riding" or rides.get("train_id") != train_id:
            return _no(f"{task_id} does not ride train {train_id} now"), {}
    if target == "committed":
        if merge_sha:
            return _no(f"train {train_id} is merged, so {task_id} does not go back"), {}
        if lane.get("result") == "merged" and train.get("state") != "abandoned":
            return _no(f"{task_id} is still on train {train_id}"), {}
        return (None if str(evidence.get("revert_reason") or "").strip() else _no("a task goes back only with a reason")), evidence
    if lane.get("result") != "merged":
        return _no(f"the branch of train {train_id} does not carry {task_id}"), {}
    if not lane.get("commit_sha") or str(task.get("commit_sha") or "").lower() != str(lane["commit_sha"]).lower():
        return _no(f"train {train_id} carries another commit than the one recorded on {task_id}"), {}
    if not train.get("pr_number") or str(evidence.get("pr_id") or "") != str(train["pr_number"]):
        return _no(f"the evidence does not name the pull request of train {train_id}"), {}
    if target == "pr":
        return (None if train.get("state") == "open" else _no(f"train {train_id} is not open")), evidence
    if not merge_sha:
        return _no(f"train {train_id} is not merged"), {}
    if evidence.get("merge_sha") != merge_sha or evidence.get("merged_at") != merge.get("merged_at"):
        return _no(f"the evidence does not name the merge of train {train_id}"), {}
    evidence["merge_evidence"] = {"pr_id": train["pr_number"], "merged_at": merge.get("merged_at"), "merge_commit_sha": merge_sha, "train_id": train_id}
    return None, evidence


def log_refusal(ddb: Any, table: str, body: Mapping[str, Any], project_id: str, task_id: str) -> Optional[Refusal]:
    """Why this worklog line is refused, or None."""
    if "[TRAIN-" not in str(body.get("description") or "")[:40]:
        return _no("a line of its own starts with a [TRAIN-...] tag")
    if body.get("train_id"):
        return _lane_on(ddb, table, body, project_id, task_id)[0]
    waiting = _read(ddb, table, f"TRAIN_TASK#{task_id}") or {}
    if waiting.get("state") != "queued" or waiting.get("project_id") != project_id or not body.get("conductor_session"):
        return _no(f"{task_id} is on no train and in no queue")
    return None


def suffix(body: Mapping[str, Any]) -> str:
    """What the history line of such a write ends with."""
    return f" [train {body.get('train_id')}, conductor {body.get('conductor_session')}]"
