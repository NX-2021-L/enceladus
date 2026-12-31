"""ENC-TSK-V53 (ENC-PLN-118 lane I): the seven train actions on the MCP server (BRD DOC-90586B972525).

No network, no AWS, no credential: the routes are fakes, except in the last part, where the checkout service's own code
answers, so that the two sides cannot disagree on a name.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import re
import sys
from pathlib import Path

import pytest

SERVER_DIR = Path(__file__).resolve().parent
LAMBDA = SERVER_DIR.parents[1] / "backend" / "lambda"
SHARED = LAMBDA / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import desk_train as dt  # noqa: E402
from mcp_server import desk_write as dw  # noqa: E402
from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS  # noqa: E402
from mcp_server.actions import ActionFeatureFlags, build_action_registries  # noqa: E402
from mcp_server.code_read import SnapshotTimeout  # noqa: E402

REPO, TASK, PLAN, SES = "NX-2021-L/trains-test", "ENC-TSK-V53", "ENC-PLN-118", "ENC-SES-1NJ"
SCI, GOV, SHA = "SCI-" + "0" * 32, "g" * 64, "b" * 40
WHO = {"provider": SES, "sci": SCI, "governance_hash": GOV}
STATEMENT = {"command": "pytest -q", "exit_code": 0, "ran_at": "2026-12-31T08:00:00Z", "commit_sha": SHA}

#: A full call of each action.
CALLS = {
    "github.train.board": {"record_id": TASK, **WHO, "test_statement": STATEMENT, "urgent": True},
    "github.train.leave": {"record_id": TASK, **WHO},
    "github.train.seat": {"record_id": PLAN, **WHO, "repo": REPO, "merge_clerk": "ENC-SES-1NK"},
    "github.train.depart": {"record_id": PLAN, **WHO, "repo": REPO, "preview": True, "ride_together": {"task_ids": ["A", "B"], "reason": "r"}, "accept_merges": [SHA], "io_word": True},
    "github.train.drop": {"record_id": PLAN, **WHO, "repo": REPO, "task_ids": [TASK], "reason": "its test fails", "failing_path": "a/test_b.py"},
    "github.train.merge": {"record_id": PLAN, **WHO, "repo": REPO, "pr_number": 7, "io_word": True, "head_sha": SHA},
}


def fake_parse(record_id):
    try:
        prefix, kind, _ = record_id.split("-", 2)
        return {"ENC": "enceladus"}[prefix], {"TSK": "task", "PLN": "plan"}[kind], record_id
    except (ValueError, KeyError):
        raise ValueError("not a record id") from None


class Post:
    def __init__(self, answer=(200, {"success": True})):
        self.calls, self.answer = [], answer

    def __call__(self, path, payload, timeout):
        self.calls.append((path, payload, timeout))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def write(self, action, args):
        return dt.TrainWriteClient(post=self, parse_record_id=fake_parse).write(action, args)


def refused(code, message="the route says no", status=409, **details):
    return status, {"success": False, "error": message, "error_envelope": {"code": code, "message": message, "details": {"verb": "train_x", "code": code, **details}}}


def wrong(action, change):
    """The refusal of a call that must never reach the route."""
    post = Post()
    args = {**CALLS[action], **change}
    out = post.write(action, {k: v for k, v in args.items() if v is not ...})
    assert post.calls == [] and out["success"] is False
    return out["error"]


@pytest.mark.parametrize("action", sorted(CALLS))
def test_each_write_is_one_post_with_every_argument_passed_on(action):
    post = Post()
    assert post.write(action, CALLS[action])["success"] is True
    (path, payload, timeout), = post.calls
    kind = "task" if action in dt.BUILDER_ACTIONS else "plan"
    assert path == f"/enceladus/{kind}/{CALLS[action]['record_id']}/{dt.VERBS[action]}"
    assert payload == {{"preview": "dry_run"}.get(k, k): v for k, v in CALLS[action].items() if k != "record_id"}
    assert timeout <= 28


def test_status_is_one_get():
    calls = []

    def fetch(path, query, timeout):
        calls.append((path, query))
        return 200, {"success": True, "queue": []}

    assert dt.TrainReadClient(fetch).read({"repo": REPO, "train_id": "NX#12"})["success"] is True
    assert calls == [("/trains/status", {"repo": REPO, "train_id": "NX#12"})]


@pytest.mark.parametrize("action,change,says", [
    ("github.train.board", {"record_id": PLAN}, "must be a task"),
    ("github.train.seat", {"record_id": TASK}, "must be a plan"),
    ("github.train.depart", {"record_id": ...}, "must be a plan"),
    ("github.train.depart", {"record_id": "nonsense"}, "must be a plan"),
    ("github.train.depart", {"repo": ...}, "repo is required"),
    ("github.train.depart", {"repo": "not a repo"}, "repo is required"),
    ("github.train.leave", {"sci": ...}, "sci is required"),
    ("github.train.leave", {"provider": " "}, "provider is required"),
    ("github.train.board", {"test_statement": "it passed"}, "test_statement must be an object"),
    ("github.train.board", {"urgent": "yes"}, "urgent must be true or false"),
    ("github.train.drop", {"task_ids": TASK}, "task_ids must be a list"),
    ("github.train.drop", {"task_ids": []}, "task_ids must be a list"),
    ("github.train.depart", {"io_word": ...}, "accept_merges is sent only with io_word true"),
    ("github.train.depart", {"accept_merges": ...}, "io_word is sent here only with accept_merges"),
    ("github.train.merge", {"pr_number": ...}, "pr_number is required"),
    ("github.train.merge", {"head_sha": ...}, "head_sha"),
    ("github.train.merge", {"head_sha": "abc"}, "head_sha"),
    ("github.train.merge", {"io_word": "io said so"}, "io_word must be true or false"),
])
def test_a_wrong_shape_is_refused_before_a_call_is_spent(action, change, says):
    error = wrong(action, change)
    assert error["code"] == "INVALID_INPUT" and says in error["message"] and "Nothing was written" in error["message"]


def test_a_merge_without_a_word_and_a_boarding_without_a_statement_name_what_is_missing():
    for word in (..., False):
        error = wrong("github.train.merge", {"io_word": word, "head_sha": ...})
        assert error["code"] == "IO_WORD_REQUIRED" and error["details"]["next_step_owner"] == "io"
    assert wrong("github.train.board", {"test_statement": ...})["code"] == "TEST_STATEMENT_REQUIRED"


def test_an_unknown_argument_is_named_with_a_hint_and_never_echoed_when_odd():
    error = wrong("github.train.drop", {"lanes": [TASK]})
    assert error["code"] == "UNKNOWN_ARGUMENT" and "did you mean 'task_ids'" in error["message"]
    token = "ghs_" + "Ab1" * 12
    assert token not in json.dumps(wrong("github.train.leave", {token: 1}))
    out = dt.TrainReadClient(fetch=lambda *a: pytest.fail("called")).read({"repo": REPO, "plan_id": PLAN})
    assert out["error"]["code"] == "UNKNOWN_ARGUMENT"


@pytest.mark.parametrize("action", sorted(CALLS))
def test_an_answer_that_did_not_arrive_is_sent_once_and_says_how_to_go_on(action):
    for answer in (dw.WriteOutcomeUnknown(), (503, {"message": "Service Unavailable"}), (200, {})):
        post = Post(answer)
        out = post.write(action, CALLS[action])
        assert len(post.calls) == 1 and out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN"
        assert "github.train.status" in out["error"]["details"]["next_step"] and "github.pr.status" not in json.dumps(out)


def test_a_read_that_did_not_arrive_is_never_outcome_unknown():
    def late(*_):
        raise SnapshotTimeout()

    for fetch in (late, lambda *_: (503, {"message": "Service Unavailable"}), lambda *_: (200, {})):
        out = dt.TrainReadClient(fetch=fetch).read({"repo": REPO})
        assert out["error"]["code"] == "TRAIN_STATE_UNAVAILABLE"


def test_a_refusal_shows_one_next_step_the_routes_own_when_it_sent_one():
    message = "The seat is held by ENC-SES-1AA. Ask it."
    out = Post(refused("NOT_CONDUCTOR", message, next_step="Ask it.", seat_holder="ENC-SES-1AA")).write("github.train.depart", CALLS["github.train.depart"])
    error = out["error"]
    assert error["message"].startswith(message) and "Next step (" not in error["message"] and "Rule: " in error["message"]
    assert error["details"]["next_step"] == "Ask it." and error["details"]["seat_holder"] == "ENC-SES-1AA"
    out = Post(refused("HEAD_MOVED", "the head moved")).write("github.train.merge", CALLS["github.train.merge"])
    assert out["error"]["message"].count("Next step (") == 1 and "show io the head" in out["error"]["details"]["next_step"]
    assert "github.pr.merge" not in out["error"]["message"]


def test_a_tasks_title_comes_through_and_a_pull_requests_does_not():
    lane = {"task_id": TASK, "title": "Fix the thing"}
    out = dt.TrainReadClient(fetch=lambda *_: (200, {"success": True, "queue": [lane], "train": {"lanes": [lane], "title": "x", "body": "y"}})).read({"repo": REPO})
    assert out["queue"] == [{"task_id": TASK, "task_title": "Fix the thing"}] and out["train"] == {"lanes": out["queue"]}


# ---------------------------------------------------------------------------------------------------- registry and schema

def test_every_action_is_registered_with_the_arguments_the_client_takes():
    search, _, execute = [build_action_registries(ActionFeatureFlags(True, True, True, True, True))[i] for i in range(3)]
    everything = {**search, **execute}
    for action, accepted in dt.ACCEPTED_ARGS.items():
        entry = everything[action]
        tool = entry["tool"] if isinstance(entry, dict) else entry.tool
        schema = ACTION_INPUT_SCHEMAS[tool]
        assert set(schema["properties"]) == set(accepted), action
        assert set(schema["required"]) <= set(accepted)
    assert dt.STATUS in search and dt.STATUS not in execute
    assert not [a for a in everything if "train" in a and a not in dt.ACCEPTED_ARGS]  # no land, and nothing that turns trains on


def test_the_preview_has_a_name_the_execute_tool_does_not_answer_itself():
    """ENC-TSK-V59: execute answers a call with a true dry_run itself, so no train action may name its preview that."""
    assert not [a for a, accepted in dt.ACCEPTED_ARGS.items() if "dry_run" in accepted]
    for action in ("github.train.depart", "github.train.drop"):
        args = {"record_id": PLAN, **WHO, "repo": REPO, "preview": True}
        post = Post()
        post.write(action, args)
        assert post.calls[0][1]["dry_run"] is True and "preview" not in post.calls[0][1]
    assert "did you mean 'preview'" in wrong("github.train.depart", {"dry_run": False})["message"]


# ------------------------------------------------------------------------------------- against the checkout service's code

@pytest.fixture(scope="module")
def route():
    sys.path.insert(0, str(LAMBDA / "checkout_service"))
    try:
        yield importlib.import_module("desk_train")
    finally:
        sys.path.remove(str(LAMBDA / "checkout_service"))


def test_the_verbs_are_the_routes_verbs(route):
    assert {dt.VERBS[a] for a in dt.BUILDER_ACTIONS} == set(route.TASK_VERBS)
    assert {dt.VERBS[a] for a in dt.CONDUCTOR_ACTIONS} == set(route.PLAN_VERBS)


def test_every_argument_is_one_the_route_reads_and_none_is_missing(route):
    source = Path(route.__file__).read_text(encoding="utf-8")
    read = set(re.findall(r'(?:body|query)(?:\.get\(|\[)"([a-z_]+)"', source))
    read -= {"commits", "ahead_by", "behind_by", "error_envelope", "code", "error", "message"}  # answers of GitHub and the tracker
    read |= {"bisect", "rebuild", "abandon", "task_ids"}  # read by name from one list of choices
    offered = {dt._ROUTE_NAMES.get(a, a) for accepted in dt.ACCEPTED_ARGS.values() for a in accepted} - {"record_id"}
    assert offered - read <= {"pr_number", "head_sha"}  # read by the pull request verbs' own helpers
    assert read - offered == set()


def test_each_refusal_owner_agrees_with_the_routes(route):
    for code, (_, owner, _) in route.REFUSALS.items():
        assert (dt.rule_of(code)[1] == "io") == (owner == route.IO), code
