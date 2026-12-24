"""ENC-TSK-T66-0O: github.commit.create on the MCP server (BRD DOC-DAA271DB76AF 3.2, io's ask).

A thin client of the checkout-service route desk_commit.py. No network, no AWS, no credential: the route is a fake.

What these tests hold:

* the arguments the action accepts, with a hint at the likely intended name for a wrong one, before any call is spent;
* provider, sci and governance_hash go to the route untouched; a request over the transport's size is refused here;
* the route's refusals come back with their code and words plus the rule and the next step, and the limits are named;
* the limits stated here are the route's own (a test reads backend/lambda/checkout_service/desk_commit.py);
* the echo of an execute step never carries file content or the commit message, while the call itself keeps both;
* no response carries a token-shaped value.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import desk_write as dw  # noqa: E402
from mcp_server.meta_support import echo_arguments  # noqa: E402

ACTION = "github.commit.create"
TASK = "ENC-TSK-T66-0O"
SES = "ENC-SES-1FT"
SCI = "SCI-" + "0" * 32
GOV = "g" * 64
SHA = "a" * 40
ROUTE_SRC = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "checkout_service" / "desk_commit.py"


def fake_parse(record_id):
    try:
        prefix, kind, rest = record_id.split("-", 2)
        return {"ENC": "enceladus", "DVP": "devops"}[prefix], {"TSK": "task", "ISS": "issue"}[kind], record_id
    except (ValueError, KeyError):
        raise ValueError("not a record id") from None


class Route:
    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer if answer is not None else (200, {"success": True, "verb": "commit_create", "commit_sha": "b" * 40})

    def __call__(self, path, payload, timeout):
        self.calls.append((path, dict(payload), timeout))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def client(self):
        return dw.DeskWriteClient(post=self, parse_record_id=fake_parse)


def args(**over):
    a = {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-x",
         "base_sha": SHA, "message": "Add a thing", "files": [{"path": "a.txt", "content": "hello\n"}]}
    a.update(over)
    return a


def refused(rt, out, code):
    assert out["success"] is False and out["error"]["code"] == code, out
    assert rt.calls == [], "no call may be spent"
    return out["error"]


def test_a_good_call_posts_once_to_the_commit_route_with_the_caller_values_untouched():
    rt = Route()
    out = rt.client().write(ACTION, args())
    assert out["success"] is True and out["commit_sha"] == "b" * 40
    assert len(rt.calls) == 1
    path, payload, timeout = rt.calls[0]
    assert path == f"/enceladus/task/{TASK}/commit_create" and timeout == 27.0
    assert payload == {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-x", "base_sha": SHA,
                       "message": "Add a thing", "files": [{"path": "a.txt", "content": "hello\n"}]}


def test_the_values_the_server_judges_are_passed_as_given():
    rt = Route()
    rt.client().write(ACTION, args(provider="ENC-SES-0NOTLIVE", sci="not-a-sci", governance_hash="stale", branch="main", base_sha="zz"))
    payload = rt.calls[0][1]
    assert (payload["provider"], payload["sci"], payload["governance_hash"], payload["branch"], payload["base_sha"]) == (
        "ENC-SES-0NOTLIVE", "not-a-sci", "stale", "main", "zz")  # the route refuses a branch that is not agent/*; this layer does not guess


def test_revert_of_goes_in_place_of_files_and_message_is_then_optional():
    rt = Route()
    a = args(revert_of="c" * 40)
    a.pop("files")
    a.pop("message")
    rt.client().write(ACTION, a)
    payload = rt.calls[0][1]
    assert payload["revert_of"] == "c" * 40 and "files" not in payload and "message" not in payload


@pytest.mark.parametrize("name", ["record_id", "provider", "sci", "branch", "base_sha"])
def test_required_arguments_are_checked_before_any_call(name):
    rt = Route()
    a = args()
    a.pop(name)
    err = refused(rt, rt.client().write(ACTION, a), "INVALID_INPUT")
    assert name in err["message"]


@pytest.mark.parametrize("over,needle", [
    ({"revert_of": "c" * 40}, "not both"),
    ({"files": None}, "send files"),
    ({"files": "x"}, "must be a list"),
    ({"message": None}, "message is required"),
    ({"message": "  "}, "message must be"),
    ({"revert_of": 5, "files": None}, "revert_of must be"),
    ({"branch": 5}, "branch is required"),
    ({"base_sha": ""}, "base_sha is required"),
])
def test_a_malformed_shape_is_refused_before_any_call(over, needle):
    rt = Route()
    a = args(**{k: v for k, v in over.items()})
    for k, v in over.items():
        if v is None:
            a.pop(k, None)
    err = refused(rt, rt.client().write(ACTION, a), "INVALID_INPUT")
    assert needle in err["message"]


def test_an_unknown_argument_is_refused_with_a_hint_before_any_call():
    for wrong, hint in (("sha", "base_sha"), ("base", "base_sha"), ("ref", "branch"), ("msg", "message"), ("content", "files"),
                        ("revert", "revert_of"), ("session_id", "provider"), ("task_id", "record_id"), ("force", "base_sha")):
        rt = Route()
        err = refused(rt, rt.client().write(ACTION, args(**{wrong: "x"})), "UNKNOWN_ARGUMENT")
        assert f"did you mean '{hint}'" in err["message"], (wrong, err["message"])


def test_the_pull_request_actions_keep_their_own_hints():
    rt = Route()
    out = rt.client().write("github.pr.merge", {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV, "pr_number": 1, "branch": "x"})
    assert "did you mean 'record_id'" in out["error"]["message"]


def test_a_request_over_the_transport_size_is_refused_here_and_not_sent():
    rt = Route()
    big = "x" * (dw.COMMIT_MAX_REQUEST_BYTES + 10)
    err = refused(rt, rt.client().write(ACTION, args(files=[{"path": "big.txt", "content": big}])), "REQUEST_TOO_LARGE")
    assert "MiB" in err["message"] and "Nothing was sent" in err["message"]


def test_the_limits_stated_here_are_the_routes_own():
    src = ROUTE_SRC.read_text()

    def const(name):
        m = re.search(rf"^{name} = (.+)$", src, re.M)
        assert m, name
        return eval(m.group(1), {})  # noqa: S307 - literals and * of literals in our own file

    assert dw.COMMIT_MAX_FILES == const("MAX_FILES")
    assert dw.COMMIT_MAX_FILE_BYTES == const("MAX_FILE_BYTES")
    assert dw.COMMIT_MAX_TOTAL_BYTES == const("MAX_TOTAL_BYTES")
    assert dw.COMMIT_MAX_REVERT_PATHS == const("MAX_REVERT_PATHS")
    # the same words, so the action description and the route's refusal never disagree
    sys.path.insert(0, str(ROUTE_SRC.parent))
    try:
        import desk_commit as route
    finally:
        sys.path.remove(str(ROUTE_SRC.parent))
    assert dw.COMMIT_LIMITS_TEXT == route.LIMITS_TEXT
    assert dw.COMMIT_LIMITS_TEXT.startswith("at most 50 files per call, 512 KiB per file and 2 MiB in all")
    assert dw.COMMIT_MAX_REQUEST_BYTES > dw.COMMIT_MAX_TOTAL_BYTES * 4 // 3  # base64 of the largest legal request fits


def envelope(code, message, status=409, **details):
    details = dict(details)
    details.setdefault("verb", "commit_create")
    body = {"success": False, "error": message,
            "error_envelope": {"code": code, "message": message, "retryable": False, "details": dict(details)}}
    body.update(details)
    return status, body


@pytest.mark.parametrize("code,status,needle", [
    ("HEAD_MOVED", 409, "never forces a ref"),
    ("BRANCH_NOT_ALLOWED", 403, "agent/*"),
    ("WORKFLOW_PATH_REFUSED", 403, ".github/workflows"),
    ("SECRET_PATTERN_REFUSED", 422, "secret patterns"),
    ("TOO_MANY_FILES", 413, "at most 50 files"),
    ("FILE_TOO_LARGE", 413, "512 KiB"),
    ("REQUEST_TOO_LARGE", 413, "2 MiB"),
    ("NOT_AT_COMMIT_STAGE", 409, "coding-complete"),
    ("BASE_NOT_ON_WORKING_BRANCH", 422, "code.tree"),
    ("REVERT_CONFLICT", 409, "send the corrected files"),
    ("DEADLINE_EXCEEDED", 504, "at most 50 files"),
    ("COMMIT_OUTCOME_UNKNOWN", 502, "Read the branch tip"),
])
def test_the_routes_refusals_come_back_with_their_code_the_rule_and_the_next_step(code, status, needle):
    rt = Route(envelope(code, "the route's words", status, paths=["x.txt"], branch_tip="d" * 40, path="a.txt"))
    out = rt.client().write(ACTION, args())
    err = out["error"]
    assert out["success"] is False and err["code"] == code and err["status"] == status
    assert "the route's words" in err["message"] and "Rule:" in err["message"] and "Next step" in err["message"]
    assert needle in err["message"], err["message"]
    d = err["details"]
    if code == "REVERT_CONFLICT":
        assert d["paths"] == ["x.txt"]
    if code == "HEAD_MOVED":
        assert d["branch_tip"] == "d" * 40


def test_head_moved_keeps_its_merge_wording_for_the_pull_request_actions():
    rt = Route(envelope("HEAD_MOVED", "m", 409, verb="pr_merge"))
    err = rt.client().write("github.pr.merge", {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV, "pr_number": 3})["error"]
    assert "nothing was merged" in err["message"] and "never forces a ref" not in err["message"]


def test_an_answer_that_never_came_is_an_unknown_outcome_and_is_not_repeated():
    rt = Route(dw.WriteOutcomeUnknown())
    out = rt.client().write(ACTION, args())
    assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN" and len(rt.calls) == 1


def test_a_success_never_carries_a_token_shaped_value():
    token = "ghs_" + "Ab1" * 12
    rt = Route((200, {"success": True, "verb": "commit_create", "commit_sha": "b" * 40, "token": token, "note": "x " + token}))
    text = json.dumps(rt.client().write(ACTION, args()))
    assert token not in text and "b" * 40 in text


# ----------------------------------------------------------------------------------- the echo and the registry


def test_the_echo_of_a_step_keeps_names_and_sizes_and_drops_content_and_the_message():
    full = args(files=[
        {"path": "a.txt", "content": "private words\n"},
        {"path": "b.bin", "content_base64": "AAEC", "mode": "100755"},
        {"path": "c.txt", "delete": True},
        "junk",
    ], message="a private sentence")
    echo = echo_arguments("github_commit_create", full)
    text = json.dumps(echo)
    assert "private" not in text and "AAEC" not in text
    assert echo["files"] == [
        {"path": "a.txt", "content_chars": 14}, {"path": "b.bin", "content_base64_chars": 4, "mode": "100755"},
        {"path": "c.txt", "delete": True}, "(not an object)",
    ]
    assert echo["message"] == {"chars": 18} and echo["branch"] == full["branch"] and echo["base_sha"] == SHA
    assert full["files"][0]["content"] == "private words\n" and full["message"] == "a private sentence"  # the call is untouched


def test_other_tools_echo_exactly_as_before():
    a = {"description": "x", "files": [{"path": "p", "content": "kept"}]}
    assert echo_arguments("tracker_set", a) is a
    assert echo_arguments("github_commit_create", None) is None


@pytest.fixture
def server():
    import server as srv

    return srv


def test_the_action_is_registered_under_execute_with_a_governance_hash(server):
    assert ACTION in dw.DESK_WRITE_ACTIONS
    entry = server._EXECUTE_ACTIONS[ACTION]
    assert entry["requires_governance_hash"] is True and entry["annotations"]["readOnlyHint"] is False
    assert entry["annotations"]["idempotentHint"] is False
    assert entry["tool"] == "github_commit_create" and entry["tool"] in server._TOOL_HANDLERS and entry["tool"] in server.WRITE_AUDIT_TOOLS
    assert ACTION not in server._SEARCH_ACTIONS


def test_the_schema_names_the_limits_and_requires_what_the_client_requires(server):
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS

    schema = ACTION_INPUT_SCHEMAS["github_commit_create"]
    common = {"governance_hash", "record_id", "provider", "sci", "branch", "base_sha"}
    assert [set(c["required"]) for c in schema["anyOf"]] == [common | {"files"}, common | {"revert_of"}]
    assert set(schema["properties"]) == set(dw.ACCEPTED_ARGS[ACTION])
    files = schema["properties"]["files"]
    assert "at most 50 files per call" in files["description"] and "512 KiB per file" in files["description"]
    assert files["items"]["properties"]["mode"]["enum"] == ["100644", "100755"]
    assert "forced" in schema["properties"]["branch"]["description"] or "never forced" in schema["properties"]["branch"]["description"]


def test_the_handler_goes_through_the_desk_client_and_never_forwards_a_missing_governance_hash(server, monkeypatch):
    import asyncio

    seen = {}

    def fake_post(path, payload, timeout):
        seen["path"] = path
        return 200, {"success": True, "verb": "commit_create", "commit_sha": "e" * 40}

    monkeypatch.setattr(server, "_desk_write_request", fake_post)
    monkeypatch.setattr(server, "_parse_record_id", fake_parse)
    monkeypatch.setattr(server, "_require_governance_hash_envelope", lambda _a: None)
    out = asyncio.run(server._github_commit_create(args()))
    assert "e" * 40 in out[0].text and seen["path"].endswith("/commit_create")
    seen.clear()
    monkeypatch.setattr(server, "_require_governance_hash_envelope", lambda a: {"success": False, "error": {"code": "GOVERNANCE_STALE"}})
    out = asyncio.run(server._github_commit_create(args(governance_hash="stale")))
    assert not seen and "GOVERNANCE_STALE" in out[0].text


def test_an_execute_step_echoes_names_and_sizes_never_content_and_the_handler_still_gets_everything(server, monkeypatch):
    import asyncio

    secret_words = "words that must not be echoed"
    seen = {}

    async def handler(a):
        seen["args"] = a
        return server._result_text({"success": True, "verb": "commit_create", "commit_sha": "f" * 40})

    monkeypatch.setitem(server._TOOL_HANDLERS, "github_commit_create", handler)
    monkeypatch.setattr(server, "_current_governance_hash_for_validation", lambda provided: provided)
    steps = [{"action": ACTION, "arguments": args(files=[{"path": "a.txt", "content": secret_words}], message="a commit sentence")}]
    for dry in (True, False):
        seen.clear()
        raw = asyncio.run(server.call_tool("execute", {"dry_run": dry, "steps": steps}))[0].text
        assert secret_words not in raw and "a commit sentence" not in raw, dry
        payload = json.loads(raw)
        assert payload["success"] is True, payload
        text = json.dumps(payload)
        assert '"content_chars": %d' % len(secret_words) in text
        if not dry:
            assert seen["args"]["files"][0]["content"] == secret_words and seen["args"]["message"] == "a commit sentence"
            assert "f" * 40 in raw
