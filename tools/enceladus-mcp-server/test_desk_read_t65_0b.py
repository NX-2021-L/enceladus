"""ENC-TSK-T65-0B: the four pull request desk reads on the MCP server (BRD DOC-DAA271DB76AF 5.4, surface S2).

No network, no AWS, no credential: the desk route (github_integration, ENC-TSK-T65-0A) is a fake.
"""
from __future__ import annotations

import asyncio
import json
import socket
import sys
import urllib.error
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import code_read as cr  # noqa: E402
from mcp_server import desk_read as dr  # noqa: E402

REPO = "NX-2021-L/enceladus"
SHA = "b" * 40

PR_STATUS = {
    "success": True, "repo": REPO, "number": 12, "state": "open", "draft": False, "base": "v4/main",
    "head": {"ref": "agent/x", "sha": SHA}, "mergeable": True, "mergeable_state": "clean", "behind": False,
    "runs": [{"run_id": 1, "workflow": "CI", "status": "completed", "conclusion": "success", "superseded": False}],
    "latest_by_workflow": {"workflows": 1, "failing": 0, "in_progress": 0, "succeeded": 1},
    "runs_total": 1, "runs_complete": True, "content_withheld": False, "title": "ENC-TSK-T65-0B: x",
}
VALID = {
    "github.pr.status": {"repo": REPO, "number": 12},
    "github.pr.list": {"repo": REPO},
    "github.ci.failure": {"repo": REPO, "number": 12},
    "github.deploy.status": {"repo": REPO, "ref": "v4/main"},
}


class Fake:
    def __init__(self):
        self.calls = []
        self.answer = (200, dict(PR_STATUS))

    def __call__(self, path, query, timeout):
        self.calls.append((path, dict(query), timeout))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def client(self):
        return dr.DeskReadClient(fetch=self)


@pytest.fixture
def fk():
    return Fake()


# --------------------------------------------------------------- the four calls


@pytest.mark.parametrize(
    "action,path",
    [("github.pr.status", "/pr/status"), ("github.pr.list", "/pr/list"), ("github.ci.failure", "/ci/failure"), ("github.deploy.status", "/deploy/status")],
)
def test_each_action_makes_one_get_on_its_route_with_the_checked_arguments(fk, action, path):
    out = fk.client().read(action, VALID[action])
    assert out["success"] is True
    assert len(fk.calls) == 1
    got_path, query, timeout = fk.calls[0]
    assert got_path == path and query["repo"] == REPO
    assert timeout < 30  # the MCP function has 30 s
    assert all(isinstance(v, str) for v in query.values())


def test_the_routes_body_is_passed_on_unchanged_apart_from_status_keys(fk):
    body = dict(PR_STATUS, status=200, statusCode=200)
    fk.answer = (200, body)
    out = fk.client().read("github.pr.status", VALID["github.pr.status"])
    assert "status" not in out and "statusCode" not in out
    for key in ("state", "base", "head", "mergeable", "runs", "latest_by_workflow", "runs_complete"):
        assert out[key] == PR_STATUS[key]


def test_a_failure_digest_passes_log_annotations_and_the_withheld_flag(fk):
    fk.answer = (200, {
        "success": True, "repo": REPO, "number": 12, "failing": True,
        "run": {"run_id": 9, "workflow": "CI", "conclusion": "failure"},
        "failing_job": {"id": 5, "name": "Unit tests", "conclusion": "failure"},
        "failing_step": {"number": 7, "name": "pytest", "conclusion": "failure"},
        "log": {"text": "E   assert 1 == 2\n", "lines": 1, "bytes": 17, "truncated": False},
        "annotations": [{"level": "error", "text": "x"}], "annotations_source": "job log", "content_withheld": False,
    })
    out = fk.client().read("github.ci.failure", {"repo": REPO, "run_id": 9})
    assert fk.calls[0][1] == {"repo": REPO, "run_id": "9"}
    assert out["failing_step"]["name"] == "pytest" and out["log"]["text"].startswith("E   assert")


def test_a_repo_that_keeps_the_desk_but_lost_its_read_is_answered_with_names_only_as_the_route_gave_it(fk):
    fk.answer = (200, {"success": True, "repo": REPO, "failing": True, "failing_job": {"name": "Unit tests"}, "failing_step": {"name": "pytest"}, "log": None, "annotations": [], "content_withheld": True})
    out = fk.client().read("github.ci.failure", {"repo": REPO, "number": 3})
    assert out["content_withheld"] is True and out["log"] is None and out["failing_job"]["name"] == "Unit tests"


# --------------------------------------------------------------- tokens (T-5)


def test_token_shaped_text_in_a_log_is_redacted_a_second_time(fk):
    secret = "ghs_" + "Ab1Cd2Ef" * 5
    fk.answer = (200, {"success": True, "repo": REPO, "log": {"text": f"+ curl -H 'Authorization: Bearer {secret}'\nAKIA{'C' * 16}\n"}, "token": "x", "location": "s3://b/k"})
    out = fk.client().read("github.ci.failure", {"repo": REPO, "number": 1})
    blob = json.dumps(out)
    assert secret not in blob and "AKIA" + "C" * 16 not in blob
    assert "token" not in out and "location" not in out
    assert out["redacted_token_matches"] >= 2


# --------------------------------------------------------------- unknown arguments (ENC-ISS-940)


@pytest.mark.parametrize(
    "action,extra,hint",
    [
        ("github.pr.status", {"pr_number": 12}, "did you mean 'number'?"),
        ("github.pr.status", {"pull_request": 12}, "did you mean 'number'?"),
        ("github.pr.list", {"state": "closed"}, None),
        ("github.ci.failure", {"run": 5}, "did you mean 'run_id'?"),
        ("github.deploy.status", {"branch": "v4/main"}, "did you mean 'ref'?"),
    ],
)
def test_an_unknown_argument_is_refused_before_any_call_naming_it_and_the_accepted_names(fk, action, extra, hint):
    args = dict(VALID[action])
    args.update(extra)
    out = fk.client().read(action, args)
    err = out["error"]
    assert out["success"] is False and err["code"] == "UNKNOWN_ARGUMENT" and err["status"] == 400
    for name in extra:
        assert f"'{name}'" in err["message"]
    for accepted in cr.ACCEPTED_ARGS[action]:
        assert accepted in err["message"]
    if hint:
        assert hint in err["message"]
    assert "Nothing was read" in err["message"] and "Rule:" in err["message"] and "Next step (caller)" in err["message"]
    assert fk.calls == []


def test_a_null_on_an_unknown_name_is_ignored_and_a_value_is_refused(fk):
    assert fk.client().read("github.pr.list", {"repo": REPO, "state": None})["success"] is True
    assert fk.client().read("github.pr.list", {"repo": REPO, "state": "open"})["error"]["code"] == "UNKNOWN_ARGUMENT"


def test_accepted_names_equal_the_declared_schema_properties():
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS

    for action, tool in (("github.pr.status", "github_pr_status"), ("github.pr.list", "github_pr_list"),
                         ("github.ci.failure", "github_ci_failure"), ("github.deploy.status", "github_deploy_status")):
        assert set(cr.ACCEPTED_ARGS[action]) == set(ACTION_INPUT_SCHEMAS[tool]["properties"]), action


# --------------------------------------------------------------- arguments are checked before anything is spent


@pytest.mark.parametrize(
    "action,args",
    [
        ("github.pr.status", {}),
        ("github.pr.status", {"repo": "not-a-repo", "number": 1}),
        ("github.pr.status", {"repo": REPO}),
        ("github.pr.status", {"repo": REPO, "number": 0}),
        ("github.pr.status", {"repo": REPO, "number": "abc"}),
        ("github.pr.status", {"repo": REPO, "number": True}),
        ("github.pr.list", {}),
        ("github.ci.failure", {"repo": REPO}),
        ("github.ci.failure", {"repo": REPO, "number": 1, "run_id": 2}),
        ("github.deploy.status", {"repo": REPO}),
        ("github.deploy.status", {"repo": REPO, "ref": "../x"}),
        ("github.deploy.status", {"repo": REPO, "ref": "-x"}),
    ],
)
def test_a_bad_argument_is_refused_with_no_call(fk, action, args):
    out = fk.client().read(action, args)
    assert out["success"] is False and out["error"]["code"] == "INVALID_INPUT" and out["error"]["status"] == 400
    assert fk.calls == []


def test_a_number_given_as_text_is_accepted(fk):
    assert fk.client().read("github.pr.status", {"repo": REPO, "number": "12"})["success"] is True
    assert fk.calls[0][1]["number"] == "12"


# --------------------------------------------------------------- refusals name the rule and whose step is next


@pytest.mark.parametrize(
    "status,code,owner,needle",
    [
        (404, "REPO_NOT_REGISTERED", "io", "unclassified"),
        (403, "REPO_EXCLUDED", "io", "excluded"),
        (404, "NOT_FOUND", "caller", "github.pr.list"),
        (404, "LOG_NOT_AVAILABLE", "caller", "no log was available"),
        (502, "UPSTREAM_GITHUB", "caller", "githubstatus.com"),
        (403, "PERMISSION_DENIED", "platform", "platform"),
        (500, "DESK_READ_ERROR", "platform", "do not read the pull request another way"),
    ],
)
def test_route_refusals_carry_rule_and_next_step(fk, status, code, owner, needle):
    fk.answer = (status, {"success": False, "error": {"code": code, "message": f"{code}.", "upstream_status": 403}})
    err = fk.client().read("github.pr.status", VALID["github.pr.status"])["error"]
    assert err["code"] == code and err["status"] == status
    assert "Rule:" in err["message"] and f"Next step ({owner})" in err["message"] and needle in err["message"]
    assert err["details"]["next_step_owner"] == owner


def test_upstream_status_is_carried(fk):
    fk.answer = (502, {"success": False, "error": {"code": "UPSTREAM_GITHUB", "message": "GitHub answered 403.", "upstream_status": 403}})
    assert fk.client().read("github.pr.list", VALID["github.pr.list"])["error"]["details"]["upstream_status"] == 403


def test_a_slow_route_is_a_retryable_timeout(fk):
    fk.answer = cr.SnapshotTimeout()
    err = fk.client().read("github.ci.failure", VALID["github.ci.failure"])["error"]
    assert err["code"] == "READ_TIMEOUT" and err["retryable"] is True


def test_an_answer_that_is_not_an_object_is_an_error_not_a_pass(fk):
    fk.answer = (200, [])
    assert fk.client().read("github.pr.list", VALID["github.pr.list"])["success"] is False


# --------------------------------------------------------------- the server wiring (no network)


@pytest.fixture
def server():
    import server as srv

    return srv


def test_the_four_actions_are_registered_read_only_under_search(server):
    for action in dr.DESK_ACTIONS:
        entry = server._SEARCH_ACTIONS[action]
        assert entry["annotations"]["readOnlyHint"] is True and not entry.get("requires_governance_hash")
        assert entry["tool"] in server._TOOL_HANDLERS
    assert not set(dr.DESK_ACTIONS) & set(server._EXECUTE_ACTIONS)  # reads only: no desk write verb is registered


def test_the_transport_builds_one_get_with_the_internal_key_and_never_logs_it(server, monkeypatch, caplog):
    seen = {}

    class Resp:
        status = 200

        def read(self):
            return b'{"success": true, "repo": "NX-2021-L/enceladus"}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        seen.update(url=req.full_url, method=req.get_method(), timeout=timeout, headers=dict(req.header_items()))
        return Resp()

    monkeypatch.setattr(server, "GITHUB_API_INTERNAL_API_KEY", "internal-test-key")
    monkeypatch.setattr(server.urllib.request, "urlopen", fake_urlopen)
    status, body = server._desk_read_request("/pr/status", {"repo": REPO, "number": "12"}, 20.0)
    assert status == 200 and body["success"] is True
    assert seen["method"] == "GET" and seen["url"].endswith("/pr/status?repo=NX-2021-L%2Fenceladus&number=12")
    assert seen["headers"].get("X-coordination-internal-key") == "internal-test-key" and seen["timeout"] == 20.0
    assert "internal-test-key" not in caplog.text


def test_the_transport_maps_timeouts_and_an_empty_gateway_504(server, monkeypatch):
    def boom(*_a, **_k):
        raise urllib.error.URLError(socket.timeout("timed out"))

    monkeypatch.setattr(server.urllib.request, "urlopen", boom)
    with pytest.raises(cr.SnapshotTimeout):
        server._desk_read_request("/ci/failure", {"repo": REPO, "number": "1"}, 1.0)

    def gateway(*_a, **_k):
        raise urllib.error.HTTPError("u", 504, "Gateway Timeout", {}, None)

    monkeypatch.setattr(server.urllib.request, "urlopen", gateway)
    with pytest.raises(cr.SnapshotTimeout):
        server._desk_read_request("/ci/failure", {"repo": REPO, "number": "1"}, 1.0)


def test_the_transport_returns_the_routes_own_error_body(server, monkeypatch):
    import io

    def notfound(*_a, **_k):
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(b'{"success": false, "error": {"code": "NOT_FOUND", "message": "pull request 9 was not found"}}'))

    monkeypatch.setattr(server.urllib.request, "urlopen", notfound)
    status, body = server._desk_read_request("/pr/status", {"repo": REPO, "number": "9"}, 5.0)
    assert status == 404 and body["error"]["code"] == "NOT_FOUND"


@pytest.mark.parametrize(
    "handler,args",
    [
        ("_github_pr_status", {"repo": REPO, "number": 12, "pr_number": 12}),
        ("_github_pr_list", {"repo": REPO, "state": "open"}),
        ("_github_ci_failure", {"repo": REPO, "number": 12, "head": "x"}),
        ("_github_deploy_status", {"repo": REPO, "ref": "v4/main", "limit": 3}),
    ],
)
def test_the_handlers_refuse_an_unknown_argument_without_touching_the_transport(server, monkeypatch, handler, args):
    def boom(*_a, **_k):
        raise AssertionError("the transport was reached")

    monkeypatch.setattr(server, "_desk_read_request", boom)
    out = json.loads(asyncio.run(getattr(server, handler)(dict(args)))[0].text)
    assert out["success"] is False and out["error"]["code"] == "UNKNOWN_ARGUMENT"


def test_a_handler_runs_end_to_end_through_the_search_tool(server, monkeypatch):
    from mcp_server.runtime import bind_runtime

    bind_runtime(
        interface_mode=server.INTERFACE_MODE, invoke_raw_tool=server._invoke_raw_tool,
        raw_tool_allowed=server._raw_tool_allowed, result_text=server._result_text,
        error_payload=server._error_payload, action_catalog=server._action_catalog,
    )
    seen = []
    monkeypatch.setattr(server, "_desk_read_request", lambda path, query, timeout: (seen.append((path, dict(query))) or (200, dict(PR_STATUS))))
    out = json.loads(asyncio.run(server.search({"action": "github.pr.status", "arguments": {"repo": REPO, "number": 12}}))[0].text)
    assert out["success"] is True and out["result"]["state"] == "open"
    assert seen == [("/pr/status", {"repo": REPO, "number": "12"})]


def test_the_search_description_names_the_four_actions(server):
    tool = next(t for t in server._code_mode_tool_catalog() if t.name == "search")
    for action in dr.DESK_ACTIONS:
        assert action in tool.description, action


def test_the_connection_health_actions_do_not_list_desk_reads_as_code(server):
    # code_capabilities lists the code.* actions only; the desk reads are not code reads.
    assert not any(a.startswith("github.") for a in server._code_capabilities()["actions"])


# --------------------------------------------------------------- the plan's two-call flow: ci.failure, then code.get at that commit


def test_a_failure_and_the_file_at_that_commit_in_exactly_two_calls(fk):
    sha = "c" * 40
    fk.answer = (200, {
        "success": True, "repo": REPO, "number": 12, "failing": True, "head_sha": sha,
        "run": {"run_id": 9, "workflow": "CI", "conclusion": "failure", "head_sha": sha, "head_branch": "agent/x"},
        "failing_job": {"name": "Unit tests"}, "failing_step": {"name": "pytest"}, "log": {"text": "E boom"},
    })
    failure = fk.client().read("github.ci.failure", {"repo": REPO, "number": 12})
    assert failure["head_sha"] == sha  # call 1

    seen = {}

    def snapshot(body, timeout):
        seen["body"] = dict(body)
        return 200, {"success": True, "repo": REPO, "ref": body["ref"], "commit": sha}

    invokes = []
    code = cr.CodeReadClient(
        snapshot=snapshot,
        invoke=lambda payload, remaining: (invokes.append(payload), {"status": 200, "success": True, "text": "def f(): ...", "line_start": 1, "line_end": 1})[1],
        registry=lambda: {"entries": []},
    )
    got = code.read("code.get", {"repo": REPO, "ref": failure["head_sha"], "path": "tools/x.py"})  # call 2
    assert got["success"] is True and got["commit"] == sha
    assert seen["body"]["ref"] == sha and invokes[0]["commit"] == sha
    assert len(fk.calls) == 1  # the desk was called once; the file came from the second call alone
