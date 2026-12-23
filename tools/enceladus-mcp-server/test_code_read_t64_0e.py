"""ENC-TSK-T64-0E: the code read actions on the MCP server (BRD DOC-DAA271DB76AF 5.3 and 5.8).

No network, no AWS, no credential: the snapshot route, the read function and the registry are fakes.
"""
from __future__ import annotations

import json
import socket
import sys
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import code_read as cr  # noqa: E402

COMMIT = "a" * 40
LOCATION_KEYS = {"snapshot", "bucket", "key", "s3_key", "location"}


def _walk(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)


class Fakes:
    def __init__(self):
        self.snapshot_calls = []
        self.invokes = []
        self.snapshot_answer = (
            200,
            {
                "success": True,
                "repo": "NX-2021-L/enceladus",
                "ref": "v4/main",
                "commit": COMMIT,
                "snapshot": {"bucket": "b", "key": "gamma/code-snapshots/NX-2021-L/enceladus/x.tar.gz", "bytes": 1, "filled": False},
            },
        )
        self.read_answer = {"status": 200, "success": True, "entries": [{"path": "README.md", "name": "README.md", "type": "file", "size": 10}]}
        self.registry_answer = {
            "entries": [
                {"repo": "NX-2021-L/enceladus", "read_class": "readable", "default_ref": "v4/main", "project_id": "enceladus"},
                {"repo": "NX-2021-L/nana", "read_class": "excluded", "project_id": "nana"},
            ]
        }
        self.installation_answer = {"repos": ["NX-2021-L/enceladus", "NX-2021-L/nana", "NX-2021-L/stray"]}
        self.now = 0.0

    def snapshot(self, body, timeout):
        self.snapshot_calls.append((dict(body), timeout))
        if isinstance(self.snapshot_answer, Exception):
            raise self.snapshot_answer
        return self.snapshot_answer

    def invoke(self, payload, remaining):
        self.invokes.append((payload, remaining))
        if isinstance(self.read_answer, Exception):
            raise self.read_answer
        return self.read_answer

    def client(self, installation=True):
        return cr.CodeReadClient(
            snapshot=self.snapshot,
            invoke=self.invoke,
            registry=lambda: self.registry_answer,
            installation=(lambda: self.installation_answer) if installation else None,
            clock=lambda: self.now,
        )


@pytest.fixture
def fk():
    return Fakes()


# --------------------------------------------------------------- happy paths


def test_tree_get_and_search_carry_repo_ref_commit_and_no_snapshot_location(fk):
    client = fk.client()
    for action, args, answer in (
        ("code.tree", {"repo": "NX-2021-L/enceladus", "path": "tools"}, {"entries": []}),
        ("code.get", {"repo": "NX-2021-L/enceladus", "path": "README.md", "line_start": 1, "line_end": 5}, {"text": "hi", "total_lines": 1}),
        ("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "def main"}, {"matches": [], "count": 0, "truncated": False}),
    ):
        fk.read_answer = {"status": 200, "success": True, **answer}
        out = client.read(action, args)
        assert out["success"] is True
        assert (out["repo"], out["ref"], out["commit"]) == ("NX-2021-L/enceladus", "v4/main", COMMIT)
        assert not (set(_walk(out)) & LOCATION_KEYS), action
    # What was sent to the read function carries the commit and no snapshot location.
    for payload, _ in fk.invokes:
        assert set(payload) == {"action", "repo", "ref", "commit", "args"}
        assert payload["commit"] == COMMIT
        assert not (set(_walk(payload)) & LOCATION_KEYS)
    assert [p["action"] for p, _ in fk.invokes] == ["tree", "get", "search"]


def test_project_id_alone_is_enough(fk):
    out = fk.client().read("code.tree", {"project_id": "enceladus"})
    assert out["success"] is True
    assert fk.snapshot_calls[0][0] == {"project_id": "enceladus"}


def test_second_call_after_a_slow_first_fill_succeeds(fk):
    fk.snapshot_answer = cr.SnapshotTimeout()
    client = fk.client()
    first = client.read("code.tree", {"repo": "NX-2021-L/enceladus"})
    assert first["success"] is False
    err = first["error"]
    assert err["code"] == "SNAPSHOT_PREPARING" and err["retryable"] is True
    assert "being prepared" in err["message"] and "again" in err["message"]
    assert fk.invokes == []  # nothing was read from a snapshot that is not there yet
    fk.snapshot_answer = (200, {"success": True, "repo": "NX-2021-L/enceladus", "ref": "v4/main", "commit": COMMIT})
    second = client.read("code.tree", {"repo": "NX-2021-L/enceladus"})
    assert second["success"] is True


def test_the_snapshot_call_is_bounded_below_the_function_timeout(fk):
    fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})
    assert fk.snapshot_calls[0][1] <= cr.SNAPSHOT_TIMEOUT_SECONDS < 30


def test_too_little_time_left_after_the_snapshot_is_a_retryable_timeout(fk):
    client = fk.client()

    def slow_snapshot(body, timeout):
        fk.now += 25.0
        return fk.snapshot_answer

    client.snapshot = slow_snapshot
    out = client.read("code.get", {"repo": "NX-2021-L/enceladus", "path": "README.md"})
    assert out["error"]["code"] == "READ_TIMEOUT" and out["error"]["retryable"] is True
    assert fk.invokes == []


# --------------------------------------------------------------- tokens (T-5, second half)


def test_token_shaped_text_in_a_file_is_redacted(fk):
    secret = "ghs_" + "A1b2C3d4" * 5
    fk.read_answer = {"status": 200, "success": True, "text": f"token = '{secret}'\nAKIA{'B' * 16}\n", "total_lines": 2}
    out = fk.client().read("code.get", {"repo": "NX-2021-L/enceladus", "path": "x.py"})
    blob = json.dumps(out)
    assert secret not in blob and "AKIA" + "B" * 16 not in blob
    assert cr.REDACTED in out["text"]
    assert out["redacted_token_matches"] == 2


def test_a_read_function_that_returns_a_location_or_token_key_is_stripped(fk):
    fk.read_answer = {"status": 200, "success": True, "entries": [], "token": "x", "location": "s3://b/k", "bucket": "b"}
    out = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})
    assert not (set(_walk(out)) & (LOCATION_KEYS | {"token"}))


# --------------------------------------------------------------- refusals name the rule and whose step is next


@pytest.mark.parametrize(
    "status,code,owner,needle",
    [
        (404, "REPO_NOT_REGISTERED", "io", "unclassified"),
        (403, "REPO_EXCLUDED", "io", "excluded"),
        (404, "REF_NOT_FOUND", "caller", "branch, tag or commit"),
        (502, "UPSTREAM_GITHUB", "caller", "githubstatus.com"),
        (413, "SNAPSHOT_TOO_LARGE", "platform", "limit"),
        (504, "FILL_TIMEOUT", "caller", "time bound"),
    ],
)
def test_snapshot_refusals_name_the_rule_and_the_next_step(fk, status, code, owner, needle):
    fk.snapshot_answer = (status, {"success": False, "error": {"code": code, "message": f"{code} happened."}})
    out = fk.client().read("code.get", {"repo": "NX-2021-L/enceladus", "path": "a"})
    err = out["error"]
    assert err["code"] == code and err["status"] == status
    assert "Rule:" in err["message"] and f"Next step ({owner})" in err["message"]
    assert needle in err["message"]
    assert err["details"]["next_step_owner"] == owner and err["details"]["rule"]
    assert fk.invokes == []


def test_excluded_refusal_says_io_marked_it_and_tells_the_session_not_to_route_around(fk):
    fk.snapshot_answer = (403, {"success": False, "error": {"code": "REPO_EXCLUDED", "message": "NX-2021-L/nana is excluded by io's rule."}})
    msg = fk.client().read("code.tree", {"repo": "NX-2021-L/nana"})["error"]["message"]
    assert "excluded by io's rule" in msg
    assert "Do not read the repo another way" in msg


def test_upstream_status_is_carried_and_is_not_called_an_authorization_defect(fk):
    fk.snapshot_answer = (502, {"success": False, "error": {"code": "UPSTREAM_GITHUB", "message": "GitHub answered 403.", "upstream_status": 403}})
    err = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})["error"]
    assert err["details"]["upstream_status"] == 403
    assert "authorization defect" in err["message"]


def test_read_function_errors(fk):
    client = fk.client()
    fk.read_answer = {"status": 404, "success": False, "error": {"code": "PATH_NOT_FOUND", "message": "no such path."}}
    assert client.read("code.get", {"repo": "NX-2021-L/enceladus", "path": "nope"})["error"]["status"] == 404
    fk.read_answer = {"status": 415, "success": False, "error": {"code": "BINARY_FILE", "message": "binary.", "type": "image/png", "size": 12}}
    err = client.read("code.get", {"repo": "NX-2021-L/enceladus", "path": "a.png"})["error"]
    assert err["status"] == 415 and err["details"]["type"] == "image/png" and err["details"]["size"] == 12
    fk.read_answer = {"status": 422, "success": False, "error": {"code": "PATTERN_INVALID", "message": "bad."}}
    assert client.read("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "(", "regex": True})["error"]["status"] == 422


def test_search_timeout_returns_partial_matches_with_truncated_true(fk):
    fk.read_answer = {
        "status": 504,
        "success": False,
        "error": {"code": "SEARCH_TIMEOUT", "message": "time bound."},
        "matches": [{"path": "a.py", "line": 1, "text": "x", "before": [], "after": []}],
        "count": 1,
        "count_exact": False,
        "truncated": True,
        "files_scanned": 40,
    }
    out = fk.client().read("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x"})
    assert out["success"] is True and out["truncated"] is True and out["matches"][0]["path"] == "a.py"
    assert out["count_exact"] is False and out["files_scanned"] == 40
    assert "Next step" in out["notice"]
    assert "status" not in out


def test_unreachable_read_function_is_reported_not_replaced(fk):
    fk.read_answer = cr.ReadUnavailable("AccessDeniedException")
    err = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})["error"]
    assert err["code"] == "READ_UNAVAILABLE" and "another way" in err["message"]


def test_a_success_is_flat_and_keeps_the_functions_own_fields(fk):
    fk.read_answer = {
        "status": 200, "success": True, "repo": "x/y", "ref": "r", "commit": COMMIT, "links_skipped": 2,
        "path": "a.py", "text": "t", "line_start": 1, "line_end": 1, "total_lines": 1, "blob_id": "b", "size": 1,
        "truncated": False,
    }
    out = fk.client().read("code.get", {"repo": "NX-2021-L/enceladus", "path": "a.py"})
    assert out["links_skipped"] == 2 and out["blob_id"] == "b" and "status" not in out
    # repo, ref and commit are the fill's, whatever the function echoes
    assert (out["repo"], out["ref"], out["commit"]) == ("NX-2021-L/enceladus", "v4/main", COMMIT)


def test_snapshot_not_found_after_a_fill_is_retried_once_then_succeeds(fk):
    answers = [
        {"status": 404, "success": False, "error": {"code": "SNAPSHOT_NOT_FOUND", "message": "none."}},
        {"status": 200, "success": True, "entries": []},
    ]
    fk.invoke = lambda payload, remaining: (fk.invokes.append((payload, remaining)), answers.pop(0))[1]
    out = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})
    assert out["success"] is True
    assert len(fk.snapshot_calls) == 2 and len(fk.invokes) == 2


def test_snapshot_not_found_twice_is_a_clear_retryable_error(fk):
    fk.read_answer = {"status": 404, "success": False, "error": {"code": "SNAPSHOT_NOT_FOUND", "message": "none."}}
    out = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})
    err = out["error"]
    assert err["code"] == "SNAPSHOT_NOT_FOUND" and err["retryable"] is True
    assert len(fk.snapshot_calls) == 2 and len(fk.invokes) == 2  # one retry of the fill, no loop


@pytest.mark.parametrize(
    "status,code,owner",
    [
        (422, "SNAPSHOT_REJECTED", "platform"),
        (422, "LINK_NOT_READABLE", "caller"),
        (500, "PLANE_UNKNOWN", "platform"),
        (500, "PLANE_PREFIX_MISMATCH", "platform"),
        (403, "PERMISSION_DENIED", "platform"),
        (413, "SNAPSHOT_TOO_LARGE", "platform"),
        (413, "RANGE_TOO_LARGE", "caller"),
        (400, "INVALID_INPUT", "caller"),
    ],
)
def test_read_function_refusals_name_the_rule_and_the_next_step(fk, status, code, owner):
    fk.read_answer = {"status": status, "success": False, "error": {"code": code, "message": "m.", "reason": "unsafe path"}}
    err = fk.client().read("code.get", {"repo": "NX-2021-L/enceladus", "path": "a"})["error"]
    assert err["code"] == code and err["status"] == status
    assert "Rule:" in err["message"] and f"Next step ({owner})" in err["message"]


def test_snapshot_rejected_carries_its_reason(fk):
    fk.read_answer = {"status": 422, "success": False, "error": {"code": "SNAPSHOT_REJECTED", "message": "m.", "reason": "unsafe path"}}
    err = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus"})["error"]
    assert err["details"]["reason"] == "unsafe path"


def test_a_search_needs_more_time_after_the_fill_than_a_get(fk):
    # 17 s spent on the fill leaves 10 s: enough to read a file, not enough for an 8 s search plus unpack.
    def snap(body, timeout):
        fk.now += 17.0
        return fk.snapshot_answer

    client = fk.client()
    client.snapshot = snap
    assert client.read("code.get", {"repo": "NX-2021-L/enceladus", "path": "a"})["success"] is True
    fk.now = 0.0
    out = client.read("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x"})
    assert out["error"]["code"] == "READ_TIMEOUT"


def test_the_fill_budget_leaves_room_for_a_search(fk):
    fk.client().read("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x"})
    assert fk.snapshot_calls[0][1] <= cr.TOTAL_BUDGET_SECONDS - cr.MIN_SEARCH_READ_SECONDS


# --------------------------------------------------------------- arguments are checked before anything is spent


@pytest.mark.parametrize(
    "action,args",
    [
        ("code.tree", {}),
        ("code.tree", {"repo": "not-a-repo"}),
        ("code.tree", {"repo": "NX-2021-L/enceladus", "ref": "../x"}),
        ("code.tree", {"repo": "NX-2021-L/enceladus", "path": "../etc"}),
        ("code.get", {"repo": "NX-2021-L/enceladus"}),
        ("code.get", {"repo": "NX-2021-L/enceladus", "path": "/abs"}),
        ("code.get", {"repo": "NX-2021-L/enceladus", "path": "a", "line_start": 10, "line_end": 2}),
        ("code.search", {"repo": "NX-2021-L/enceladus"}),
        ("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x", "context_lines": 9}),
        ("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x", "path_glob": "../*"}),
    ],
)
def test_bad_arguments_are_refused_with_no_snapshot_call(fk, action, args):
    out = fk.client().read(action, args)
    assert out["success"] is False and out["error"]["status"] in (400, 413, 422)
    assert fk.snapshot_calls == [] and fk.invokes == []


def test_more_than_400_lines_is_range_too_large(fk):
    out = fk.client().read("code.get", {"repo": "NX-2021-L/enceladus", "path": "a", "line_start": 1, "line_end": 401})
    assert out["error"]["code"] == "RANGE_TOO_LARGE" and out["error"]["status"] == 413
    assert fk.snapshot_calls == []


def test_caps_are_applied_and_said(fk):
    out = fk.client().read("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x", "max_results": 900})
    assert out["max_results_applied"] == 200
    assert fk.invokes[-1][0]["args"]["max_results"] == 200
    out = fk.client().read("code.tree", {"repo": "NX-2021-L/enceladus", "depth": 9})
    assert out["depth_applied"] == 4


def test_search_defaults(fk):
    fk.client().read("code.search", {"repo": "NX-2021-L/enceladus", "pattern": "x"})
    args = fk.invokes[-1][0]["args"]
    assert args == {"pattern": "x", "regex": False, "context_lines": 0, "max_results": 50}


# --------------------------------------------------------------- code.repos


def test_repos_lists_readable_excluded_and_unclassified(fk):
    out = fk.client().repos()
    states = {r["repo"]: r["state"] for r in out["repos"]}
    assert states == {"NX-2021-L/enceladus": "readable", "NX-2021-L/nana": "excluded", "NX-2021-L/stray": "unclassified"}
    assert out["counts"] == {"readable": 1, "excluded": 1, "unclassified": 1}
    assert out["unclassified_known"] is True


def test_repos_without_an_installation_list_says_the_unclassified_count_is_unknown(fk):
    out = fk.client(installation=False).repos()
    assert out["counts"]["unclassified"] is None and out["unclassified_known"] is False
    out = cr.CodeReadClient(
        snapshot=fk.snapshot, invoke=fk.invoke, registry=lambda: fk.registry_answer, installation=lambda: None
    ).repos()
    assert out["counts"]["unclassified"] is None  # unknown is never reported as zero


def test_repos_registry_failure_is_an_error_not_an_empty_list(fk):
    fk.registry_answer = {"success": False, "error": {"message": "boom"}}
    out = fk.client().repos()
    assert out["success"] is False


# --------------------------------------------------------------- the server wiring (no network)


@pytest.fixture
def server():
    import server as srv

    return srv


def test_the_four_actions_are_registered_under_search(server):
    for name in cr.CODE_ACTIONS:
        entry = server._SEARCH_ACTIONS[name]
        assert entry["annotations"]["readOnlyHint"] is True
        assert entry["tool"] in server._TOOL_HANDLERS
    assert not any(n.startswith("code.") for n in server._EXECUTE_ACTIONS)


def test_connection_health_carries_code_capabilities(server, monkeypatch):
    monkeypatch.setattr(server, "_health_api_request", lambda: {"dynamodb": "ok"})
    monkeypatch.setattr(server, "_graph_health_check", lambda: {})
    monkeypatch.setattr(server, "_get_cost_digest", lambda: {})
    monkeypatch.setattr(server, "_code_unclassified_count", lambda: 3)
    server._code_capabilities_cache.clear()
    import asyncio

    out = json.loads(asyncio.run(server._connection_health({}))[0].text)
    caps = out["code_capabilities"]
    assert caps["actions"] == ["code.get", "code.repos", "code.search", "code.tree"]
    assert caps["unclassified_repo_count"] == 3
    from tool_defer_loading import GITHUB_RULE_BLOCK_VERSION

    assert caps["rule_block_version"] == GITHUB_RULE_BLOCK_VERSION
    server._code_capabilities_cache.clear()


def test_connection_health_does_not_wait_on_a_slow_count(server, monkeypatch):
    import threading
    import time

    gate = threading.Event()
    monkeypatch.setattr(server, "_code_unclassified_count", lambda: (gate.wait(10), 1)[1])
    server._code_capabilities_cache.clear()
    started = time.monotonic()
    caps = server._code_capabilities()
    assert time.monotonic() - started < 4.0
    assert caps["unclassified_repo_count"] is None  # unknown, not zero
    gate.set()
    server._code_capabilities_cache.clear()


def test_function_name_follows_the_plane(server, monkeypatch):
    monkeypatch.delenv("ENCELADUS_CODE_READ_FUNCTION", raising=False)
    monkeypatch.setenv("ENVIRONMENT_SUFFIX", "gamma")
    assert server._code_read_function_name() == "enceladus-code-read-gamma"
    monkeypatch.setenv("ENVIRONMENT_SUFFIX", "")
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "enceladus-mcp-code")
    assert server._code_read_function_name() == "enceladus-code-read"


def test_snapshot_request_maps_a_timeout_to_snapshot_timeout(server, monkeypatch):
    def boom(*_a, **_k):
        raise urllib.error.URLError(socket.timeout("timed out"))

    monkeypatch.setattr(server.urllib.request, "urlopen", boom)
    with pytest.raises(cr.SnapshotTimeout):
        server._code_snapshot_request({"repo": "NX-2021-L/enceladus"}, 1.0)


def test_snapshot_request_maps_an_empty_gateway_504_to_snapshot_timeout(server, monkeypatch):
    def gateway(*_a, **_k):
        raise urllib.error.HTTPError("u", 504, "Gateway Timeout", {}, None)

    monkeypatch.setattr(server.urllib.request, "urlopen", gateway)
    with pytest.raises(cr.SnapshotTimeout):
        server._code_snapshot_request({"repo": "NX-2021-L/enceladus"}, 1.0)


def test_invoke_maps_function_error_and_missing_function(server, monkeypatch):
    class Body:
        def __init__(self, data):
            self._d = data

        def read(self):
            return self._d

    class Lambda:
        def __init__(self, resp=None, exc=None):
            self.resp, self.exc, self.kwargs = resp, exc, None

        def invoke(self, **kwargs):
            self.kwargs = kwargs
            if self.exc:
                raise self.exc
            return self.resp

    ok = Lambda({"Payload": Body(b'{"success": true, "result": {"entries": []}}')})
    monkeypatch.setattr(server, "_get_code_read_lambda_client", lambda _t: ok)
    assert server._code_read_invoke({"action": "tree"}, 20.0)["success"] is True
    assert ok.kwargs["InvocationType"] == "RequestResponse"

    failed = Lambda({"FunctionError": "Unhandled", "Payload": Body(b'{"errorMessage": "x"}')})
    monkeypatch.setattr(server, "_get_code_read_lambda_client", lambda _t: failed)
    out = server._code_read_invoke({"action": "tree"}, 20.0)
    assert out["error"]["code"] == "INTERNAL_ERROR" and "x" not in json.dumps(out)  # no internals leak

    class NotFound(Exception):
        pass

    from botocore.exceptions import ClientError

    gone = Lambda(exc=ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "m"}}, "Invoke"))
    monkeypatch.setattr(server, "_get_code_read_lambda_client", lambda _t: gone)
    with pytest.raises(cr.ReadUnavailable):
        server._code_read_invoke({"action": "tree"}, 20.0)


def test_handlers_run_end_to_end_with_fakes(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_code_snapshot_request", lambda body, t: (200, {"success": True, "repo": "NX-2021-L/enceladus", "ref": "v4/main", "commit": COMMIT, "snapshot": {"key": "k"}}))
    monkeypatch.setattr(server, "_code_read_invoke", lambda payload, remaining: {"status": 200, "success": True, "text": "x", "total_lines": 1})
    out = json.loads(asyncio.run(server._code_get({"repo": "NX-2021-L/enceladus", "path": "README.md"}))[0].text)
    assert out["success"] is True and out["commit"] == COMMIT and "snapshot" not in out


# --------------------------------------------------------------- the pointer line (S6, T-20)

POINTER = (
    "Code and GitHub: use the Enceladus connector and follow its instructions and agents.md\n"
    "§github. Read code before describing it. Never use a GitHub app, a gh login or a token."
)


@pytest.mark.parametrize(
    "relative",
    [
        "AGENTS.md",
        "tools/enceladus-mcp-server/briefings/cursor-cloud-agent-briefing/CURSOR_CLOUD_SETUP.md",
        "tools/enceladus-mcp-server/briefings/native-desktop-mcp-briefing/README.md",
        "tools/enceladus-mcp-server/briefings/native-desktop-mcp-briefing-extras/README.md",
        "tools/enceladus-mcp-server/briefings/native-terminal-mcp-briefing/README.md",
    ],
)
def test_the_pointer_line_is_present_once_and_names_no_version(relative):
    text = (Path(__file__).resolve().parents[2] / relative).read_text(encoding="utf-8")
    assert text.count(POINTER) == 1
    assert "rule-block v" not in POINTER  # a line with no version never has to be edited again


# --------------------------------------------------------------- the installation-repos route (ENC-TSK-T98)


def test_installation_call_matches_the_routes_real_answer_and_its_deadline(server, monkeypatch):
    seen = {}

    def fake(method, path, payload=None, timeout=20):
        seen.update(method=method, path=path, timeout=timeout)
        return {"success": True, "repos": ["NX-2021-L/enceladus", "NX-2021-L/stray"], "count": 2}

    monkeypatch.setattr(server, "_github_api_request", fake)
    out = server._code_installation_call()
    assert out == {"repos": ["NX-2021-L/enceladus", "NX-2021-L/stray"]}
    assert (seen["method"], seen["path"]) == ("GET", "/code/installation-repos")
    # A cold call can take several seconds: more than 5, and short enough to sit beside the registry call.
    assert 8 <= seen["timeout"] <= 15


def test_installation_call_is_none_on_the_routes_errors(server, monkeypatch):
    for answer in (
        {"success": False, "error": {"code": "UPSTREAM_GITHUB", "message": "m"}},
        {"success": False, "error": {"code": "PERMISSION_DENIED"}},
        {"error": "Route not found"},
    ):
        monkeypatch.setattr(server, "_github_api_request", lambda *a, _r=answer, **k: _r)
        assert server._code_installation_call() is None


def test_a_slow_installation_list_does_not_hold_code_repos_past_its_deadline(fk, monkeypatch):
    import threading
    import time

    gate = threading.Event()

    def slow():
        gate.wait(5)
        return {"repos": ["NX-2021-L/stray"]}

    monkeypatch.setattr(cr, "REPOS_DEADLINE_SECONDS", 0.3)
    client = cr.CodeReadClient(
        snapshot=fk.snapshot, invoke=fk.invoke, registry=lambda: fk.registry_answer, installation=slow, clock=time.monotonic
    )
    started = time.monotonic()
    out = client.repos()
    assert time.monotonic() - started < 2.0
    assert out["success"] is True and out["counts"]["unclassified"] is None  # unknown, never zero
    gate.set()


def test_the_registry_and_the_installation_list_are_read_at_the_same_time(fk):
    import threading
    import time

    started = []
    barrier = threading.Barrier(2, timeout=3)

    def registry():
        started.append("registry")
        barrier.wait()
        return fk.registry_answer

    def installation():
        started.append("installation")
        barrier.wait()
        return fk.installation_answer

    client = cr.CodeReadClient(
        snapshot=fk.snapshot, invoke=fk.invoke, registry=registry, installation=installation, clock=time.monotonic
    )
    out = client.repos()  # a serial implementation would time the barrier out
    assert out["success"] is True and sorted(started) == ["installation", "registry"]


# --------------------------------------------------------------- unknown arguments are refused, never dropped (ENC-ISS-940)

REPO = "NX-2021-L/enceladus"
VALID = {
    "code.tree": {"repo": REPO, "ref": "v4/main", "path": "tools", "depth": 2},
    "code.get": {"repo": REPO, "ref": "v4/main", "path": "README.md", "line_start": 10, "line_end": 12},
    "code.search": {
        "repo": REPO, "ref": "v4/main", "pattern": "x", "regex": False, "path_glob": "**/*.py",
        "context_lines": 1, "max_results": 10,
    },
}


def test_accepted_names_equal_the_declared_schema_properties():
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS

    for action, tool in (("code.tree", "code_tree"), ("code.get", "code_get"), ("code.search", "code_search"), ("code.repos", "code_repos")):
        assert set(cr.ACCEPTED_ARGS[action]) == set(ACTION_INPUT_SCHEMAS[tool]["properties"]), action


@pytest.mark.parametrize("action", ["code.tree", "code.get", "code.search"])
def test_every_valid_argument_name_still_succeeds(fk, action):
    out = fk.client().read(action, VALID[action])
    assert out["success"] is True, out


@pytest.mark.parametrize(
    "action,args,unknown",
    [
        ("code.get", {"repo": REPO, "path": "a.py", "start_line": 10, "end_line": 12}, ["end_line", "start_line"]),
        ("code.get", {"repo": REPO, "path": "a.py", "line_start": 10, "colour": "red"}, ["colour"]),
        ("code.tree", {"repo": REPO, "recursive": True}, ["recursive"]),
        ("code.tree", {"repo": REPO, "dir": "tools"}, ["dir"]),
        ("code.search", {"repo": REPO, "pattern": "x", "case_sensitive": True}, ["case_sensitive"]),
        ("code.search", {"repo": REPO, "query": "x"}, ["query"]),
    ],
)
def test_an_unknown_argument_is_refused_before_any_call_naming_it_and_the_accepted_names(fk, action, args, unknown):
    out = fk.client().read(action, args)
    err = out["error"]
    assert out["success"] is False
    assert err["code"] == "UNKNOWN_ARGUMENT" and err["status"] == 400 and err["retryable"] is False
    for name in unknown:
        assert f"'{name}'" in err["message"]
    for accepted in cr.ACCEPTED_ARGS[action]:
        assert accepted in err["message"]
    assert "Nothing was read" in err["message"]
    assert "Rule:" in err["message"] and "Next step (caller)" in err["message"]
    assert err["details"]["unknown"] == ", ".join(unknown)
    assert fk.snapshot_calls == [] and fk.invokes == []  # no snapshot, no read


def test_start_line_and_end_line_are_refused_with_a_hint_not_accepted_as_aliases(fk):
    err = fk.client().read("code.get", {"repo": REPO, "path": "a.py", "start_line": 10, "end_line": 12})["error"]
    assert "'start_line' (did you mean 'line_start'?)" in err["message"]
    assert "'end_line' (did you mean 'line_end'?)" in err["message"]
    assert fk.invokes == []


def test_a_typo_gets_a_close_match_hint(fk):
    err = fk.client().read("code.search", {"repo": REPO, "pattren": "x"})["error"]
    assert "did you mean 'pattern'?" in err["message"]


def test_a_known_name_is_never_refused_even_beside_an_unknown_one(fk):
    err = fk.client().read("code.get", {"repo": REPO, "path": "a.py", "line_start": 1, "bogus": 1})["error"]
    assert "'bogus'" in err["message"] and "'line_start'" not in err["message"].split("Accepted arguments:")[0]


def test_code_repos_refuses_any_argument(fk):
    called = []
    client = cr.CodeReadClient(
        snapshot=fk.snapshot, invoke=fk.invoke, registry=lambda: called.append("registry") or fk.registry_answer,
        installation=lambda: called.append("installation") or fk.installation_answer,
    )
    err = client.repos({"repo": REPO})["error"]
    assert err["code"] == "UNKNOWN_ARGUMENT" and "'repo'" in err["message"]
    assert "none (it takes no arguments)" in err["message"]
    assert called == []  # neither the registry nor the installation list was read
    assert client.repos({})["success"] is True
    assert client.repos()["success"] is True


@pytest.mark.parametrize(
    "handler,args",
    [
        ("_code_get", {"repo": REPO, "path": "a.py", "start_line": 10, "end_line": 12}),
        ("_code_tree", {"repo": REPO, "depht": 2}),
        ("_code_search", {"repo": REPO, "pattern": "x", "limit": 5}),
        ("_code_repos", {"include_excluded": True}),
    ],
)
def test_the_handlers_refuse_an_unknown_argument_without_touching_a_transport(server, monkeypatch, handler, args):
    import asyncio

    def boom(*_a, **_k):
        raise AssertionError("a transport was reached")

    for name in ("_code_snapshot_request", "_code_read_invoke", "_code_registry_call", "_code_installation_call"):
        monkeypatch.setattr(server, name, boom)
    out = json.loads(asyncio.run(getattr(server, handler)(dict(args)))[0].text)
    assert out["success"] is False and out["error"]["code"] == "UNKNOWN_ARGUMENT"


def test_the_issue_reproduction_no_longer_answers_from_line_1(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_code_snapshot_request", lambda b, t: (200, {"success": True, "repo": REPO, "ref": "v4/main", "commit": COMMIT}))
    monkeypatch.setattr(server, "_code_read_invoke", lambda p, r: {"status": 200, "success": True, "text": "line one\n", "line_start": 1, "line_end": 1, "total_lines": 900})
    out = json.loads(asyncio.run(server._code_get({"repo": REPO, "ref": "v4/main", "path": "AGENTS.md", "start_line": 10, "end_line": 12}))[0].text)
    assert out["success"] is False and "line_start" in out["error"]["message"] and "line_end" in out["error"]["message"]
    # and the declared names reach the read function exactly as given
    seen = {}
    monkeypatch.setattr(server, "_code_read_invoke", lambda p, r: seen.update(p) or {"status": 200, "success": True, "text": "x", "line_start": 10, "line_end": 12})
    ok = json.loads(asyncio.run(server._code_get({"repo": REPO, "ref": "v4/main", "path": "AGENTS.md", "line_start": 10, "line_end": 12}))[0].text)
    assert ok["success"] is True
    assert seen["args"]["line_start"] == 10 and seen["args"]["line_end"] == 12


# --------------------------------------------------------------- S6: the pointer line in the rendered bootstraps

INSTALL = Path(__file__).resolve().parent / "install_profile.sh"
_POINTER_CHECK = "Code and GitHub: use the Enceladus connector"


@pytest.mark.parametrize("eof", ["GLOBAL_AGENTS_EOF", "AGENTS_EOF", "CLAUDE_EOF"])
def test_each_rendered_bootstrap_carries_the_pointer_line_once(eof):
    text = INSTALL.read_text(encoding="utf-8")
    start = text.index(f"<< '{eof}'\n") + len(f"<< '{eof}'\n")
    body = text[start : text.index(f"\n{eof}\n", start)]
    assert body.count(POINTER) == 1
    assert "rule-block v" not in POINTER


@pytest.mark.parametrize("variable", ["CODEX_GLOBAL_AGENTS_MD", "WORKSPACE_AGENTS_MD", "CLAUDE_GLOBAL_MD"])
def test_a_current_file_is_never_regenerated_just_to_gain_the_line(variable):
    # The regenerate branch is `cat >`: it replaces the whole file. The pointer line must not be a reason to take it.
    text = INSTALL.read_text(encoding="utf-8")
    start = text.index(f'if [ ! -f "${{{variable}}}" ]')
    condition = text[start : text.index("; then", start)]
    assert _POINTER_CHECK not in condition
    assert f'ensure_pointer_line "${{{variable}}}"' in text  # the current-file branch inserts it instead


def _run_ensure(path):
    import re
    import subprocess

    text = INSTALL.read_text(encoding="utf-8")
    func = re.search(r"^ensure_pointer_line\(\) \{.*?^\}\n", text, re.S | re.M).group(0)
    return subprocess.run(
        ["bash", "-c", func + '\nensure_pointer_line "$1"', "bash", str(path)],
        env={"PATH": "/usr/bin:/bin", "PYTHON_BIN": "", "HOME": str(path.parent)} | {"PYTHON_BIN": sys.executable},
        capture_output=True, text=True, timeout=30,
    )


def _prep(tmp_path, name, body):
    path = tmp_path / name
    path.write_bytes(body.encode("utf-8"))
    return path


CUSTOM = (
    "# Enceladus Claude Bootstrap\n\nSource: `governance://agents/bootstrap-template.md`\nManaged MCP profile: remote HTTP\n"
    "Remote URL: `https://mcp.example.net`\n\n## Session Init\n\n1. `connection_health()`\n\n"
    "## Documents and handoffs (io's own section)\n\n- Save every brief with documents.put.\n- Never paste a table.\n"
)


def test_a_current_customized_file_keeps_every_other_byte_and_gains_the_line(tmp_path):
    path = _prep(tmp_path, "CLAUDE.md", CUSTOM)
    original = path.read_bytes()
    done = _run_ensure(path)
    assert done.returncode == 0, done.stderr
    after = path.read_bytes().decode("utf-8")
    assert POINTER in after and after.count(POINTER) == 1
    # Removing exactly the inserted lines gives back the original, byte for byte.
    assert after.replace("\n" + POINTER + "\n", "", 1).encode("utf-8") == original
    assert "io's own section" in after and "https://mcp.example.net" in after  # the section and the URL survive
    backups = sorted(tmp_path.glob("CLAUDE.md.bak-*"))
    assert len(backups) == 1 and backups[0].read_bytes() == original  # a dated copy of the file as it was


def test_a_second_run_changes_nothing_and_makes_no_new_copy(tmp_path):
    path = _prep(tmp_path, "AGENTS.md", CUSTOM)
    _run_ensure(path)
    once = path.read_bytes()
    backups = sorted(p.name for p in tmp_path.glob("AGENTS.md.bak-*"))
    done = _run_ensure(path)
    assert done.returncode == 0 and path.read_bytes() == once
    assert sorted(p.name for p in tmp_path.glob("AGENTS.md.bak-*")) == backups


def test_a_file_that_has_the_line_is_not_touched_and_a_missing_file_is_ignored(tmp_path):
    path = _prep(tmp_path, "CLAUDE.md", CUSTOM.replace("\n## Session Init", "\n" + POINTER + "\n\n## Session Init"))
    before = path.read_bytes()
    assert _run_ensure(path).returncode == 0
    assert path.read_bytes() == before and not list(tmp_path.glob("*.bak-*"))
    assert _run_ensure(tmp_path / "absent.md").returncode == 0 and not (tmp_path / "absent.md").exists()


def test_a_file_without_a_remote_url_line_gets_the_line_after_its_heading_or_at_the_end(tmp_path):
    with_heading = _prep(tmp_path, "a.md", "# Title\n\nbody\n")
    _run_ensure(with_heading)
    assert with_heading.read_text(encoding="utf-8").startswith("# Title\n\n" + POINTER + "\n")
    no_heading = _prep(tmp_path, "b.md", "plain text without newline at the end")
    _run_ensure(no_heading)
    text = no_heading.read_text(encoding="utf-8")
    assert text.startswith("plain text without newline at the end\n") and text.endswith(POINTER + "\n")


def test_the_briefing_pack_copies_are_wrappers_around_the_canonical_script():
    packs = Path(__file__).resolve().parent / "briefings"
    for pack in ("native-desktop-mcp-briefing", "native-terminal-mcp-briefing"):
        text = (packs / pack / "tools" / "enceladus-mcp-server" / "install_profile.sh").read_text(encoding="utf-8")
        assert "exec \"${CANONICAL_INSTALLER}\"" in text  # no copy of the heredocs to keep in step


# --------------------------------------------------------------- a search that finds nothing about code says where code is read

NEXT_STEP_NEEDLES = ("code.search", "repo or project_id", "pattern", "code.repos")


def _assert_names_the_code_actions(text):
    for needle in NEXT_STEP_NEEDLES:
        assert needle in text, needle


def test_the_next_step_names_only_live_actions():
    from mcp_server.code_read import CODE_ACTIONS, CODE_NEXT_STEP

    import re

    assert set(re.findall(r"\bcode\.[a-z]+\b", CODE_NEXT_STEP)) <= set(CODE_ACTIONS)
    assert "github.pr" not in CODE_NEXT_STEP


def test_reference_search_with_no_match_carries_a_next_step_and_keeps_its_fields(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_fetch_reference_content", lambda pid: ("# Title\nsome prose\n", {"source": "docstore"}, None))
    out = json.loads(asyncio.run(server._reference_search({"project_id": "enceladus", "query": "_code_read_invoke"}))[0].text)
    assert out["success"] is True and out["match_count"] == 0 and out["snippets"] == []
    _assert_names_the_code_actions(out["next_step"])
    assert "not source code" in out["next_step"]
    # existing fields are unchanged
    assert {"project_id", "query", "search_mode", "match_count", "snippets", "document_info"} <= set(out)


def test_reference_search_with_a_match_has_no_next_step(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_fetch_reference_content", lambda pid: ("# Title\nthe needle is here\n", {"source": "docstore"}, None))
    out = json.loads(asyncio.run(server._reference_search({"project_id": "enceladus", "query": "needle"}))[0].text)
    assert out["match_count"] == 1 and "next_step" not in out


def test_reference_search_when_the_document_cannot_be_read_carries_a_next_step(server, monkeypatch):
    import asyncio

    err = server._error_payload("NOT_FOUND", "no reference document")
    monkeypatch.setattr(server, "_fetch_reference_content", lambda pid: (None, None, err))
    out = json.loads(asyncio.run(server._reference_search({"project_id": "enceladus", "query": "x"}))[0].text)
    assert out["success"] is False and out["error"]["code"] == "NOT_FOUND"  # the error is as it was
    _assert_names_the_code_actions(out["next_step"])


def test_an_empty_code_map_carries_a_next_step_and_a_full_one_does_not(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_coordination_api_request", lambda *a, **k: {"components": []})
    out = json.loads(asyncio.run(server._get_code_map({"project_id": "enceladus"}))[0].text)
    assert out["components"] == []
    _assert_names_the_code_actions(out["next_step"])
    monkeypatch.setattr(
        server, "_coordination_api_request",
        lambda *a, **k: {"components": [{"component_id": "comp-x", "category": "c", "transition_type": "t", "source_paths": {"primary": "p"}}]},
    )
    out = json.loads(asyncio.run(server._get_code_map({"project_id": "enceladus"}))[0].text)
    assert len(out["components"]) == 1 and "next_step" not in out


def test_compact_context_says_where_code_is_read_when_the_code_map_is_unavailable(server, monkeypatch):
    import asyncio

    from mcp_server.runtime import RUNTIME, bind_runtime

    bind_runtime(
        interface_mode=server.INTERFACE_MODE,
        invoke_raw_tool=server._invoke_raw_tool,
        raw_tool_allowed=server._raw_tool_allowed,
        result_text=server._result_text,
        error_payload=server._error_payload,
        action_catalog=server._action_catalog,
    )

    async def fake_invoke(tool, tool_args):
        if tool == "get_code_map":
            return {"tool": tool, "status": "error", "error_code": "tool_error", "payload": {}, "arguments": tool_args}
        return {"tool": tool, "status": "success", "payload": {"project_id": "enceladus", "documents": []}, "arguments": tool_args}

    monkeypatch.setattr(RUNTIME, "invoke_raw_tool", fake_invoke)
    out = json.loads(asyncio.run(server.get_compact_context_meta({"mode": "project", "project_id": "enceladus", "include_related_documents": False, "include_governance": False}))[0].text)
    blob = json.dumps(out)
    assert "code map unavailable" in blob
    _assert_names_the_code_actions(blob)


def test_the_search_description_names_source_code_and_how_to_ask_for_fewer_schemas(server):
    tool = next(t for t in server._code_mode_tool_catalog() if t.name == "search")
    text = tool.description
    for needle in ("code.repos", "code.get", "names", "via", "fewer"):
        assert needle in text, needle
    # the two filters it names are real
    import mcp_server.catalog as catalog

    assert {"search", "execute", "coordination"} <= set(catalog.VIA_ORDER)


def test_actions_schemas_can_already_be_narrowed_by_names_or_by_via(server):
    import asyncio

    from mcp_server.runtime import bind_runtime

    bind_runtime(
        interface_mode=server.INTERFACE_MODE, invoke_raw_tool=server._invoke_raw_tool,
        raw_tool_allowed=server._raw_tool_allowed, result_text=server._result_text,
        error_payload=server._error_payload, action_catalog=server._action_catalog,
    )

    def call(**arguments):
        out = asyncio.run(server.search({"action": "actions.schemas", "arguments": arguments}))
        return json.loads(out[0].text)["result"]

    everything = call()
    one = call(names=["code.get"])
    assert one["count"] == 1 and one["actions"][0]["name"] == "code.get"
    assert 0 < call(via="search")["count"] < everything["count"]
    assert len(json.dumps(one)) < len(json.dumps(everything)) / 20


def test_a_null_on_an_accepted_name_is_read_as_absent_as_before(fk):
    out = fk.client().read("code.get", {"repo": REPO, "path": "a.py", "ref": None, "line_start": None, "line_end": None})
    assert out["success"] is True
    assert fk.invokes[-1][0]["args"]["line_start"] == 1  # the default, as if it had not been sent
    out = fk.client().read("code.tree", {"repo": REPO, "path": None, "depth": None})
    assert out["success"] is True


def test_a_null_on_an_unknown_name_is_ignored_as_before_but_a_value_is_refused(fk):
    ok = fk.client().read("code.get", {"repo": REPO, "path": "a.py", "start_line": None, "end_line": None})
    assert ok["success"] is True  # nothing was asked for, so nothing can be misread
    err = fk.client().read("code.get", {"repo": REPO, "path": "a.py", "start_line": None, "end_line": 12})["error"]
    assert err["code"] == "UNKNOWN_ARGUMENT" and "'end_line'" in err["message"] and "'start_line'" not in err["message"].split("Accepted")[0]
    assert fk.client().repos({"x": None})["success"] is True


def test_the_dispatcher_adds_no_key_to_a_code_actions_arguments(server, monkeypatch):
    import asyncio

    from mcp_server.runtime import bind_runtime

    bind_runtime(
        interface_mode=server.INTERFACE_MODE, invoke_raw_tool=server._invoke_raw_tool,
        raw_tool_allowed=server._raw_tool_allowed, result_text=server._result_text,
        error_payload=server._error_payload, action_catalog=server._action_catalog,
    )
    seen = []

    class FakeClient:
        def read(self, action, args):
            seen.append(dict(args))
            return {"success": True}

        def repos(self, args=None):
            seen.append(dict(args or {}))
            return {"success": True}

    monkeypatch.setattr(server, "_code_read_client", lambda: FakeClient())
    asyncio.run(server.search({"action": "code.get", "arguments": {"repo": REPO, "path": "a"}}))
    asyncio.run(server.search({"action": "code.tree", "repo": REPO}))  # top-level form
    asyncio.run(server.search({"action": "code.repos", "arguments": {}}))
    assert seen == [{"repo": REPO, "path": "a"}, {"repo": REPO}, {}]
