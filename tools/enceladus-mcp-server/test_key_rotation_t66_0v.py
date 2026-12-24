"""ENC-TSK-T66-0V: internal-key rotation is only for a key the service did not accept.

A refusal the service makes after it accepted the key (a typed 403 such as SCI_REQUIRED/missing_sci) is final and
reaches the agent unchanged, on the HTTP path and on the direct-invoke path. A 401, a bare gateway 403 and the
key-scope 403 still rotate. If every key fails, the most informative refusal is returned, never the keyless one over
a typed one. Hermetic: urlopen and the Lambda client are fakes; no credential, no network."""
import importlib.util
import io
import json
import os
import pathlib
import sys
import urllib.error
import uuid
from unittest.mock import patch

import pytest

HERE = pathlib.Path(__file__).parent
KEY1, KEY2 = "rot-key-one-aaaa", "rot-key-two-bbbb"
SCI_BODY = {
    "success": False,
    "error": "Agent session 'S' presented no Session Claim ID (sci); agent-origin mutations require a valid SCI.",
    "error_envelope": {
        "code": "SCI_REQUIRED",
        "message": "Agent session 'S' presented no Session Claim ID (sci); agent-origin mutations require a valid SCI.",
        "retryable": False,
        "failure_classification": "deterministic-governance",
        "recommended_next_actions": ["generic advice"],
        "details": {"sci_failure_mode": "missing_sci"},
    },
    "sci_failure_mode": "missing_sci",
}
UNAUTH_BODY = {
    "success": False,
    "error": "Unauthorized: valid session or internal key required",
    "error_envelope": {
        "code": "PERMISSION_DENIED",
        "message": "Unauthorized: valid session or internal key required",
        "retryable": False,
        "failure_classification": "human-override-required",
        "recommended_next_actions": ["This action is outside agent authority. Surface to io: use the PWA."],
        "details": {},
    },
}
SCOPE_BODY = {"success": False, "error": "Forbidden: internal key scope is insufficient for this operation.",
              "error_envelope": {"code": "PERMISSION_DENIED",
                                 "message": "Forbidden: internal key scope is insufficient for this operation.",
                                 "retryable": False, "details": {}}}
GATEWAY_BODY = {"message": "Forbidden"}


def _load_server():
    name = f"enceladus_server_t66_0v_{uuid.uuid4().hex}"
    env = {"ENCELADUS_COMPACT_CONTEXT_ROUTE": "off", "ENCELADUS_MCP_INTERFACE_MODE": "raw",
           "ENCELADUS_WRITE_AUDIT_STDOUT": "1"}
    with patch.dict(os.environ, env, clear=False):
        spec = importlib.util.spec_from_file_location(name, HERE / "server.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    for base in ("TRACKER", "DOCUMENT", "CHECKOUT_SERVICE", "DEPLOY", "PROJECTS", "COORDINATION"):
        setattr(module, f"{base}_API_BASE", f"https://example.invalid/{base.lower()}")
    module.CHANGELOG_API_BASE = "https://example.invalid/changelog" if hasattr(module, "CHANGELOG_API_BASE") else None
    for attr in ("TRACKER", "DEPLOY", "PROJECTS", "COORDINATION"):
        setattr(module, f"{attr}_API_INTERNAL_API_KEY", KEY1)
        setattr(module, f"{attr}_API_INTERNAL_API_KEYS", (KEY2,))
    module.COMMON_INTERNAL_API_KEYS = ()
    return module


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("WRITE_TOOL_INVOKE_MODE", "ENVIRONMENT_SUFFIX", "ENV_SUFFIX", "AWS_LAMBDA_FUNCTION_NAME"):
        monkeypatch.delenv(name, raising=False)


class _Ok:
    status = 200

    def __init__(self, body=None):
        self.body = json.dumps(body or {"success": True}).encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(status, body):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return urllib.error.HTTPError("https://example.invalid/x", status, "refused", {}, io.BytesIO(raw))


class FakeUrlopen:
    """Queued answers (an exception to raise, or a context manager to return); records the key of every attempt."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.keys = []

    def __call__(self, req, timeout=None, context=None):
        self.keys.append(req.get_header("X-coordination-internal-key"))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


# ----------------------------------------------------------------------------------------------- the rule itself
@pytest.mark.parametrize("status,body,rotate", [
    (401, UNAUTH_BODY, True),
    (401, {}, True),
    (403, GATEWAY_BODY, True),
    (403, {}, True),
    (403, {"error": "Forbidden"}, True),
    (403, SCOPE_BODY, True),
    (403, SCI_BODY, False),
    (403, {"success": False, "error_envelope": {"code": "COMPONENT_DECIDER_REQUIRED", "message": "x"}}, False),
    (403, {"success": False, "error": {"code": "PERMISSION_DENIED", "message": "Cognito-only"}}, False),
    (404, {}, False),
    (409, SCI_BODY, False),
    (500, {}, False),
])
def test_key_not_accepted_rule(status, body, rotate):
    assert _load_server()._key_not_accepted(status, body) is rotate


def test_best_refusal_prefers_typed_then_bare_403_then_401_and_keeps_earliest_on_tie():
    s = _load_server()
    typed, bare, unauth_first, unauth_last = (403, SCI_BODY), (403, GATEWAY_BODY), (401, {"n": 1}), (401, {"n": 2})
    assert s._best_refusal([unauth_first, bare, unauth_last]) is bare
    assert s._best_refusal([unauth_first, typed, unauth_last]) is typed
    assert s._best_refusal([unauth_first, unauth_last]) is unauth_first
    assert s._best_refusal([bare, typed]) is typed


# ----------------------------------------------------------------------------------------------- HTTP path
def _call_checkout(s):
    return s._checkout_api_request("POST", "/enceladus/task/ENC-TSK-1/log", payload={"x": 1})


def test_http_typed_403_on_first_key_stops_rotation_and_returns_unchanged():
    s = _load_server()
    fake = FakeUrlopen(_http_error(403, SCI_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    assert fake.keys == [KEY1]  # one attempt: the later keys and the keyless one were never tried
    assert out["success"] is False
    assert out["error_envelope"]["code"] == "SCI_REQUIRED"
    assert out["error_envelope"]["details"]["sci_failure_mode"] == "missing_sci"
    assert "human-override-required" not in json.dumps(out)


def test_http_missing_sci_carries_the_next_step_and_not_io():
    s = _load_server()
    with patch.object(s.urllib.request, "urlopen", FakeUrlopen(_http_error(403, SCI_BODY))):
        out = _call_checkout(s)
    env = out["error_envelope"]
    assert env["failure_classification"] == "deterministic-governance"
    advice = " ".join(env["recommended_next_actions"])
    assert "sci" in advice and "agent.claim" in advice and "register" in advice
    assert "Surface to io" not in advice and "outside agent authority" not in advice.replace("not an authority block", "")


def test_http_401_rotates_to_the_next_key():
    s = _load_server()
    fake = FakeUrlopen(_http_error(401, UNAUTH_BODY), _Ok({"success": True, "via": "k2"}))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    assert out == {"success": True, "via": "k2"}
    assert fake.keys == [KEY1, KEY2]


@pytest.mark.parametrize("body", [SCOPE_BODY, GATEWAY_BODY])
def test_http_key_scope_and_bare_gateway_403_still_rotate(body):
    s = _load_server()
    fake = FakeUrlopen(_http_error(403, body), _Ok())
    with patch.object(s.urllib.request, "urlopen", fake):
        assert _call_checkout(s)["success"] is True
    assert fake.keys == [KEY1, KEY2]


def test_http_typed_403_on_a_later_key_stops_there():
    s = _load_server()
    fake = FakeUrlopen(_http_error(401, UNAUTH_BODY), _http_error(403, SCI_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    assert fake.keys == [KEY1, KEY2]
    assert out["error_envelope"]["code"] == "SCI_REQUIRED"


def test_http_all_keys_bad_returns_the_most_informative_never_the_keyless_one():
    s = _load_server()
    # key 1: a bare gateway 403 (informative); key 2: 401; keyless: 401 (the old answer)
    fake = FakeUrlopen(_http_error(403, {"message": "Forbidden by gateway"}), _http_error(401, UNAUTH_BODY),
                       _http_error(401, UNAUTH_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    assert fake.keys == [KEY1, KEY2, None]
    assert out["success"] is False and out["error"] != UNAUTH_BODY["error"]


def test_http_all_keys_401_returns_the_first_keyed_answer():
    s = _load_server()
    first = dict(UNAUTH_BODY, error="first keyed answer")
    first["error_envelope"] = dict(UNAUTH_BODY["error_envelope"], message="first keyed answer")
    fake = FakeUrlopen(_http_error(401, first), _http_error(401, UNAUTH_BODY), _http_error(401, UNAUTH_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    assert out["error"] == "first keyed answer"


def test_http_success_is_returned_at_once_and_never_repeated():
    s = _load_server()
    fake = FakeUrlopen(_Ok({"success": True, "written": 1}))
    with patch.object(s.urllib.request, "urlopen", fake):
        assert _call_checkout(s) == {"success": True, "written": 1}
    assert fake.keys == [KEY1]


def test_http_a_5xx_is_final_and_not_rotated():
    s = _load_server()
    fake = FakeUrlopen(_http_error(500, {"error": "boom"}))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    assert fake.keys == [KEY1] and out["success"] is False


_LOOPS = {
    "tracker": lambda s: s._tracker_api_request("POST", "/enceladus/task", payload={"t": 1}),
    "deploy": lambda s: s._deploy_api_request("GET", "/enceladus/state"),
    "changelog": lambda s: s._changelog_api_request("GET", "/versions"),
    "projects": lambda s: s._projects_api_request("GET", "/enceladus"),
    "coordination": lambda s: s._coordination_api_request("POST", "/x", payload={"a": 1}),
}


@pytest.mark.parametrize("name", sorted(_LOOPS))
def test_every_http_loop_stops_at_a_typed_403_and_rotates_on_401(name):
    s = _load_server()
    fake = FakeUrlopen(_http_error(403, SCI_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _LOOPS[name](s)
    assert len(fake.keys) == 1 and out["error_envelope"]["code"] == "SCI_REQUIRED"
    fake = FakeUrlopen(_http_error(401, UNAUTH_BODY), _Ok({"success": True}))
    with patch.object(s.urllib.request, "urlopen", fake):
        assert _LOOPS[name](s)["success"] is True
    assert len(fake.keys) == 2 and fake.keys[0] != fake.keys[1]


@pytest.mark.parametrize("name", sorted(_LOOPS))
def test_every_http_loop_returns_the_informative_refusal_when_all_keys_fail(name):
    s = _load_server()
    n_keys = 2
    fake = FakeUrlopen(_http_error(401, UNAUTH_BODY), _http_error(403, {"message": "bare"}))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _LOOPS[name](s)
    assert len(fake.keys) == n_keys
    assert out["success"] is False and out["error"] != UNAUTH_BODY["error"]


# ----------------------------------------------------------------------------------------------- desk write path
def test_desk_write_typed_403_without_verb_is_final():
    s = _load_server()
    s.TRACKER_API_INTERNAL_API_KEYS = (KEY2,)
    fake = FakeUrlopen(_http_error(403, SCI_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        status, body = s._desk_write_request("/github/pr/open", {"a": 1}, 5)
    assert status == 403 and body["error_envelope"]["code"] == "SCI_REQUIRED" and fake.keys == [KEY1]


def test_desk_write_401_rotates_and_all_bad_returns_the_best():
    s = _load_server()
    fake = FakeUrlopen(_http_error(401, UNAUTH_BODY), _Ok({"success": True}))
    with patch.object(s.urllib.request, "urlopen", fake):
        status, body = s._desk_write_request("/github/pr/open", {"a": 1}, 5)
    assert status == 200 and fake.keys == [KEY1, KEY2]
    fake = FakeUrlopen(_http_error(403, {"message": "bare"}), _http_error(401, UNAUTH_BODY), _http_error(401, UNAUTH_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        status, body = s._desk_write_request("/github/pr/open", {"a": 1}, 5)
    assert status == 403 and body == {"message": "bare"} and fake.keys == [KEY1, KEY2, None]


# ----------------------------------------------------------------------------------------------- direct path
class _Payload:
    def __init__(self, data):
        self._d = data

    def read(self):
        return self._d


class FakeLambda:
    def __init__(self, replies):
        self.calls = []
        self.replies = list(replies)

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        return {"Payload": _Payload(json.dumps(self.replies.pop(0)).encode())}

    def keys(self):
        return [json.loads(c["Payload"])["headers"].get("x-coordination-internal-key") for c in self.calls]


def _reply(status, body):
    return {"statusCode": status, "body": json.dumps(body)}


def _direct(monkeypatch, replies):
    s = _load_server()
    monkeypatch.setenv("WRITE_TOOL_INVOKE_MODE", "direct")
    s._lambda_client = FakeLambda(replies)
    return s, s._lambda_client


def test_direct_typed_403_on_first_key_stops_and_is_returned_unchanged(monkeypatch):
    s, fake = _direct(monkeypatch, [_reply(403, SCI_BODY)])
    with patch.object(s.urllib.request, "urlopen", side_effect=AssertionError("no HTTP fallback")):
        out = _call_checkout(s)
    assert fake.keys() == [KEY1]
    assert out["error_envelope"]["code"] == "SCI_REQUIRED"
    assert out["error_envelope"]["details"]["sci_failure_mode"] == "missing_sci"
    assert "agent.claim" in " ".join(out["error_envelope"]["recommended_next_actions"])


def test_direct_401_rotates_then_success_is_not_repeated(monkeypatch):
    s, fake = _direct(monkeypatch, [_reply(401, UNAUTH_BODY), _reply(200, {"success": True}), _reply(200, {"success": False})])
    assert _call_checkout(s)["success"] is True
    assert fake.keys() == [KEY1, KEY2] and len(fake.replies) == 1  # the third reply was never consumed


def test_direct_key_scope_403_rotates(monkeypatch):
    s, fake = _direct(monkeypatch, [_reply(403, SCOPE_BODY), _reply(200, {"success": True})])
    assert _call_checkout(s)["success"] is True and fake.keys() == [KEY1, KEY2]


def test_direct_non_json_403_rotates_like_before(monkeypatch):
    s, fake = _direct(monkeypatch, [{"statusCode": 403, "body": "Forbidden"}, _reply(200, {"success": True})])
    assert _call_checkout(s)["success"] is True and fake.keys() == [KEY1, KEY2]


def test_direct_all_keys_bad_returns_most_informative_not_the_keyless_one(monkeypatch):
    s, fake = _direct(monkeypatch, [_reply(403, {"message": "bare"}), _reply(401, UNAUTH_BODY), _reply(401, UNAUTH_BODY)])
    out = _call_checkout(s)
    assert fake.keys() == [KEY1, KEY2, None]
    assert out["success"] is False and out["error"] != UNAUTH_BODY["error"]


def test_direct_tracker_typed_403_is_final(monkeypatch):
    s, fake = _direct(monkeypatch, [_reply(403, SCI_BODY)])
    out = s._tracker_api_request("POST", "/enceladus/task", payload={})
    assert out["error_envelope"]["code"] == "SCI_REQUIRED" and fake.keys() == [KEY1]


# ----------------------------------------------------------------------------------------------- secrets
def test_no_key_in_the_answer_or_the_logs(monkeypatch, capsys, caplog):
    s = _load_server()
    fake = FakeUrlopen(_http_error(401, UNAUTH_BODY), _http_error(403, SCI_BODY))
    with patch.object(s.urllib.request, "urlopen", fake):
        out = _call_checkout(s)
    seen = json.dumps(out) + capsys.readouterr().out + capsys.readouterr().err + caplog.text
    assert KEY1 not in seen and KEY2 not in seen


def test_sci_next_steps_leave_other_refusals_alone():
    s = _load_server()
    with patch.object(s.urllib.request, "urlopen", FakeUrlopen(_http_error(401, UNAUTH_BODY), _http_error(401, UNAUTH_BODY),
                                                                _http_error(401, UNAUTH_BODY))):
        out = _call_checkout(s)
    assert out["error_envelope"]["code"] == "PERMISSION_DENIED"
    assert out["error_envelope"]["recommended_next_actions"] == UNAUTH_BODY["error_envelope"]["recommended_next_actions"]
