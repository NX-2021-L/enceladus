"""ENC-TSK-T66-0C: the three pull request desk writes on the MCP server (BRD DOC-DAA271DB76AF 5.5, surfaces S1, S2, S4).

github.pr.open, github.pr.merge and github.pr.update_branch are thin clients of the checkout-service routes of
ENC-TSK-T66-0B (PR 2053). No network, no AWS, no credential: the route is a fake.

What these tests hold:

* an argument the action does not know is refused before any call, with a hint at the likely intended name;
* provider, sci and governance_hash go to the route untouched; the route's refusals come back with its code and its
  words, plus the rule and the next step; a 403 on a write verb names the rule and how to ask for the lease;
* no response and no error carries a pull request title, a body or a token: proved over EVERY refusal path;
* a merge, an update or an open whose answer did not arrive is never sent twice by this layer: the error says the
  outcome is unknown and to read github.pr.status first.

Token-shaped values are assembled from fragments at run time, so no secret-shaped literal is committed.
"""
from __future__ import annotations

import asyncio
import io
import json
import socket
import sys
import urllib.error
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import desk_write as dw  # noqa: E402

TASK = "ENC-TSK-T66-0C"
SES = "ENC-SES-1FV"
SCI = "SCI-" + "0" * 32
GOV = "g" * 64

# Planted values. None of them may appear in any answer.
TOKEN_A = "ghs_" + "Ab1" * 12
TOKEN_B = "github_pat_" + "Z9" * 15
TOKEN_C = "gh" + "p_" + "q" * 36
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
TITLE = "SECRET-PR-TITLE about a private matter"
BODY = "SECRET-PR-BODY with the private details"


def fake_parse(record_id):
    try:
        prefix, kind, rest = record_id.split("-", 2)
        return {"ENC": "enceladus", "DVP": "devops"}[prefix], {"TSK": "task", "ISS": "issue"}[kind], record_id
    except (ValueError, KeyError):
        raise ValueError("not a record id") from None


class Route:
    """post(path, payload, timeout) -> (status, body). One answer, called any number of times; counts the calls."""

    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer if answer is not None else (200, {"success": True, "verb": "pr_open", "repo": "NX-2021-L/enceladus"})

    def __call__(self, path, payload, timeout):
        self.calls.append((path, dict(payload), timeout))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def client(self):
        return dw.DeskWriteClient(post=self, parse_record_id=fake_parse)


def args_for(action, **over):
    base = {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV}
    if action == "github.pr.open":
        base["draft"] = False
    elif action == "github.commit.create":  # ENC-TSK-T66-0O
        base.update(branch="agent/enc-tsk-x", base_sha="a" * 40, message="m", files=[{"path": "a.txt", "content": "x"}])
    else:
        base["pr_number"] = 12
        if action == "github.pr.label":  # ENC-TSK-U07
            base["label"] = "cost-approved"
    base.update(over)
    return base


ACTIONS = list(dw.DESK_WRITE_ACTIONS)


def envelope(code, message, status=409, **details):
    """The shape checkout_service._error produces: the envelope plus the details lifted to the top level."""
    details = dict(details)
    details.setdefault("verb", "pr_merge")
    body = {
        "success": False, "error": message,
        "error_envelope": {"code": code, "message": message, "retryable": False, "details": dict(details),
                           "recommended_next_actions": ["x"], "failure_classification": "y"},
    }
    body.update(details)
    return status, body


# ------------------------------------------------------------------- the call
@pytest.mark.parametrize("action,verb", [("github.pr.open", "pr_open"), ("github.pr.merge", "pr_merge"), ("github.pr.update_branch", "pr_update_branch")])
def test_each_action_makes_one_post_on_its_route(action, verb):
    rt = Route()
    out = rt.client().write(action, args_for(action))
    assert out["success"] is True
    assert len(rt.calls) == 1
    path, payload, timeout = rt.calls[0]
    assert path == f"/enceladus/task/{TASK}/{verb}"
    assert timeout < 30  # the MCP function has 30 s
    assert payload["provider"] == SES and payload["sci"] == SCI and payload["governance_hash"] == GOV
    if action == "github.pr.open":
        assert payload["draft"] is False and "pr_number" not in payload
    else:
        assert payload["pr_number"] == 12 and "draft" not in payload


def test_provider_sci_and_the_hash_go_through_untouched_the_server_judges_them():
    rt = Route()
    rt.client().write("github.pr.merge", args_for("github.pr.merge", provider="  ENC-SES-0NOTLIVE ", sci="not-a-sci", governance_hash="stale"))
    _, payload, _ = rt.calls[0]
    assert payload["provider"] == "ENC-SES-0NOTLIVE" and payload["sci"] == "not-a-sci" and payload["governance_hash"] == "stale"


def test_a_pr_number_given_as_digits_is_an_integer_and_nothing_else_is_accepted():
    rt = Route()
    rt.client().write("github.pr.merge", args_for("github.pr.merge", pr_number="42"))
    assert rt.calls[0][1]["pr_number"] == 42
    for bad in (0, -3, "x", "4.5", None, True, 1.5, [1]):
        rt2 = Route()
        out = rt2.client().write("github.pr.merge", args_for("github.pr.merge", pr_number=bad))
        assert out["error"]["code"] == "INVALID_INPUT", bad
        assert rt2.calls == [], f"no call may be spent on pr_number={bad!r}"


def test_record_id_provider_and_sci_are_required_before_a_call():
    for name in ("record_id", "provider", "sci"):
        for action in ACTIONS:
            rt = Route()
            args = args_for(action)
            args.pop(name)
            out = rt.client().write(action, args)
            assert out["error"]["code"] == "INVALID_INPUT" and name in out["error"]["message"], (action, name)
            assert rt.calls == []
    rt = Route()
    assert rt.client().write("github.pr.open", args_for("github.pr.open", record_id="ENC-ISS-001"))["error"]["code"] == "INVALID_INPUT"
    assert rt.client().write("github.pr.open", args_for("github.pr.open", record_id="nonsense"))["error"]["code"] == "INVALID_INPUT"
    assert rt.calls == []


def test_draft_must_be_a_boolean():
    rt = Route()
    assert rt.client().write("github.pr.open", args_for("github.pr.open", draft="yes"))["error"]["code"] == "INVALID_INPUT"
    assert rt.calls == []


# ------------------------------------------------------------------- unknown arguments
@pytest.mark.parametrize("name,hint", [
    ("task_id", "record_id"), ("pr", "pr_number"), ("number", "pr_number"), ("pull_number", "pr_number"),
    ("session_id", "provider"), ("claim_id", "sci"), ("title", "record_id"), ("merge_method", "pr_number"),
])
def test_an_unknown_argument_is_refused_with_a_hint_and_nothing_is_called(name, hint):
    rt = Route()
    out = rt.client().write("github.pr.merge", args_for("github.pr.merge", **{name: "x"}))
    assert out["success"] is False and out["error"]["code"] == "UNKNOWN_ARGUMENT"
    msg = out["error"]["message"]
    assert f"'{name}'" in msg and f"did you mean '{hint}'?" in msg and "Nothing was written" in msg
    assert "Accepted arguments:" in msg and "pr_number" in msg
    assert rt.calls == []


def test_a_null_valued_unknown_name_is_ignored_as_in_the_code_actions():
    rt = Route()
    assert rt.client().write("github.pr.open", args_for("github.pr.open", title=None))["success"] is True
    assert len(rt.calls) == 1 and "title" not in rt.calls[0][1]


def test_open_does_not_accept_pr_number_and_merge_does_not_accept_draft():
    rt = Route()
    assert rt.client().write("github.pr.open", args_for("github.pr.open", pr_number=3))["error"]["code"] == "UNKNOWN_ARGUMENT"
    assert rt.client().write("github.pr.merge", args_for("github.pr.merge", draft=True))["error"]["code"] == "UNKNOWN_ARGUMENT"
    assert rt.calls == []


# ------------------------------------------------------------------- the route's refusals come back as they are
def test_a_403_on_a_write_verb_names_the_rule_and_how_to_ask_for_the_lease():
    msg = ("Write verbs on this repo need the delivery lease (BRD DOC-DAA271DB76AF section 5.5, A-14). io grants it to one "
           "server-minted session at a time. Ask for it by filing an escalation (mutation_type delivery_lease, payload "
           "{repo, session_id}) against the task you are delivering; io approves it in his queue.")
    rt = Route(envelope("WRITE_VERB_NOT_ALLOWED", msg, 403, verb="pr_open", lease_reason="no_lease"))
    out = rt.client().write("github.pr.open", args_for("github.pr.open"))
    err = out["error"]
    assert out["success"] is False and err["code"] == "WRITE_VERB_NOT_ALLOWED" and err["status"] == 403
    assert msg in err["message"], "the server's words come back unchanged"
    assert "Rule:" in err["message"] and "Delivery lease" in err["message"]
    assert "delivery_lease" in err["message"] and "Next step (io)" in err["message"]
    assert err["details"]["next_step_owner"] == "io" and "delivery_lease" in err["details"]["next_step"]
    assert err["details"]["lease_reason"] == "no_lease"
    assert len(rt.calls) == 1, "a refusal is not retried"
    # The lease ends with the session, not at a deadline; ask for merge_when_green in the same card (ENC-TSK-T66-0C review).
    step = err["details"]["next_step"]
    assert "7 days" not in step and "deadline" not in step
    assert "idle for 2 hours" in step and "24 hours after its claim" in step
    assert "merge_when_green true in the same card" in step and "no separate working branch" in step


def test_merge_needs_io_word_and_production_is_ios_name_their_rules():
    out = Route(envelope("MERGE_NEEDS_IO_WORD", "This repo's merge mark is io's word.", 403)).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["code"] == "MERGE_NEEDS_IO_WORD" and "GitHub rule 5" in out["error"]["message"] and "merge_when_green" in out["error"]["message"]
    out = Route(envelope("PRODUCTION_IS_IOS", "A pull request into the production branch is io's.", 403, base="main")).client().write("github.pr.open", args_for("github.pr.open"))
    assert out["error"]["code"] == "PRODUCTION_IS_IOS" and "GitHub rule 6" in out["error"]["message"] and out["error"]["details"]["base"] == "main"


def test_production_is_ios_also_covers_a_repo_with_no_separate_working_branch():
    out = Route(envelope("PRODUCTION_IS_IOS", "no working branch here", 403, base="main")).client().write("github.pr.merge", args_for("github.pr.merge"))
    step = out["error"]["details"]["next_step"]
    assert "no separate working branch" in step and "default branch is a production merge" in step and "io merges it" in step


def test_desk_not_configured_means_the_settings_are_missing_on_this_plane():
    status, body = envelope("DESK_NOT_CONFIGURED", "the desk write verbs are not configured on this plane (DELIVERY_LEASE_REPOS unset); nothing was done", 503,
                            missing=["DELIVERY_LEASE_REPOS", "DELIVERY_LEASE_API_BASE"])
    out = Route((status, body)).client().write("github.pr.open", args_for("github.pr.open"))
    err = out["error"]
    assert err["code"] == "DESK_NOT_CONFIGURED" and err["status"] == 503, "a 503 with a code is a known refusal, not an unknown outcome"
    assert err["details"]["next_step_owner"] == "platform"
    assert "details.missing" in err["details"]["next_step"] and "nothing was done" in err["details"]["next_step"]
    assert "Do not write another way" in err["details"]["next_step"] and "working branch" not in err["details"]["next_step"]
    assert err["details"]["missing"] == ["DELIVERY_LEASE_REPOS", "DELIVERY_LEASE_API_BASE"]


def test_repo_ambiguous_has_its_own_entry():
    out = Route(envelope("REPO_AMBIGUOUS", "project enceladus lists 2 writable repos; set github_repo on the task to pick one", 422)).client().write("github.pr.open", args_for("github.pr.open"))
    err = out["error"]
    assert err["code"] == "REPO_AMBIGUOUS" and err["details"]["next_step_owner"] == "caller" and "github_repo" in err["details"]["next_step"]
    assert err["details"]["next_step"] != dw._DEFAULT_REFUSAL[2]


def test_the_new_codes_of_the_route_are_named_not_swallowed():
    for code in ("DESK_NOT_CONFIGURED", "PRODUCTION_IS_IOS", "REPO_AMBIGUOUS"):
        out = Route(envelope(code, "the route says so", 403)).client().write("github.pr.open", args_for("github.pr.open"))
        err = out["error"]
        assert err["code"] == code and "the route says so" in err["message"] and err["details"]["rule"] and err["details"]["next_step"]
        assert err["details"]["next_step"] != dw._DEFAULT_REFUSAL[2], "its own step, not the generic one"


def test_a_pull_request_in_a_refusal_survives_without_its_title_or_body():
    pr = {"number": 12, "url": "https://github.com/NX-2021-L/enceladus/pull/12", "state": "open", "draft": False,
          "head": {"ref": "agent/x", "sha": "a" * 40}, "base": "v4/main", "merged": False, "title": TITLE, "body": BODY}
    out = Route(envelope("PR_EXISTS", "a pull request is already open on that branch", 409, verb="pr_open", pr=pr)).client().write("github.pr.open", args_for("github.pr.open"))
    kept = out["error"]["details"]["pr"]
    assert kept["number"] == 12 and kept["head"]["ref"] == "agent/x" and kept["base"] == "v4/main"
    wire = json.dumps(out)
    assert TITLE not in wire and BODY not in wire and "title" not in kept and "body" not in kept


def test_check_lines_in_a_refusal_survive():
    runs = [{"workflow": "CI", "status": "completed", "conclusion": "failure", "url": "https://github.com/o/r/actions/runs/1"}]
    out = Route(envelope("CHECKS_NOT_GREEN", "the merge is refused: CI failed", 409, runs=runs, head_sha="a" * 40)).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["details"]["runs"] == runs and out["error"]["details"]["head_sha"] == "a" * 40


def test_the_status_of_the_route_is_kept():
    for code, status in (("NOT_FOUND", 404), ("NOT_MERGEABLE", 409), ("UPSTREAM_GITHUB", 502), ("LEASE_CHECK_FAILED", 503), ("CALLER_NOT_A_SESSION", 403)):
        out = Route(envelope(code, "m", status)).client().write("github.pr.merge", args_for("github.pr.merge"))
        assert out["error"]["status"] == status and out["error"]["code"] == code


def test_an_unknown_code_keeps_its_name_and_gets_the_generic_rule():
    out = Route(envelope("SOMETHING_NEW", "the route said something new", 409)).client().write("github.pr.merge", args_for("github.pr.merge"))
    err = out["error"]
    assert err["code"] == "SOMETHING_NEW" and "the route said something new" in err["message"] and "GitHub rule 9" in err["message"]


def test_a_success_is_passed_on_without_status_keys():
    body = {"success": True, "verb": "pr_merge", "repo": "NX-2021-L/enceladus", "pr_number": 12, "merged": True,
            "merge_sha": "c" * 40, "head_sha": "a" * 40, "merged_at": "2026-12-23T07:00:00Z", "branch_kept": True,
            "status": 200, "statusCode": 200}
    out = Route((200, body)).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["success"] is True and out["merged"] is True and out["merge_sha"] == "c" * 40 and out["branch_kept"] is True
    assert "status" not in out and "statusCode" not in out


# ------------------------------------------------------------------- no title, body or token: every path
def _poison(extra=None):
    """A route answer in which every field a session could see carries a planted title, body or token."""
    base = {
        "title": TITLE, "body": BODY, "pr_title": TITLE, "pr_body": BODY, "token": TOKEN_A, "authorization": "Bearer " + TOKEN_B,
        "upstream_message": f"GitHub said {TOKEN_C} and {AWS_KEY} for the pull request",
        "advance_error": f"tracker said {TOKEN_A}",
        "pr": {"number": 7, "url": "https://github.com/o/r/pull/7", "state": "open", "title": TITLE, "body": BODY,
               "head": {"ref": f"agent/{TOKEN_B}", "sha": "a" * 40}},
        "runs": [{"workflow": f"CI {TOKEN_C}", "title": TITLE, "conclusion": "failure"}],
    }
    base.update(extra or {})
    return base


PLANTED = (TITLE, BODY, TOKEN_A, TOKEN_B, TOKEN_C, AWS_KEY)


def assert_clean(out):
    wire = json.dumps(out)
    for planted in PLANTED:
        assert planted not in wire, f"{planted[:12]}... leaked"
    low = wire.lower()
    assert '"title"' not in low and '"body"' not in low and '"token"' not in low and '"authorization"' not in low
    assert "error_envelope" not in low


ROUTE_CODES = sorted(c for c in dw._REFUSALS if c not in ("UNKNOWN_ARGUMENT", "WRITE_OUTCOME_UNKNOWN", "DESK_WRITE_ERROR"))


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("code", ROUTE_CODES + ["SOMETHING_NEW", ""])
def test_no_title_body_or_token_on_any_refusal_the_route_can_send(action, code):
    status, body = envelope(code or "X", f"message with {TOKEN_A} in it", 409, verb=dw.VERBS[action], **_poison())
    if not code:
        body["error_envelope"].pop("code")  # a route answer with no code at all
    out = Route((status, body)).client().write(action, args_for(action))
    assert out["success"] is False
    assert_clean(out)


@pytest.mark.parametrize("action", ACTIONS)
def test_no_title_body_or_token_on_a_success(action):
    status, body = 200, {"success": True, "verb": dw.VERBS[action], "repo": "NX-2021-L/enceladus", "merge_sha": "c" * 40, **_poison()}
    out = Route((status, body)).client().write(action, args_for(action))
    assert out["success"] is True
    assert_clean(out)
    assert out["merge_sha"] == "c" * 40


@pytest.mark.parametrize("action", ACTIONS)
def test_no_title_body_or_token_on_the_refusals_made_here(action):
    paths = {
        "unknown name that is a token": args_for(action, **{TOKEN_A: "x"}),
        "unknown name with a title": args_for(action, **{TITLE: "x"}),
        "record_id that is a token": args_for(action, record_id=TOKEN_B),
        "record_id that is a body": args_for(action, record_id=BODY),
        "missing provider": {k: v for k, v in args_for(action).items() if k != "provider"},
    }
    if action != "github.pr.open":
        paths["bad pr_number"] = args_for(action, pr_number=TOKEN_C)
    else:
        paths["bad draft"] = args_for(action, draft=TOKEN_C)
    for label, args in paths.items():
        rt = Route()
        out = rt.client().write(action, args)
        assert out["success"] is False, label
        assert_clean(out)
        assert rt.calls == [], label


@pytest.mark.parametrize("action", ACTIONS)
def test_no_title_body_or_token_when_the_outcome_is_unknown(action):
    for failure in (dw.WriteOutcomeUnknown(), None):
        rt = Route(dw.WriteOutcomeUnknown() if failure else (504, {}))
        out = rt.client().write(action, args_for(action))
        assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN"
        assert_clean(out)


@pytest.mark.parametrize("answer", [(500, {"message": TOKEN_A}), (418, {"error": BODY}), (200, {"success": False, "error": TITLE}), (403, {"error": {"code": "X", "message": TOKEN_B}}), (302, "not a dict")])
def test_no_title_body_or_token_on_odd_answers(answer):
    out = Route(answer).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["success"] is False
    assert_clean(out)


def test_the_forbidden_keys_are_dropped_at_any_depth():
    cleaned = dw.strip_forbidden({"a": {"b": [{"title": 1, "keep": 2, "c": {"body": 3, "ok": 4}}]}, "token": 5})
    assert cleaned == {"a": {"b": [{"keep": 2, "c": {"ok": 4}}]}}


# ------------------------------------------------------------------- never retried; the outcome is unknown
@pytest.mark.parametrize("action", ACTIONS)
def test_a_timeout_is_never_retried_and_the_error_says_the_outcome_is_unknown(action):
    rt = Route(dw.WriteOutcomeUnknown())
    out = rt.client().write(action, args_for(action))
    err = out["error"]
    assert len(rt.calls) == 1, "the layer never sends a write twice"
    assert err["code"] == "WRITE_OUTCOME_UNKNOWN" and err["status"] == 504 and err["retryable"] is False
    assert "outcome is unknown" in err["message"] and "github.pr.status" in err["message"] and "Do not repeat it" in err["message"]
    assert err["details"]["next_step_owner"] == "caller"


@pytest.mark.parametrize("status", [502, 503, 504])
def test_a_gateway_timeout_with_no_body_is_an_unknown_outcome_too(status):
    rt = Route((status, {}))
    out = rt.client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN" and len(rt.calls) == 1


GATEWAY_BODIES = [
    (503, {"message": "Service Unavailable"}),
    (500, {"message": "Internal Server Error"}),
    (502, {"message": "Bad Gateway"}),
    (504, {"message": "Endpoint request timed out"}),
]


@pytest.mark.parametrize("status,body", GATEWAY_BODIES)
@pytest.mark.parametrize("action", ACTIONS)
def test_a_gateway_answer_with_a_json_body_is_an_unknown_outcome(action, status, body):
    """An HTTP API words a timeout or a crashed function as JSON. A merge may have happened: it is never DESK_WRITE_ERROR."""
    rt = Route((status, dict(body)))
    out = rt.client().write(action, args_for(action))
    assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN" and len(rt.calls) == 1
    assert "github.pr.status" in out["error"]["message"]
    assert_clean(out)


@pytest.mark.parametrize("body", [{}, {"merged": True}, {"success": False}, {"message": "OK"}, "not a dict", None, ["x"]])
@pytest.mark.parametrize("action", ACTIONS)
def test_a_2xx_without_success_true_is_an_unknown_outcome(action, body):
    out = Route((200, body)).client().write(action, args_for(action))
    assert out["success"] is False and out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN"
    assert_clean(out)


def test_a_5xx_that_carries_the_desks_own_answer_stays_a_known_refusal():
    for status, (code, extra) in ((503, ("DESK_NOT_CONFIGURED", {})), (502, ("UPSTREAM_GITHUB", {})), (500, ("UPSTREAM_TRACKER", {}))):
        out = Route(envelope(code, "the desk says so", status, **extra)).client().write("github.pr.merge", args_for("github.pr.merge"))
        assert out["error"]["code"] == code and out["error"]["status"] == status
    # the verb alone (a body the desk wrote without an envelope) is also the desk's
    out = Route((500, {"success": False, "verb": "pr_merge", "error": "boom"})).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["code"] == "DESK_WRITE_ERROR"


def test_a_4xx_from_the_gateway_is_not_an_unknown_outcome():
    out = Route((404, {"message": "Not Found"})).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["code"] == "DESK_WRITE_ERROR"


def test_a_502_with_a_reason_is_a_known_failure_not_an_unknown_outcome():
    out = Route(envelope("UPSTREAM_GITHUB", "GitHub answered 502 for merging the pull request", 502, upstream_status=502)).client().write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["code"] == "UPSTREAM_GITHUB"


# ------------------------------------------------------------------- the server wiring (no network)
@pytest.fixture
def server():
    import server as srv

    return srv


def test_the_three_actions_are_registered_under_execute_with_a_governance_hash(server):
    for action in dw.DESK_WRITE_ACTIONS:
        entry = server._EXECUTE_ACTIONS[action]
        assert entry["requires_governance_hash"] is True and entry["annotations"]["readOnlyHint"] is False
        assert entry["annotations"]["idempotentHint"] is False, "a merge is not idempotent: no client may assume it can be repeated"
        assert entry["tool"] in server._TOOL_HANDLERS and entry["tool"] in server.WRITE_AUDIT_TOOLS
    assert not set(dw.DESK_WRITE_ACTIONS) & set(server._SEARCH_ACTIONS)


def _resp(status=200, body=b'{"success": true}'):
    class R:
        def __init__(self):
            self.status = status

        def read(self):
            return body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    return R()


def test_the_transport_posts_once_with_the_internal_key_and_never_logs_it(server, monkeypatch, caplog):
    seen = []

    def fake_urlopen(req, timeout=None, context=None):
        seen.append(dict(url=req.full_url, method=req.get_method(), timeout=timeout, headers=dict(req.header_items()), data=req.data))
        return _resp()

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "internal-test-key")
    monkeypatch.setattr(server, "CHECKOUT_SERVICE_API_BASE", "https://example.invalid/api/v1/checkout")
    monkeypatch.setattr(server.urllib.request, "urlopen", fake_urlopen)
    status, body = server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"provider": SES, "pr_number": 12}, 26.0)
    assert status == 200 and body["success"] is True
    assert len(seen) == 1 and seen[0]["method"] == "POST" and seen[0]["timeout"] == 26.0
    assert seen[0]["url"] == "https://example.invalid/api/v1/checkout/enceladus/task/ENC-TSK-T66-0C/pr_merge"
    assert seen[0]["headers"].get("X-coordination-internal-key") == "internal-test-key"
    sent = json.loads(seen[0]["data"])
    assert sent["provider"] == SES and sent["pr_number"] == 12
    assert "internal-test-key" not in caplog.text


def test_the_transport_never_sends_a_timeout_twice(server, monkeypatch):
    calls = []

    def boom(*_a, **_k):
        calls.append(1)
        raise urllib.error.URLError(socket.timeout("timed out"))

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEYS", ("k2",))
    monkeypatch.setattr(server.urllib.request, "urlopen", boom)
    with pytest.raises(dw.WriteOutcomeUnknown):
        server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 1.0)
    assert len(calls) == 1, "one attempt, however many keys there are"


def test_the_transport_does_not_try_another_key_after_a_desk_refusal(server, monkeypatch):
    """A 403 from the desk is an answer (it carries a verb). The next key must not be tried: a retry could not change
    it and would hide it."""
    calls = []

    def refuse(req, *a, **k):
        calls.append(req.headers.get("X-coordination-internal-key"))
        body = json.dumps({"success": False, "verb": "pr_merge", "error_envelope": {"code": "WRITE_VERB_NOT_ALLOWED", "message": "m", "details": {"verb": "pr_merge"}}}).encode()
        raise urllib.error.HTTPError("u", 403, "Forbidden", {}, io.BytesIO(body))

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEYS", ("k2",))
    monkeypatch.setattr(server.urllib.request, "urlopen", refuse)
    status, body = server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 5.0)
    assert status == 403 and body["error_envelope"]["code"] == "WRITE_VERB_NOT_ALLOWED"
    assert calls == ["k1"]


def test_the_transport_tries_the_next_key_only_after_a_plain_authentication_refusal(server, monkeypatch):
    calls = []

    def auth(req, *a, **k):
        key = req.headers.get("X-coordination-internal-key")
        calls.append(key)
        if key == "k1":
            raise urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b'{"error": "Unauthorized"}'))
        return _resp(200, b'{"success": true, "verb": "pr_merge"}')

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEYS", ("k2",))
    monkeypatch.setattr(server.urllib.request, "urlopen", auth)
    status, body = server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 5.0)
    assert status == 200 and calls == ["k1", "k2"]


def test_a_gateway_504_with_no_body_comes_back_as_an_empty_answer_for_the_client_to_judge(server, monkeypatch):
    def gateway(*_a, **_k):
        raise urllib.error.HTTPError("u", 504, "Gateway Timeout", {}, None)

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
    monkeypatch.setattr(server.urllib.request, "urlopen", gateway)
    status, body = server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 5.0)
    assert status == 504 and body == {}


@pytest.mark.parametrize(
    "handler,args",
    [
        ("_github_pr_open", {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "x"}),
        ("_github_pr_merge", {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV, "pr_number": 1, "merge_method": "squash"}),
        ("_github_pr_update_branch", {"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV, "pr_number": 1, "task_id": TASK}),
    ],
)
def test_the_handlers_refuse_an_unknown_argument_without_touching_the_transport(server, monkeypatch, handler, args):
    def boom(*_a, **_k):
        raise AssertionError("the transport was reached")

    monkeypatch.setattr(server, "_desk_write_request", boom)
    monkeypatch.setattr(server, "_require_governance_hash_envelope", lambda _a: None)
    out = json.loads(asyncio.run(getattr(server, handler)(dict(args)))[0].text)
    assert out["success"] is False and out["error"]["code"] == "UNKNOWN_ARGUMENT"


def test_a_stale_governance_hash_stops_the_call_before_anything_is_written(server, monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("the transport was reached")

    monkeypatch.setattr(server, "_desk_write_request", boom)
    monkeypatch.setattr(server, "_current_governance_hash_for_validation", lambda provided: "something-else")
    out = json.loads(asyncio.run(server._github_pr_open({"record_id": TASK, "provider": SES, "sci": SCI, "governance_hash": GOV}))[0].text)
    assert "GOVERNANCE_STALE" in json.dumps(out)
    out = json.loads(asyncio.run(server._github_pr_open({"record_id": TASK, "provider": SES, "sci": SCI}))[0].text)
    assert "governance_hash" in json.dumps(out).lower()


def test_a_handler_runs_end_to_end_through_the_execute_tool(server, monkeypatch):
    from mcp_server.runtime import bind_runtime

    bind_runtime(
        interface_mode=server.INTERFACE_MODE, invoke_raw_tool=server._invoke_raw_tool,
        raw_tool_allowed=server._raw_tool_allowed, result_text=server._result_text,
        error_payload=server._error_payload, action_catalog=server._action_catalog,
    )
    seen = []
    answer = {"success": True, "verb": "pr_merge", "repo": "NX-2021-L/enceladus", "pr_number": 12, "merged": True, "title": TITLE}
    monkeypatch.setattr(server, "_desk_write_request", lambda path, payload, timeout: (seen.append((path, dict(payload))) or (200, dict(answer))))
    monkeypatch.setattr(server, "_current_governance_hash_for_validation", lambda provided: provided)
    monkeypatch.setattr(server, "_parse_record_id", fake_parse)
    steps = [{"action": "github.pr.merge", "arguments": {"record_id": "ENC-TSK-T66-0C", "pr_number": 12, "provider": SES, "sci": SCI, "governance_hash": GOV}}]
    out = json.loads(asyncio.run(server.execute({"steps": steps}))[0].text)
    wire = json.dumps(out)
    assert TITLE not in wire
    assert seen and seen[0][0].endswith("/task/ENC-TSK-T66-0C/pr_merge") and seen[0][1]["pr_number"] == 12
    assert out["step_results"][0]["status"] == "success"


def test_every_refusal_code_has_a_rule_an_owner_and_a_next_step():
    for code, (rule, owner, step) in dw._REFUSALS.items():
        assert rule and step and owner in ("io", "caller", "platform"), code


def test_the_transport_survives_a_200_that_is_not_json(server, monkeypatch):
    for body in (b"", b"<html>", b"\xff\xfe", b"[1, 2]", b'"text"'):
        monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
        monkeypatch.setattr(server.urllib.request, "urlopen", lambda *a, _b=body, **k: _resp(200, _b))
        status, answer = server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 5.0)
        assert status == 200 and answer == {}, body
        out = dw.DeskWriteClient(post=lambda *_a: (status, answer), parse_record_id=fake_parse).write("github.pr.merge", args_for("github.pr.merge"))
        assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN"


def test_the_transport_returns_the_gateways_json_body_of_a_503_and_never_retries_it(server, monkeypatch):
    calls = []

    def gateway(req, *a, **k):
        calls.append(1)
        raise urllib.error.HTTPError("u", 503, "Service Unavailable", {}, io.BytesIO(b'{"message":"Service Unavailable"}'))

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEYS", ("k2",))
    monkeypatch.setattr(server.urllib.request, "urlopen", gateway)
    status, body = server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 5.0)
    assert status == 503 and body == {"message": "Service Unavailable"} and len(calls) == 1
    out = dw.DeskWriteClient(post=lambda *_a: (status, body), parse_record_id=fake_parse).write("github.pr.merge", args_for("github.pr.merge"))
    assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN"


def test_a_connection_dropped_mid_body_is_an_unknown_outcome(server, monkeypatch):
    import http.client

    def cut(*a, **k):
        raise http.client.IncompleteRead(b"par")

    monkeypatch.setattr(server, "TRACKER_API_INTERNAL_API_KEY", "k1")
    monkeypatch.setattr(server.urllib.request, "urlopen", cut)
    with pytest.raises(dw.WriteOutcomeUnknown):
        server._desk_write_request("/enceladus/task/ENC-TSK-T66-0C/pr_merge", {"pr_number": 1}, 5.0)
