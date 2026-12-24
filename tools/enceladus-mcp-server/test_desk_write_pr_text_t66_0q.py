"""ENC-TSK-T66-0Q: github.pr.update, github.pr.close, github.pr.reopen, and title/description on github.pr.open,
on the MCP client side. No network, no AWS, no credential: the route is a fake (as in test_desk_write_t66_0c.py).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import desk_write as dw  # noqa: E402
from test_desk_write_t66_0c import BODY, TITLE, TOKEN_A, Route, args_for, envelope  # noqa: E402

NEW = ("github.pr.update", "github.pr.close", "github.pr.reopen")
VERB = {"github.pr.update": "pr_update", "github.pr.close": "pr_close", "github.pr.reopen": "pr_reopen"}


def a(action, **over):
    base = {"record_id": "ENC-TSK-T66-0Q", "provider": "ENC-SES-1G3", "sci": "SCI-" + "0" * 32, "governance_hash": "g" * 64, "pr_number": 12}
    base.update(over)
    return base


@pytest.mark.parametrize("action", NEW)
def test_each_new_action_makes_one_post_on_its_route(action):
    rt = Route((200, {"success": True, "verb": VERB[action], "repo": "NX-2021-L/enceladus", "pr_number": 12}))
    out = rt.client().write(action, a(action))
    assert out["success"] is True and len(rt.calls) == 1
    path, payload, timeout = rt.calls[0]
    assert path == f"/enceladus/task/ENC-TSK-T66-0Q/{VERB[action]}" and timeout < 30
    assert payload["pr_number"] == 12 and "title" not in payload and "description" not in payload


def test_update_sends_the_text_as_given_and_open_sends_it_too():
    rt = Route()
    rt.client().write("github.pr.update", a("github.pr.update", title="New title", description="Line one.\n\nLine two."))
    assert rt.calls[0][1]["title"] == "New title" and rt.calls[0][1]["description"] == "Line one.\n\nLine two."
    rt = Route()
    rt.client().write("github.pr.open", args_for("github.pr.open", title="T", description="D"))
    assert rt.calls[0][1]["title"] == "T" and rt.calls[0][1]["description"] == "D" and rt.calls[0][1]["draft"] is False
    rt = Route()
    rt.client().write("github.pr.update", a("github.pr.update", title=None, description=None))
    assert "title" not in rt.calls[0][1] and "description" not in rt.calls[0][1]  # neither: the desk refreshes its block


@pytest.mark.parametrize("action", ["github.pr.update", "github.pr.open"])
@pytest.mark.parametrize("over", [{"title": 5}, {"description": ["x"]}, {"description": {"a": 1}}])
def test_non_string_text_is_refused_before_any_call(action, over):
    rt = Route()
    args = a(action, **over) if action == "github.pr.update" else args_for(action, **over)
    out = rt.client().write(action, args)
    assert out["error"]["code"] == "INVALID_INPUT" and "must be a string" in out["error"]["message"] and rt.calls == []


@pytest.mark.parametrize("action", ["github.pr.close", "github.pr.reopen", "github.pr.merge", "github.pr.update_branch"])
@pytest.mark.parametrize("name", ["title", "description"])
def test_only_open_and_update_accept_title_and_description(action, name):
    rt = Route()
    out = rt.client().write(action, a(action, **{name: "x"}))
    assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and rt.calls == []
    assert name not in dw.ACCEPTED_ARGS[action]
    assert {"title", "description"} <= set(dw.ACCEPTED_ARGS["github.pr.update"]) & set(dw.ACCEPTED_ARGS["github.pr.open"])


def test_near_misses_for_the_text_names_are_hints_only():
    for wrong in ("body", "text", "summary", "notes", "pr_body"):
        out = Route().client().write("github.pr.update", a("github.pr.update", **{wrong: "x"}))
        assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and "did you mean 'description'" in out["error"]["message"], wrong
    out = Route().client().write("github.pr.update", a("github.pr.update", pr_title="x"))
    assert "did you mean 'title'" in out["error"]["message"]


@pytest.mark.parametrize("code", ["TEXT_TOO_LONG", "TEXT_LOOKS_LIKE_A_SECRET", "TEXT_HAS_OTHER_CCI"])
def test_text_refusals_name_the_field_and_keep_their_rule_and_next_step(code):
    out = Route(envelope(code, f"description is refused ({code})", 422, field="description", limit=20000, verb="pr_update")).client().write(
        "github.pr.update", a("github.pr.update", description="SECRET-DESC " + TOKEN_A))
    err = out["error"]
    assert err["code"] == code and err["status"] == 422 and err["details"]["field"] == "description"
    assert "Rule:" in err["message"] and "Next step (caller)" in err["message"] and "details.field" in err["message"]
    assert "SECRET-DESC" not in json.dumps(out) and TOKEN_A not in json.dumps(out)


@pytest.mark.parametrize("code", ["NOT_OPEN", "NOT_CLOSED", "NOT_REOPENABLE"])
def test_the_state_refusals_have_rule_owner_and_step(code):
    out = Route(envelope(code, "refused", 409)).client().write("github.pr.close", a("github.pr.close"))
    err = out["error"]
    assert err["code"] == code and "Rule:" in err["message"] and "Next step (caller)" in err["message"]
    assert code in dw._REFUSALS


def test_a_success_never_returns_a_title_or_a_body_even_if_the_route_did():
    answer = (200, {"success": True, "verb": "pr_update", "repo": "NX-2021-L/enceladus", "pr_number": 12, "updated": True,
                    "title": TITLE, "body": BODY, "pr": {"title": TITLE, "body": BODY}, "title_set": True, "description_set": True})
    out = Route(answer).client().write("github.pr.update", a("github.pr.update", title="x", description="y"))
    text = json.dumps(out)
    assert TITLE not in text and BODY not in text and out["title_set"] is True and out["description_set"] is True
    assert "title" not in out and "body" not in out


def test_open_refresh_answer_passes_refreshed_through():
    answer = (200, {"success": True, "verb": "pr_open", "repo": "NX-2021-L/enceladus", "created": False, "resumed": True, "refreshed": True,
                    "pr": {"number": 12, "state": "open"}})
    out = Route(answer).client().write("github.pr.open", args_for("github.pr.open"))
    assert out["refreshed"] is True and out["resumed"] is True


@pytest.mark.parametrize("action", NEW)
def test_a_timeout_on_a_new_write_is_an_unknown_outcome_never_retried(action):
    rt = Route(dw.WriteOutcomeUnknown("timed out"))
    out = rt.client().write(action, a(action))
    assert out["error"]["code"] == "WRITE_OUTCOME_UNKNOWN" and len(rt.calls) == 1


def test_the_registration_is_complete_and_the_caps_copies_carry_the_new_actions():
    assert set(NEW) <= set(dw.DESK_WRITE_ACTIONS) and set(NEW) <= set(dw.VERBS) and set(NEW) <= set(dw.ACCEPTED_ARGS) and set(NEW) <= set(dw.TIMEOUT_SECONDS)
    root = Path(__file__).resolve().parents[2]
    raw = [
        (root / "tools" / "enceladus-mcp-server" / "parity" / "caps.json").read_bytes(),
        (root / "backend" / "lambda" / "tracker_mutation" / "recipe_caps" / "caps.json").read_bytes(),
        (root / "frontend" / "ui-v2" / "src" / "actions" / "capsFull.json").read_bytes(),
    ]
    assert raw[0] == raw[1] == raw[2]
    caps = {x["name"]: x for x in json.loads(raw[0])["actions"]}
    assert len(caps) >= 136  # 136 after T66-0Q; later lanes add actions (T66-0R: +5), so the floor is what this test owns
    for name in NEW:
        assert name in caps and set(caps[name]["inputSchema"]["required"]) >= {"record_id", "pr_number", "provider", "sci"}
    assert {"title", "description"} <= set(caps["github.pr.update"]["inputSchema"]["properties"])
    assert {"title", "description"} <= set(caps["github.pr.open"]["inputSchema"]["properties"])
    assert not {"title", "description"} & set(caps["github.pr.close"]["inputSchema"]["properties"])
    text = (Path(__file__).resolve().parent / "server.py").read_text()
    for needle in ("github.pr.update sets its title", "github.pr.close and github.pr.reopen"):
        assert needle in text
