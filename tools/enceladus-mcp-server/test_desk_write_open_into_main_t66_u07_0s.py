"""ENC-TSK-U07-0S (ENC-ISS-A16): io_word and head_sha on github.pr.open and github.pr.update, on the MCP client side.

No network, no AWS, no credential: the route is a fake (same shape as test_desk_write_t66_0c.py)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import desk_write as dw  # noqa: E402
from test_desk_write_t66_0c import Route, args_for, envelope  # noqa: E402

HEAD = "c" * 40
ACTIONS = ["github.pr.open", "github.pr.update"]


@pytest.mark.parametrize("action", ACTIONS)
def test_the_pair_goes_to_the_route_together_and_an_old_call_sends_neither(action):
    rt = Route()
    rt.client().write(action, args_for(action, io_word=True, head_sha=HEAD.upper()))
    assert rt.calls[0][1]["io_word"] is True and rt.calls[0][1]["head_sha"] == HEAD
    for old in ({}, {"io_word": False}, {"io_word": None, "head_sha": None}):
        rt = Route()
        rt.client().write(action, args_for(action, **old))
        assert not {"io_word", "head_sha"} & set(rt.calls[0][1])


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("over", [
    {"io_word": True}, {"head_sha": HEAD}, {"io_word": False, "head_sha": HEAD}, {"io_word": "true", "head_sha": HEAD},
    {"io_word": True, "head_sha": "abc"}, {"io_word": True, "head_sha": 12},
])
def test_a_half_formed_pair_is_refused_before_any_call(action, over):
    rt = Route()
    out = rt.client().write(action, args_for(action, **over))
    assert out["error"]["code"] == "INVALID_INPUT" and "Nothing was written" in out["error"]["message"] and rt.calls == []


@pytest.mark.parametrize("action", ACTIONS)
def test_the_production_refusal_names_the_way_and_its_limits(action):
    msg = Route(envelope("PRODUCTION_IS_IOS", "refused", 403)).client().write(action, args_for(action))["error"]["message"]
    for needle in ("io_word true", "head_sha", "deploy_target prod", "own agent branch", "surgical path can carry goes that way", "no merge and no deploy", "never io's word"):
        assert needle in msg, needle


@pytest.mark.parametrize("action", ACTIONS)
def test_audit_and_head_refusals_say_nothing_was_written(action):
    args = args_for(action, io_word=True, head_sha=HEAD)
    out = Route(envelope("AUDIT_WRITE_FAILED", "nothing was done", 503)).client().write(action, args)
    assert out["error"]["code"] == "AUDIT_WRITE_FAILED" and "do not open it another way" in out["error"]["message"]
    out = Route(envelope("HEAD_MOVED", "nothing was done", 409)).client().write(action, args)
    assert out["error"]["code"] == "HEAD_MOVED" and "nothing was merged or written" in out["error"]["message"]


def test_no_new_route_and_no_wider_reach():
    assert dw.VERBS["github.pr.open"] == "pr_open" and dw.VERBS["github.pr.update"] == "pr_update"
    for action in ("github.pr.update_branch", "github.pr.close", "github.pr.reopen", "github.commit.create"):
        assert "io_word" not in dw.ACCEPTED_ARGS[action], action
