"""ENC-TSK-U07: github.pr.ready and github.pr.label on the MCP client side. No network, no AWS: the route is a fake."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
if str(SHARED) not in sys.path:
    sys.path.append(str(SHARED))

from mcp_server import desk_write as dw  # noqa: E402
from test_desk_write_t66_0c import Route, args_for  # noqa: E402

SHA = "a" * 40


def test_both_actions_are_desk_writes_with_their_own_verbs():
    assert dw.VERBS["github.pr.ready"] == "pr_ready" and dw.VERBS["github.pr.label"] == "pr_label"
    assert {"github.pr.ready", "github.pr.label"} <= set(dw.DESK_WRITE_ACTIONS)


def test_ready_posts_its_route_and_sends_io_word_with_head_sha_or_neither():
    rt = Route()
    rt.client().write("github.pr.ready", args_for("github.pr.ready"))
    path, payload, _t = rt.calls[0]
    assert path.endswith("/pr_ready") and payload["pr_number"] == 12 and "io_word" not in payload
    rt = Route()
    rt.client().write("github.pr.ready", args_for("github.pr.ready", io_word=True, head_sha=SHA.upper()))
    assert rt.calls[0][1]["io_word"] is True and rt.calls[0][1]["head_sha"] == SHA
    rt = Route()
    out = rt.client().write("github.pr.ready", args_for("github.pr.ready", io_word=True))
    assert out["error"]["code"] == "INVALID_INPUT" and rt.calls == []


def test_label_sends_label_remove_and_io_word_and_refuses_a_malformed_call_before_any_call():
    rt = Route()
    rt.client().write("github.pr.label", args_for("github.pr.label", io_word=True, head_sha=SHA, remove=True))
    path, payload, _t = rt.calls[0]
    assert path.endswith("/pr_label") and payload["label"] == "cost-approved" and payload["remove"] is True and payload["io_word"] is True
    rt = Route()
    rt.client().write("github.pr.label", args_for("github.pr.label", io_word=True, head_sha=SHA))
    assert "remove" not in rt.calls[0][1]
    for over in ({"label": ""}, {"label": 5}, {"remove": "yes"}):
        rt = Route()
        out = rt.client().write("github.pr.label", args_for("github.pr.label", io_word=True, head_sha=SHA, **over))
        assert out["error"]["code"] == "INVALID_INPUT" and rt.calls == [], over


def test_the_label_name_is_judged_by_the_route_not_here():
    """The allow-list lives in one place (checkout_service/desk_writes.py ALLOWED_LABELS); the client only forwards the name."""
    rt = Route()
    rt.client().write("github.pr.label", args_for("github.pr.label", label="bug", io_word=True, head_sha=SHA))
    assert rt.calls[0][1]["label"] == "bug"


def test_the_two_new_refusal_codes_have_their_own_words():
    for code in ("LABEL_NEEDS_IO_WORD", "LABEL_NOT_ALLOWED"):
        assert code in dw._REFUSALS


def test_the_route_constants_and_the_client_agree_on_the_two_labels():
    import importlib.util
    spec = importlib.util.spec_from_file_location("desk_writes_route", Path(__file__).resolve().parents[2] / "backend" / "lambda" / "checkout_service" / "desk_writes.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["desk_writes_route"] = mod
    spec.loader.exec_module(mod)
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS
    text = ACTION_INPUT_SCHEMAS["github_pr_label"]["properties"]["label"]["description"]
    for name in mod.ALLOWED_LABELS:
        assert name in text
