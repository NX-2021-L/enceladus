"""ENC-TSK-T66-0N: github.pr.merge on io's word, on the MCP client side.

No network, no AWS, no credential: the route is a fake (same shape as test_desk_write_t66_0c.py).

What these tests hold:

* io_word and head_sha are accepted by github.pr.merge (and, ENC-TSK-U07-0S, by open and update; ready and label have their own tests), sent together or not at all, checked here before any call;
* an old merge call reaches the route with exactly the payload it had before (no io_word, no head_sha);
* the route's answer (on_io_word true), its refusals (HEAD_MOVED, AUDIT_WRITE_FAILED, the two merge refusals) come back
  with their rule and next step, and the next step tells the caller when io_word is the way and when it is not;
* the schema, the caps copies and the server text carry the two arguments; update_branch, close and reopen do not.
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
from test_desk_write_t66_0c import Route, args_for, envelope  # noqa: E402

HEAD = "c" * 40
MERGE = "github.pr.merge"


def merge_args(**over):
    return args_for(MERGE, **over)


# ------------------------------------------------------------------- the arguments
def test_io_word_and_head_sha_go_to_the_route_together_and_head_is_lower_cased():
    rt = Route()
    rt.client().write(MERGE, merge_args(io_word=True, head_sha=HEAD.upper()))
    _, payload, _ = rt.calls[0]
    assert payload["io_word"] is True and payload["head_sha"] == HEAD and payload["pr_number"] == 12


def test_an_old_merge_call_sends_neither_key():
    rt = Route()
    rt.client().write(MERGE, merge_args())
    assert set(rt.calls[0][1]) == {"provider", "sci", "governance_hash", "pr_number"}
    rt = Route()
    rt.client().write(MERGE, merge_args(io_word=False))  # io_word false alone is the old call
    assert set(rt.calls[0][1]) == {"provider", "sci", "governance_hash", "pr_number"}
    rt = Route()
    rt.client().write(MERGE, merge_args(io_word=None, head_sha=None))
    assert set(rt.calls[0][1]) == {"provider", "sci", "governance_hash", "pr_number"}


@pytest.mark.parametrize(
    "over,needle",
    [
        ({"io_word": True}, "needs head_sha"),
        ({"head_sha": HEAD}, "together with io_word true"),
        ({"io_word": False, "head_sha": HEAD}, "together with io_word true"),
        ({"io_word": "true", "head_sha": HEAD}, "io_word must be true or false"),
        ({"io_word": 1, "head_sha": HEAD}, "io_word must be true or false"),
        ({"io_word": True, "head_sha": "abc"}, "40-hex"),
        ({"io_word": True, "head_sha": "g" * 40}, "40-hex"),
        ({"io_word": True, "head_sha": "c" * 41}, "40-hex"),
        ({"io_word": True, "head_sha": 12}, "40-hex"),
        ({"io_word": True, "head_sha": ""}, "40-hex"),
    ],
)
def test_a_half_formed_or_malformed_pair_is_refused_before_any_call(over, needle):
    rt = Route()
    out = rt.client().write(MERGE, merge_args(**over))
    assert out["success"] is False and out["error"]["code"] == "INVALID_INPUT" and out["error"]["status"] == 400
    assert needle in out["error"]["message"] and "Nothing was written" in out["error"]["message"]
    assert rt.calls == []


@pytest.mark.parametrize("action", ["github.pr.update_branch", "github.pr.close", "github.pr.reopen"])
@pytest.mark.parametrize("name", ["io_word", "head_sha"])
def test_update_branch_close_and_reopen_do_not_accept_the_two_arguments(action, name):
    rt = Route()
    out = rt.client().write(action, args_for(action, **{name: True if name == "io_word" else HEAD}))
    assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and rt.calls == []
    assert name not in dw.ACCEPTED_ARGS[action]
    assert {"io_word", "head_sha"} <= set(dw.ACCEPTED_ARGS[MERGE])


def test_near_misses_for_the_new_names_are_hints_only():
    for wrong, right in (("sha", "head_sha"), ("head_commit", "head_sha"), ("io_approved", "io_word"), ("approved", "io_word")):
        rt = Route()
        out = rt.client().write(MERGE, merge_args(**{wrong: True}))
        assert out["error"]["code"] == "UNKNOWN_ARGUMENT" and f"did you mean '{right}'" in out["error"]["message"], wrong
        assert rt.calls == []


# ------------------------------------------------------------------- the answers
def test_a_merge_on_io_word_answers_with_on_io_word_and_nothing_else_new():
    answer = (200, {"success": True, "verb": "pr_merge", "repo": "NX-2021-L/enceladus", "pr_number": 12, "merged": True,
                    "merge_sha": "e" * 40, "head_sha": HEAD, "merged_at": "2026-12-23T11:00:00Z", "branch_kept": True, "on_io_word": True})
    out = Route(answer).client().write(MERGE, merge_args(io_word=True, head_sha=HEAD))
    assert out["success"] is True and out["on_io_word"] is True and out["branch_kept"] is True


def test_the_two_merge_refusals_tell_a_session_when_io_word_is_the_way():
    for code, status in (("MERGE_NEEDS_IO_WORD", 403), ("PRODUCTION_IS_IOS", 403)):
        out = Route(envelope(code, "refused", status)).client().write(MERGE, merge_args())
        msg = out["error"]["message"]
        assert out["error"]["code"] == code
        assert "io_word true" in msg and "head_sha" in msg and "never io's word" in msg and "cannot verify" in msg, code
        assert "For a merge only" in msg


def test_the_other_refusals_do_not_offer_io_word_as_a_way_round():
    for code in ("WRITE_VERB_NOT_ALLOWED", "CHECKS_NOT_GREEN", "REPO_NOT_WRITABLE", "CHECKOUT_REQUIRED"):
        out = Route(envelope(code, "refused", 403)).client().write(MERGE, merge_args(io_word=True, head_sha=HEAD))
        assert "io_word true" not in out["error"]["message"], code


def test_the_workflow_refusal_says_io_word_is_the_way_for_a_merge_and_that_an_update_stays_a_humans():
    """ENC-TSK-U03: a pull request that changes .github/workflows is merged on io's stated word; the text says so."""
    out = Route(envelope("WORKFLOW_CHANGE_NEEDS_HUMAN", "refused", 409)).client().write(MERGE, merge_args())
    msg = out["error"]["message"]
    assert out["error"]["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"
    assert "state io's word (io_word true with head_sha)" in msg
    assert "update_branch" in msg and "io merges this one in the browser" in msg


def test_head_moved_says_a_head_you_have_not_read_is_not_covered_by_io_word():
    out = Route(envelope("HEAD_MOVED", "the pull request's head is aaaaaaaaaaaa, not the head_sha you gave; nothing was merged", 409, head_sha="a" * 40)).client().write(
        MERGE, merge_args(io_word=True, head_sha=HEAD))
    msg = out["error"]["message"]
    assert out["error"]["code"] == "HEAD_MOVED" and out["error"]["details"]["head_sha"] == "a" * 40
    assert "not covered by what io said" in msg and "tell io" in msg


def test_audit_write_failed_is_a_refusal_with_nothing_merged_and_is_not_an_unknown_outcome():
    out = Route(envelope("AUDIT_WRITE_FAILED", "the audit line could not be written on ENC-TSK-T66-0N; nothing was merged", 503)).client().write(
        MERGE, merge_args(io_word=True, head_sha=HEAD))
    assert out["error"]["code"] == "AUDIT_WRITE_FAILED" and out["error"]["status"] == 503
    assert "nothing was merged" in out["error"]["message"] and "do not merge another way" in out["error"]["message"]
    assert out["error"]["code"] != "WRITE_OUTCOME_UNKNOWN"


def test_no_response_of_the_io_word_merge_contains_a_token_a_title_or_a_body():
    from test_desk_write_t66_0c import BODY, TITLE, TOKEN_A, TOKEN_B

    answer = (200, {"success": True, "verb": "pr_merge", "repo": "NX-2021-L/enceladus", "merged": True, "on_io_word": True,
                    "title": TITLE, "body": BODY, "pr": {"title": TITLE, "body": BODY, "note": TOKEN_A}, "extra": TOKEN_B})
    text = json.dumps(Route(answer).client().write(MERGE, merge_args(io_word=True, head_sha=HEAD)))
    for planted in (TITLE, BODY, TOKEN_A, TOKEN_B):
        assert planted not in text


def test_every_refusal_entry_still_has_a_rule_an_owner_and_a_step():
    assert "AUDIT_WRITE_FAILED" in dw._REFUSALS
    for code, (rule, owner, step) in dw._REFUSALS.items():
        assert rule and owner in ("io", "caller", "platform") and step, code


# ------------------------------------------------------------------- the schema, the caps and the text
def test_the_schema_and_the_caps_copies_carry_the_two_arguments_where_they_belong():
    root = Path(__file__).resolve().parents[2]
    copies = [
        root / "tools" / "enceladus-mcp-server" / "parity" / "caps.json",
        root / "backend" / "lambda" / "tracker_mutation" / "recipe_caps" / "caps.json",
        root / "frontend" / "ui-v2" / "src" / "actions" / "capsFull.json",
    ]
    raw = [p.read_bytes() for p in copies]
    assert raw[0] == raw[1] == raw[2]
    caps = json.loads(raw[0])
    by_name = {a["name"]: a for a in caps["actions"]}
    merge = by_name[MERGE]["inputSchema"]
    assert merge["properties"]["io_word"]["type"] == "boolean" and merge["properties"]["head_sha"]["type"] == "string"
    assert "io_word" not in merge["required"] and "head_sha" not in merge["required"]
    for name in ("github.pr.open", "github.pr.update"):  # ENC-TSK-U07-0S
        schema = by_name[name]["inputSchema"]
        assert schema["properties"]["io_word"]["type"] == "boolean" and schema["properties"]["head_sha"]["type"] == "string"
        assert "io_word" not in schema["required"] and "head_sha" not in schema["required"]
        assert "production branch" in schema["properties"]["io_word"]["description"]
    for name in ("github.pr.update_branch", "github.pr.close", "github.pr.reopen"):
        props = by_name[name]["inputSchema"]["properties"]
        assert "io_word" not in props and "head_sha" not in props
    assert len(caps["actions"]) >= 133


def test_the_execute_tool_text_names_io_word_for_merge():
    server_py = (Path(__file__).resolve().parent / "server.py").read_text()
    assert "pass io_word true with the head_sha you read" in server_py
