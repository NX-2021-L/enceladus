"""ENC-TSK-T66-0Y: no refusal, dry-run preview or log line repeats an argument's value.

github.commit.create with wrong argument names answered 422 and ``problem.errors[].detail`` (in the step result and again at
the top level) held the caller's sci in plain text: validate_step_arguments used jsonschema's ``err.message``, which for
anyOf, oneOf, type, enum and the other rules repeats the whole instance. A file's content and a commit message would have
come back the same way. The echo in ``resolved_calls`` was already redacted; this path was not.

What these tests hold. For every action whose schema has an ``sci``, a wrong-shaped call carrying a marker made up in the
test as the sci (a marker that is NOT shaped like an SCI, so no pattern can be what hides it) comes back with the marker
nowhere in the whole answer and in no captured log line. The same for file content and the commit message of
github.commit.create. The error details name the field, the rule and what is expected; their pointers and codes are the
validator's own, so nothing accepted or refused changes. No network, no AWS.
"""
from __future__ import annotations

import json
import logging

import pytest

from test_dry_run_writes_nothing_t66_0r_iss945 import (  # noqa: F401  (fixtures and helpers of the lane B walk)
    GOV,
    _args_for,
    _bind,
    _payload,
    _run,
    _write_actions,
    server,
    tripwire,
)

SCI_MARKER = "marker-sci-6c1f0e92b7d4"
CONTENT_MARKER = "marker-file-content-91ab33cd"
MESSAGE_MARKER = "marker-commit-message-5e07aa12"


def _everything(payload) -> str:
    return json.dumps(payload, sort_keys=True, default=str)


def _logs(caplog) -> str:
    return "\n".join(r.getMessage() for r in caplog.records) + "\n" + caplog.text


def _sci_actions(server):
    """Every action of the execute, coordination and search registries whose schema has an sci, with its raw tool."""
    contracts = {c["name"]: c for c in server._action_catalog()}
    out = []
    for registry in (server._COORDINATION_ACTIONS, server._EXECUTE_ACTIONS):
        for name, entry in registry.items():
            contract = contracts.get(name)
            props = ((contract or {}).get("inputSchema") or {}).get("properties") or {}
            if contract is not None and "sci" in props:
                out.append({**contract, "tool": entry["tool"]})
    return out


def _shapes(contract):
    """Wrong-shaped argument sets, each carrying the marker as the sci (or inside a wrong-typed sci)."""
    props = (contract["inputSchema"].get("properties") or {})
    required = list(contract["inputSchema"].get("required") or [])
    base = _args_for(contract)
    base["sci"] = SCI_MARKER
    yield "unknown argument name", {**base, "bogus_argument_zq": "x"}
    yield "only the sci", {"sci": SCI_MARKER}
    yield "every required string made a number", {**{k: (7 if props.get(k, {}).get("type") == "string" else v) for k, v in base.items()}, "sci": SCI_MARKER}
    yield "the sci itself the wrong type", {**base, "sci": {"v": SCI_MARKER}}
    yield "the sci in a list", {**base, "sci": [SCI_MARKER]}
    if required:
        yield "a required name misspelled", {**{k: v for k, v in base.items() if k != required[0]}, required[0] + "_x": "v"}


def _assert_clean(payload, caplog, marker_list, where):
    text = _everything(payload)
    for marker in marker_list:
        assert marker not in text, f"{where}: {marker} came back in the answer"
        assert marker not in _logs(caplog), f"{where}: {marker} reached a log line"


def test_there_are_many_actions_with_an_sci(server):
    sci = _sci_actions(server)
    assert len(sci) >= 15 and any(c["name"] == "github.commit.create" for c in sci)
    assert {c["via"] for c in sci} >= {"execute"}


def test_no_wrong_shaped_execute_call_with_an_sci_repeats_it(server, tripwire, caplog):
    _bind(server)
    caplog.set_level(logging.DEBUG)
    checked = refused = 0
    for contract in _sci_actions(server):
        if contract["via"] != "execute":
            continue
        for label, args in _shapes(contract):
            for dry in (False, True):
                caplog.clear()
                step = {"action": contract["name"], "arguments": args}
                if dry:
                    step["dry_run"] = True
                payload = _payload(_run(server.call_tool("execute", {"steps": [step]})))
                _assert_clean(payload, caplog, [SCI_MARKER], f"{contract['name']} [{label}] dry={dry}")
                checked += 1
                refused += 0 if payload.get("success") else 1
    assert checked >= 100 and refused >= 40  # the walk really produced refusals, and none repeated the sci


def test_no_wrong_shaped_coordination_dry_run_with_an_sci_repeats_it(server, tripwire, caplog):
    _bind(server)
    caplog.set_level(logging.DEBUG)
    checked = 0
    for contract in _write_actions(server):
        if contract["via"] != "coordination":
            continue
        for label, args in _shapes(contract):
            caplog.clear()
            try:
                payload = _payload(_run(server.call_tool("coordination", {"action": contract["name"], "arguments": args, "dry_run": True})))
            except AssertionError:
                continue
            _assert_clean(payload, caplog, [SCI_MARKER], f"{contract['name']} [{label}]")
            checked += 1
    assert checked >= 15


def test_a_right_shaped_dry_run_preview_shows_no_sci_in_the_summary_or_the_resolved_call(server, tripwire, caplog):
    """The coordination dry-run summary used to carry step_args whole."""
    _bind(server)
    caplog.set_level(logging.DEBUG)
    shown = 0
    for contract in _write_actions(server):
        if contract["via"] != "coordination":
            continue
        args = {**_args_for(contract), "sci": SCI_MARKER}
        caplog.clear()
        payload = _payload(_run(server.call_tool("coordination", {"action": contract["name"], "arguments": args, "dry_run": True})))
        if payload.get("success") is True:
            shown += 1
            assert payload["underlying_calls"][0]["arguments"]["sci"] == "[redacted]"
        _assert_clean(payload, caplog, [SCI_MARKER], contract["name"])
    assert shown >= 1


def test_a_right_shaped_execute_dry_run_shows_no_sci_anywhere(server, tripwire, caplog):
    _bind(server)
    caplog.set_level(logging.DEBUG)
    shown = 0
    for contract in _sci_actions(server):
        if contract["via"] != "execute":
            continue
        args = {**_args_for(contract), "sci": SCI_MARKER}
        caplog.clear()
        payload = _payload(_run(server.call_tool("execute", {"steps": [{"action": contract["name"], "arguments": args, "dry_run": True}]})))
        if payload.get("success") is True:
            shown += 1
        _assert_clean(payload, caplog, [SCI_MARKER], contract["name"])
    assert shown >= 10


# ------------------------------------------------------------------------------------------ github.commit.create

COMMIT_WRONG = (
    ("misspelled file list", {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
                              "message": MESSAGE_MARKER, "file": [{"path": "a.txt", "content": CONTENT_MARKER}]}),
    ("file entry with a wrong name", {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
                                      "message": MESSAGE_MARKER, "files": [{"path": "a.txt", "contents": CONTENT_MARKER}]}),
    ("file entry with a wrong type", {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
                                      "message": MESSAGE_MARKER, "files": [{"path": 5, "content": CONTENT_MARKER}]}),
    ("message of the wrong type", {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
                                   "message": {"text": MESSAGE_MARKER}, "files": [{"path": "a.txt", "content": CONTENT_MARKER}]}),
    ("content and base64 both", {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
                                 "message": MESSAGE_MARKER, "files": [{"path": "a.txt", "content": CONTENT_MARKER, "content_base64": CONTENT_MARKER}]}),
    ("files as a string", {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
                           "message": MESSAGE_MARKER, "files": CONTENT_MARKER}),
    ("nothing but the values", {"sci": SCI_MARKER, "message": MESSAGE_MARKER, "files": [{"content": CONTENT_MARKER}]}),
)


@pytest.mark.parametrize("label,args", COMMIT_WRONG, ids=[c[0] for c in COMMIT_WRONG])
@pytest.mark.parametrize("dry", [False, True])
def test_github_commit_create_never_repeats_the_sci_file_content_or_message(server, tripwire, caplog, label, args, dry):
    _bind(server)
    caplog.set_level(logging.DEBUG)
    step = {"action": "github.commit.create", "arguments": args}
    if dry:
        step["dry_run"] = True
    payload = _payload(_run(server.call_tool("execute", {"steps": [step]})))
    _assert_clean(payload, caplog, [SCI_MARKER, CONTENT_MARKER, MESSAGE_MARKER], label)


def test_the_commit_create_refusal_names_the_field_and_the_rule(server, tripwire):
    _bind(server)
    args = {"record_id": "ENC-TSK-T66-0Y", "provider": "ENC-SES-1G8", "sci": SCI_MARKER, "governance_hash": GOV,
            "message": MESSAGE_MARKER, "file": [{"path": "a.txt", "content": CONTENT_MARKER}]}
    payload = _payload(_run(server.call_tool("execute", {"steps": [{"action": "github.commit.create", "arguments": args}]})))
    assert payload["success"] is False
    errors = payload["problem"]["errors"] if "problem" in payload else payload["step_results"][0]["problem"]["errors"]
    text = " ".join(e["detail"] for e in errors)
    assert "file" in text and "files" in text  # the unknown name and the accepted names
    for e in payload["step_results"][0]["problem"]["errors"]:
        assert len(e["detail"]) <= 300


# ------------------------------------------------------------------------------------------ error detail unit tests

SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string", "minLength": 3, "pattern": "^[a-z]+$"},
        "count": {"type": "integer", "minimum": 1, "maximum": 5},
        "mode": {"enum": ["a", "b"]},
        "fixed": {"const": "yes"},
        "items": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": True, "items": {"type": "string"}},
        "when": {"type": "string", "format": "date-time"},
        "sci": {"type": "string"},
    },
    "additionalProperties": False,
    "anyOf": [{"required": ["name"]}, {"required": ["count", "mode"]}],
}


def _validate(args):
    from mcp_server.tools.execute import validate_step_arguments

    return validate_step_arguments({"inputSchema": SCHEMA}, args)


def test_a_detail_never_contains_the_value_for_any_rule():
    secret = "secret-value-71aa"
    cases = [
        {"name": 5, "sci": secret},                          # type
        {"mode": secret},                                    # enum
        {"fixed": secret},                                   # const
        {"name": secret.upper()},                            # pattern
        {"name": "ab", "sci": secret},                       # minLength
        {"count": 99, "sci": secret},                        # maximum
        {"items": [secret, secret, secret]},                 # maxItems / uniqueItems
        {"items": [], "sci": secret},                        # minItems
        {"when": secret},                                    # format
        {"bogus": secret, "sci": secret},                    # additionalProperties + anyOf
        {"sci": secret},                                     # anyOf only
    ]
    for case in cases:
        for e in _validate(case):
            assert secret not in e["detail"] and secret.upper() not in e["detail"], (case, e)
            assert len(e["detail"]) <= 300
    # the unknown NAME is allowed (names are not values) and is shown with the accepted names
    details = " ".join(e["detail"] for e in _validate({"bogus": 1, "sci": secret}))
    assert "bogus" in details and "accepted names" in details and "count" in details


def test_an_anyof_detail_lists_each_alternatives_required_names():
    details = [e["detail"] for e in _validate({"sci": "x"}) if e["code"] == "anyOf"]
    assert details and "name" in details[0] and "count, mode" in details[0]


def test_pointers_and_codes_are_the_validators_own_so_nothing_accepted_or_refused_changes():
    import jsonschema

    cases = [{"name": 5}, {"mode": "z"}, {"bogus": 1, "sci": "s"}, {"items": []}, {"count": 0, "name": "abc"}]
    for case in cases:
        got = sorted((e["pointer"], e["code"]) for e in _validate(case))
        validator = jsonschema.Draft202012Validator(SCHEMA)
        want = []
        for err in validator.iter_errors(case):
            if err.validator == "required":
                continue
            want.append(("/" + "/".join(str(p).replace("~", "~0").replace("/", "~1") for p in err.absolute_path) if err.absolute_path else "", str(err.validator)))
        assert got == sorted(want), case
    assert _validate({"name": "abc"}) == []          # a valid call is still valid
    assert [e["code"] for e in _validate({})] == ["anyOf"]


def test_a_required_name_missing_still_says_so():
    schema = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}
    from mcp_server.tools.execute import validate_step_arguments

    assert validate_step_arguments({"inputSchema": schema}, {}) == [{"pointer": "/a", "detail": "'a' is a required property", "code": "required"}]


def test_a_broken_schema_never_blocks_and_never_logs_the_instance(caplog):
    from mcp_server.tools.execute import validate_step_arguments

    caplog.set_level(logging.DEBUG)
    out = validate_step_arguments({"inputSchema": {"type": "object", "properties": {"a": {"type": "no-such-type"}}}}, {"a": SCI_MARKER})
    assert out == [] or all(SCI_MARKER not in e["detail"] for e in out)
    assert SCI_MARKER not in _logs(caplog)


# ------------------------------------------------------------------------------------------ the other places

def test_the_inject_refusal_does_not_repeat_the_value_sent(server, tripwire, caplog):
    _bind(server)
    caplog.set_level(logging.DEBUG)
    injected = [(name, e) for name, e in server._EXECUTE_ACTIONS.items() if e.get("inject")]
    assert injected, "no action fixes an argument any more: this test no longer says anything"
    name, entry = injected[0]
    key = next(iter(entry["inject"]))
    contract = {**next(c for c in server._action_catalog() if c["name"] == name), "tool": entry["tool"]}
    args = {**_args_for(contract), key: CONTENT_MARKER, "sci": SCI_MARKER}
    payload = _payload(_run(server.call_tool("execute", {"steps": [{"action": name, "arguments": args}]})))
    assert payload["success"] is False
    details = [e for step in payload["step_results"] for e in step["problem"]["errors"]] + list(payload["problem"]["errors"])
    assert any(e["code"] == "const" for e in details)
    # the refusal says what is fixed and that the value differs, not the value; (the ordinary argument echo of a non-sci
    # argument in resolved_calls is the existing behaviour and is not what this task changes)
    assert all(CONTENT_MARKER not in e["detail"] for e in details)
    assert SCI_MARKER not in _everything(payload) and SCI_MARKER not in _logs(caplog)


@pytest.mark.parametrize("surface", ["execute", "coordination", "search"])
def test_an_exception_text_that_carries_the_arguments_does_not_carry_the_sci(server, monkeypatch, caplog, surface):
    """A handler that fails with its own arguments in the message: the answer keeps the reason and loses the sci."""
    _bind(server)
    caplog.set_level(logging.DEBUG)

    async def boom(tool, arguments, *a, **k):
        raise RuntimeError(f"handler failed for {arguments}")

    monkeypatch.setattr(server, "_raw_tool_allowed", lambda _t: True)
    from mcp_server.runtime import RUNTIME

    monkeypatch.setattr(RUNTIME, "invoke_raw_tool", boom)
    if surface == "execute":
        call = {"steps": [{"action": "checkout.advance", "arguments": {
            "record_id": "ENC-TSK-T66-0Y", "target_status": "closed", "provider": "ENC-SES-1G8", "sci": SCI_MARKER,
            "governance_hash": GOV}}]}
        monkeypatch.setattr(server, "_current_governance_hash_for_validation", lambda provided: provided)
    elif surface == "coordination":
        call = {"action": "agent.claim", "arguments": {"session_id": "ENC-SES-1G8", "sci": SCI_MARKER}}
    else:
        call = {"action": "tracker.get", "arguments": {"record_id": "ENC-TSK-T66-0Y", "sci": SCI_MARKER}}
    payload = _payload(_run(server.call_tool(surface, call)))
    text = _everything(payload)
    assert SCI_MARKER not in text and SCI_MARKER not in _logs(caplog)
    assert "handler failed" in text  # the reason is kept


def test_redact_text_takes_out_the_sci_and_nothing_else():
    from mcp_server.meta_support import redact_text

    assert redact_text(f"bad {SCI_MARKER} here", {"sci": SCI_MARKER}) == "bad [redacted] here"
    assert redact_text(f"bad {SCI_MARKER} here", {"arguments": {"sci": SCI_MARKER}}) == "bad [redacted] here"
    assert redact_text("no secret in this one", {"sci": SCI_MARKER}) == "no secret in this one"
    assert redact_text("token SCI-0123456789abcdef0123456789abcdef went", None) == "token [redacted] went"
