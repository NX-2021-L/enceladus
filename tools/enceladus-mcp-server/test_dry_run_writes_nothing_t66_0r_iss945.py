"""ENC-ISS-945: a dry run of any write action sends no write.

Every write action of the execute and coordination surfaces is walked with a step-level dry_run, an argument-level dry_run
and a top-level dry_run (and the string forms a client may send), against a server whose every raw tool handler and every
network helper records a call and a transport that fails on any request. A dry run must reach neither.

A dry_run that a write action's own tool does not understand must never travel to that tool: the tool would ignore the
key and write.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import pathlib
import sys
import urllib.request
import uuid
from unittest.mock import patch

import pytest

SERVER_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SERVER_DIR))
sys.path.insert(0, str(SERVER_DIR.parent.parent / "backend" / "lambda" / "shared_layer" / "python"))

from test_action_registry_parity import NETWORK_HELPERS, _placeholder  # noqa: E402

GOV = "a" * 64
ENV = {
    "ENCELADUS_COMPACT_CONTEXT_ROUTE": "off", "ENCELADUS_MCP_INTERFACE_MODE": "code",
    "ENABLE_TYPED_RELATIONSHIPS": "true", "ENABLE_LESSON_PRIMITIVE": "true", "ENABLE_HANDOFF_PRIMITIVE": "true",
    "ENABLE_COMPONENT_PROPOSAL": "true",
}


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@pytest.fixture(scope="module")
def server():
    with patch.dict(os.environ, ENV, clear=False):
        spec = importlib.util.spec_from_file_location(f"enceladus_server_iss945_{uuid.uuid4().hex}", SERVER_DIR / "server.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module


def _write_actions(server):
    """Every non-read-only action of the execute and coordination registries, with its catalog contract and raw tool."""
    contracts = {c["name"]: c for c in server._action_catalog()}
    out = []
    for registry in (server._COORDINATION_ACTIONS, server._EXECUTE_ACTIONS):
        for name, entry in registry.items():
            contract = contracts.get(name)
            if contract is None or contract.get("annotations", {}).get("readOnlyHint"):
                continue
            out.append({**contract, "tool": entry["tool"]})
    return out


def _args_for(contract):
    schema = contract["inputSchema"]
    props = schema.get("properties", {})
    args = {k: _placeholder(contract["tool"], k, props.get(k, {})) for k in schema.get("required", [])}
    for key in ("governance_hash",):
        if key in props:
            args[key] = GOV
    return args


class TripLog(list):
    """The calls a dry run made, and the arguments the raw tool handlers were given."""

    def __init__(self):
        super().__init__()
        self.args = {}


@pytest.fixture()
def tripwire(server, monkeypatch):
    calls = TripLog()

    def recorder(label):
        def fail(*_a, **_k):
            calls.append(label)
            raise AssertionError(f"a dry run reached {label}")
        return fail

    for name in NETWORK_HELPERS:
        monkeypatch.setattr(server, name, recorder(name))
    raw_tools = {e["tool"] for r in (server._SEARCH_ACTIONS, server._COORDINATION_ACTIONS, server._EXECUTE_ACTIONS) for e in r.values()}
    for tool in sorted(raw_tools & set(server._TOOL_HANDLERS)):
        async def handler(args, _tool=tool):
            calls.args[_tool] = dict(args)
            calls.append(f"handler:{_tool}")
            raise AssertionError(f"a dry run reached the handler of {_tool}")
        monkeypatch.setitem(server._TOOL_HANDLERS, tool, handler)
    monkeypatch.setattr(urllib.request, "urlopen", recorder("urllib.request.urlopen"))
    monkeypatch.setattr(server, "_current_governance_hash_for_validation", lambda provided: provided)
    monkeypatch.setenv("COORDINATION_ALLOWED_RAW_TOOLS", "*")
    monkeypatch.setattr(server, "_raw_tool_allowed", lambda _tool: True)
    return calls


def _bind(server):
    from mcp_server.runtime import bind_runtime

    bind_runtime(
        interface_mode=server.INTERFACE_MODE, invoke_raw_tool=server._invoke_raw_tool, raw_tool_allowed=server._raw_tool_allowed,
        result_text=server._result_text, error_payload=server._error_payload, action_catalog=server._action_catalog,
    )


def _payload(result):
    return json.loads(result[0].text)


TRUE_FORMS = (True, "true", "True", "1", "yes")


def _execute_variants(contract, args):
    action = contract["name"]
    for form in TRUE_FORMS:
        yield f"step-level {form!r}", {"steps": [{"action": action, "arguments": dict(args), "dry_run": form}]}
        yield f"argument-level {form!r}", {"steps": [{"action": action, "arguments": {**args, "dry_run": form}}]}
    yield "top-level True", {"dry_run": True, "steps": [{"action": action, "arguments": dict(args)}]}


def test_the_walk_covers_every_write_action_and_there_are_many(server):
    writes = _write_actions(server)
    assert len(writes) >= 60 and any(c["name"] == "checkout.advance" for c in writes)


def test_a_dry_run_of_any_execute_write_action_sends_no_write(server, tripwire):
    _bind(server)
    checked = 0
    leaks = []
    for contract in _write_actions(server):
        if contract["via"] != "execute":
            continue
        args = _args_for(contract)
        for label, call in _execute_variants(contract, args):
            tripwire.clear()
            result = _payload(_run(server.call_tool("execute", call)))
            checked += 1
            if tripwire:
                leaks.append(f"{contract['name']} [{label}] reached {tripwire[:2]}")
            elif result.get("success") is True:
                steps = result.get("step_results") or []
                if not steps or steps[0].get("status") != "dry_run":
                    leaks.append(f"{contract['name']} [{label}] answered success but not as a dry run: {steps[:1]}")
    assert not leaks, "\n".join(leaks)
    assert checked >= 300


def test_checkout_advance_to_committed_with_a_dry_run_mints_nothing(server, tripwire):
    _bind(server)
    args = {
        "record_id": "ENC-TSK-T66-0M", "target_status": "committed", "provider": "ENC-SES-1G2", "sci": "SCI-" + "0" * 32,
        "governance_hash": GOV, "transition_evidence": {"commit_sha": "b" * 40},
    }
    for call in (
        {"steps": [{"action": "checkout.advance", "arguments": dict(args), "dry_run": True}]},
        {"steps": [{"action": "checkout.advance", "arguments": {**args, "dry_run": True}}]},
        {"dry_run": True, "steps": [{"action": "checkout.advance", "arguments": dict(args)}]},
    ):
        tripwire.clear()
        payload = _payload(_run(server.call_tool("execute", call)))
        assert payload["success"] is True and payload["step_results"][0]["status"] == "dry_run" and not tripwire


def _native_dry_run(contract):
    return "dry_run" in (contract["inputSchema"].get("properties") or {})


def test_a_dry_run_of_any_coordination_write_action_sends_no_write(server, tripwire):
    """Top-level dry_run in any form is answered by the server; a nested one reaches only a tool that declares dry_run."""
    _bind(server)
    leaks = []
    checked = 0
    natives = 0
    for contract in _write_actions(server):
        if contract["via"] != "coordination":
            continue
        args = _args_for(contract)
        variants = [(f"top-level {form!r}", {"action": contract["name"], "arguments": dict(args), "dry_run": form}) for form in TRUE_FORMS]
        # a top-level dry run wins over anything nested, including a nested false
        variants.append(("top-level True with nested false", {"action": contract["name"], "arguments": {**args, "dry_run": False}, "dry_run": True}))
        if not _native_dry_run(contract):
            variants += [(f"argument-level {form!r}", {"action": contract["name"], "arguments": {**args, "dry_run": form}}) for form in TRUE_FORMS]
        for label, call in variants:
            tripwire.clear()
            tripwire.args.clear()
            try:
                _payload(_run(server.call_tool("coordination", call)))
            except AssertionError:
                pass
            checked += 1
            if tripwire:
                leaks.append(f"{contract['name']} [{label}] reached {tripwire[:2]}")
        if _native_dry_run(contract):
            # the tool's own option: the key travels to it, as a native dry run, and nothing else is promised here
            natives += 1
            tripwire.clear()
            tripwire.args.clear()
            try:
                _run(server.call_tool("coordination", {"action": contract["name"], "arguments": {**args, "dry_run": True}}))
            except AssertionError:
                pass
            if tripwire.args.get(contract["tool"], {}).get("dry_run") is not True:
                leaks.append(f"{contract['name']}: a native nested dry_run did not reach its tool as True: {tripwire.args}")
    assert not leaks, "\n".join(leaks)
    assert checked >= 40 and natives >= 2


def test_a_nested_dry_run_never_travels_to_a_tool_that_does_not_declare_it(server, tripwire):
    _bind(server)
    seen = {}

    async def agent_claim(args):
        seen["args"] = dict(args)
        return server._result_text({"success": True})

    contract = next(c for c in _write_actions(server) if c["name"] == "agent.claim")
    assert not _native_dry_run(contract)
    server._TOOL_HANDLERS["agent_claim"] = agent_claim
    out = _payload(_run(server.call_tool("coordination", {"action": "agent.claim", "arguments": {**_args_for(contract), "dry_run": "true"}})))
    assert out["success"] is True and out["dry_run"] is True and "resolved_call" in out and not seen
