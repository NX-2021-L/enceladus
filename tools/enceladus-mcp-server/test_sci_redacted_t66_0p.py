"""ENC-TSK-T66-0P: a Session Claim ID never comes back in what execute returns.

execute echoes the arguments of each call in resolved_calls and underlying_calls (and in the dry-run resolved_call).
An agent's sci is a bearer secret of its session, so every echo shows it as "[redacted]", for every action, on a
dry run, on a real call and on a refused one. The call itself still carries the real value, and the governance hash is
echoed as given.
"""
import asyncio
import importlib.util
import json
import os
import pathlib
import sys
import uuid
from unittest.mock import patch

import pytest

MODULE_PATH = pathlib.Path(__file__).with_name("server.py")
for _p in (str(MODULE_PATH.parent), str(MODULE_PATH.parents[2] / "backend" / "lambda" / "shared_layer" / "python")):
    if _p not in sys.path:
        sys.path.append(_p)
SCI = "SCI-" + "9f" * 16
GOV = "a" * 64
SES = "ENC-SES-0P9"


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@pytest.fixture(scope="module")
def server():
    name = f"enceladus_server_sci_{uuid.uuid4().hex}"
    with patch.dict(os.environ, {"ENCELADUS_COMPACT_CONTEXT_ROUTE": "off", "ENCELADUS_MCP_INTERFACE_MODE": "code"}, clear=False):
        spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module


def _execute(server, arguments, allowed="checkout_task,checkout_recover,tracker_set"):
    with patch.dict(os.environ, {"COORDINATION_ALLOWED_RAW_TOOLS": allowed}, clear=False):
        out = _run(server.call_tool("execute", arguments))
    return json.loads(out[0].text), out[0].text


CHECKOUT = {"action": "checkout.task", "arguments": {
    "record_id": "ENC-TSK-1", "active_agent_session_id": SES, "sci": SCI, "governance_hash": GOV}}


def test_a_dry_run_of_checkout_task_shows_the_sci_redacted_everywhere(server):
    payload, text = _execute(server, {"dry_run": True, "steps": [CHECKOUT]})
    assert payload["success"] is True and payload["dry_run"] is True
    assert SCI not in text
    assert text.count("[redacted]") >= 1
    step = payload["step_results"][0]
    assert step["resolved_calls"][0]["arguments"]["sci"] == "[redacted]"
    assert step["resolved_calls"][0]["arguments"]["governance_hash"] == GOV
    assert step["resolved_calls"][0]["arguments"]["active_agent_session_id"] == SES


def test_a_real_call_gets_the_real_sci_and_shows_it_redacted(server):
    seen = {}

    async def fake_checkout(args):
        seen.update(args)
        return [server.TextContent(type="text", text=json.dumps({"success": True, "task": {"item_id": "ENC-TSK-1"}}))]

    with patch.dict(server._TOOL_HANDLERS, {"checkout_task": fake_checkout}), \
         patch.object(server, "_require_governance_hash", return_value=None):
        payload, text = _execute(server, {"steps": [CHECKOUT]})
    assert seen["sci"] == SCI                      # the call itself is untouched
    assert SCI not in text                          # nothing returned carries it
    assert payload["step_results"][0]["resolved_calls"][0]["arguments"]["sci"] == "[redacted]"
    assert payload["underlying_calls"][0]["arguments"]["sci"] == "[redacted]"
    assert payload["underlying_calls"][0]["arguments"]["governance_hash"] == GOV


def test_a_refused_call_shows_it_redacted_too(server):
    # an invalid call (record_id missing): refused before any backend call
    bad = {"action": "checkout.task", "arguments": {"active_agent_session_id": SES, "sci": SCI, "governance_hash": GOV}}
    payload, text = _execute(server, {"steps": [bad]})
    assert payload["success"] is False
    assert SCI not in text
    assert "[redacted]" in text


def test_a_call_the_handler_refuses_shows_it_redacted_too(server):
    async def refusing(args):
        return [server.TextContent(type="text", text=json.dumps({"success": False, "error": "refused by the backend"}))]

    with patch.dict(server._TOOL_HANDLERS, {"checkout_task": refusing}), \
         patch.object(server, "_require_governance_hash", return_value=None):
        payload, text = _execute(server, {"steps": [CHECKOUT]})
    assert SCI not in text
    assert "[redacted]" in text


def test_the_other_actions_with_an_sci_are_redacted_too(server):
    steps = [{"action": "checkout.recover", "arguments": {"record_id": "ENC-TSK-1", "provider": SES, "sci": SCI, "governance_hash": GOV}}]
    payload, text = _execute(server, {"dry_run": True, "steps": steps})
    assert SCI not in text and "[redacted]" in text


def test_the_echo_function_does_not_change_its_input_and_leaves_other_arguments_alone():
    from mcp_server.meta_support import echo_arguments

    original = {"record_id": "ENC-TSK-1", "sci": SCI, "governance_hash": GOV, "provider": SES}
    shown = echo_arguments("checkout_task", original)
    assert original["sci"] == SCI                  # the caller's dict is the real one
    assert shown == {"record_id": "ENC-TSK-1", "sci": "[redacted]", "governance_hash": GOV, "provider": SES}
    assert echo_arguments("anything", {"a": 1}) == {"a": 1}   # no sci, nothing changes
    assert echo_arguments("anything", {"sci": ""}) == {"sci": ""}
    assert echo_arguments("anything", "not a dict") == "not a dict"
