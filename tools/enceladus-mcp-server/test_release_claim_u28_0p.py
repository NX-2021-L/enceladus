"""ENC-TSK-U28-0P: the connector hands on the claim that a release, and the end of a session that holds tasks, need.

The rules are the services'. What these tests hold is the client side: the claim reaches the service as the caller gave
it, nothing is sent in its place when there is none, and both schemas name it. No network, no AWS.
"""
from __future__ import annotations

from unittest.mock import patch

from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS
from test_checkout_recover_t66_0p import GOV, SCI, SES, TASK, Transport, _run, fake_parse, server  # noqa: F401


def release(server, **args):
    transport = Transport({"success": True})
    with patch.object(server, "_require_governance_hash", return_value=None), \
         patch.object(server, "_parse_record_id", fake_parse), \
         patch.object(server, "_checkout_api_request", transport):
        _run(server._release_task({"record_id": TASK, "governance_hash": GOV, **args}))
    return transport.calls


def retire(server, **args):
    calls = []

    def transport(method, path, **kwargs):
        calls.append((method, path, kwargs.get("payload")))
        return {"success": True}

    with patch.object(server, "_coordination_api_request", transport):
        _run(server._agent_retire({"session_id": SES, **args}))
    return calls


def test_a_release_carries_the_claim(server):  # noqa: F811
    (method, path, payload), = release(server, provider=SES, sci=SCI)
    assert (method, path) == ("DELETE", f"/enceladus/task/{TASK}/checkout")
    assert payload == {"governance_hash": GOV, "provider": SES, "sci": SCI}
    assert "sci" not in release(server, provider=SES)[0][2]  # the service says what is missing


def test_the_end_of_a_session_carries_its_claim(server):  # noqa: F811
    assert retire(server, sci=SCI) == [("POST", f"/agents/sessions/{SES}/retire", {"sci": SCI})]
    assert retire(server) == [("POST", f"/agents/sessions/{SES}/retire", None)]


def test_both_schemas_name_it(server):  # noqa: F811
    tool = next(t for t in server._raw_tool_definitions() if t.name == "release_task")
    assert "sci" in tool.inputSchema["properties"] and "sci" not in tool.inputSchema["required"]
    schema = ACTION_INPUT_SCHEMAS["agent_retire"]
    assert "sci" in schema["properties"] and schema["required"] == ["session_id"]
