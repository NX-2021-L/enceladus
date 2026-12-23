"""ENC-TSK-T66-0S (lane D, G2): web.verify on the MCP surface.

The action is a thin client of POST /api/v1/checkout/{project}/task/{id}/web_verify. Every rule (https, the registered
host, the address checks, the caller checks) is the service's. What these tests hold is the client side: the governance
hash is checked before any call, provider, sci and url are required here too, nothing is added or dropped on the way, a
record that is not a task is refused, and the service's answer comes back as it is.

No network, no AWS: the transport is a fake.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

SERVER_DIR = Path(__file__).resolve().parent
SHARED = SERVER_DIR.parents[1] / "backend" / "lambda" / "shared_layer" / "python"
for p in (str(SERVER_DIR), str(SHARED)):
    if p not in sys.path:
        sys.path.append(p)

from mcp_server.actions import ActionFeatureFlags, build_action_registries  # noqa: E402

TASK = "ENC-TSK-T66-0S"
SES = "ENC-SES-0S1"
SCI = "SCI-" + "0" * 32
GOV = "g" * 64
URL = "https://app.example.net/index.html"


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@pytest.fixture(scope="module")
def server():
    name = f"enceladus_server_webverify_{uuid.uuid4().hex}"
    with patch.dict(os.environ, {"ENCELADUS_COMPACT_CONTEXT_ROUTE": "off", "ENCELADUS_MCP_INTERFACE_MODE": "code"}, clear=False):
        spec = importlib.util.spec_from_file_location(name, SERVER_DIR / "server.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module


class Transport:
    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer if answer is not None else {
            "success": True, "verb": "web_verify", "url": URL, "http_status": 200, "checked_at": "2026-12-23T12:00:00Z",
        }

    def __call__(self, method, path="", payload=None):
        self.calls.append((method, path, dict(payload or {})))
        return self.answer


def fake_parse(record_id):
    try:
        prefix, kind, _ = record_id.strip().upper().split("-", 2)
        return {"ENC": "enceladus"}[prefix], {"TSK": "task", "ISS": "issue", "FTR": "feature", "PLN": "plan"}[kind], record_id.strip().upper()
    except (ValueError, KeyError):
        raise ValueError(f"Invalid record ID format: {record_id!r}") from None


def call(server, args, *, transport=None, gov_error=None):
    transport = transport or Transport()
    with patch.object(server, "_require_governance_hash", return_value=gov_error), \
         patch.object(server, "_parse_record_id", fake_parse), \
         patch.object(server, "_checkout_api_request", transport):
        out = _run(server._web_verify(args))
    return json.loads(out[0].text), transport


def good(**over):
    base = {"record_id": TASK, "provider": SES, "sci": SCI, "url": URL, "governance_hash": GOV}
    base.update(over)
    return base


def test_the_action_is_registered_as_a_governed_execute_transition():
    _, _, execute = build_action_registries(ActionFeatureFlags(True, True, True, True, True))
    entry = execute["web.verify"]
    assert entry["tool"] == "web_verify"
    assert entry["requires_governance_hash"] is True


def test_the_request_goes_to_the_web_verify_route_with_the_callers_own_identity(server):
    body, transport = call(server, good())
    assert transport.calls == [("POST", f"/enceladus/task/{TASK}/web_verify", {"provider": SES, "sci": SCI, "url": URL, "governance_hash": GOV})]
    assert sorted(body) == ["checked_at", "http_status", "success", "url", "verb"]


def test_a_stale_or_missing_governance_hash_stops_before_any_call(server):
    body, transport = call(server, good(), gov_error="GOVERNANCE_STALE: provided governance_hash does not match")
    assert "GOVERNANCE_STALE" in body["error"]
    assert transport.calls == []


@pytest.mark.parametrize("missing", ["provider", "sci", "url"])
@pytest.mark.parametrize("blank", ["", "   ", None])
def test_provider_sci_and_url_are_required_here_as_at_the_service(server, missing, blank):
    body, transport = call(server, good(**{missing: blank}))
    assert body["required_fields"] == [missing]
    assert transport.calls == []


@pytest.mark.parametrize("record_id", ["ENC-ISS-1", "ENC-FTR-156", "ENC-PLN-109"])
def test_only_tasks_can_be_verified(server, record_id):
    body, transport = call(server, good(record_id=record_id))
    assert "only applies to tasks" in body["error"]
    assert transport.calls == []


def test_a_malformed_record_id_is_refused(server):
    body, transport = call(server, good(record_id="not-a-record"))
    assert "error" in body
    assert transport.calls == []


def test_the_services_refusals_come_back_in_its_own_words(server):
    for answer in (
        {"success": False, "error": "host is not registered", "error_envelope": {"code": "HOST_NOT_REGISTERED"}},
        {"success": False, "error": "resolves to an address that is not publicly routable", "error_envelope": {"code": "ADDRESS_NOT_ALLOWED"}},
        {"success": False, "error": "does not hold the active checkout", "error_envelope": {"code": "CHECKOUT_REQUIRED"}},
    ):
        body, _ = call(server, good(), transport=Transport(answer))
        assert body == answer


def test_nothing_else_in_the_call_reaches_the_service(server):
    _, transport = call(server, good(headers={"Authorization": "x"}, method="POST", follow_redirects=True, active_agent_session_id="someone"))
    assert set(transport.calls[0][2]) == {"provider", "sci", "url", "governance_hash"}


def test_the_tool_is_in_the_checkout_namespace_and_handled(server):
    assert server._tool_namespace("web_verify") == "checkout"
    assert "web_verify" in server._TOOL_HANDLERS
