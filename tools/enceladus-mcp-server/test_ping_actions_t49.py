"""ENC-TSK-T49 (ENC-FTR-154): ping.arm, ping.fire, ping.cancel and ping.list forward to the
coordination API with base-relative paths, require the governance hash on writes, and are
registered in the action registry (execute: arm, fire, cancel; search: list)."""
import asyncio
import importlib.util
import json
import os
import pathlib
import sys
import uuid
from unittest.mock import patch

MODULE_PATH = pathlib.Path(__file__).with_name("server.py")
sys.path.insert(0, str(MODULE_PATH.parent))

from mcp_server.actions import ActionFeatureFlags, build_action_registries  # noqa: E402

BASE = "https://example.test/api/v1/coordination"
GOV = "a" * 64


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _load_server():
    module_name = f"enceladus_server_pings_{uuid.uuid4().hex}"
    with patch.dict(os.environ, {"ENCELADUS_COORDINATION_API_BASE": BASE}, clear=False):
        spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module


def _capture(server, handler, args):
    calls = []

    def fake_request(method, path="", payload=None, query=None):
        calls.append({"method": method, "url": f"{server.COORDINATION_API_BASE.rstrip('/')}{path}",
                      "payload": payload, "query": query})
        return {"success": True}

    with patch.object(server, "_coordination_api_request", side_effect=fake_request), \
            patch.object(server, "_current_governance_hash_for_validation", lambda provided: provided):
        out = json.loads(_run(handler(args))[0].text)
    return calls, out


def test_registry_places_the_four_actions():
    search, _coord, execute = build_action_registries(ActionFeatureFlags())
    assert execute["ping.arm"]["tool"] == "ping_arm" and execute["ping.arm"]["requires_governance_hash"]
    assert execute["ping.arm"]["output"]["properties"]["ping_id"]["x-io-minted"] is True
    assert execute["ping.fire"]["requires_governance_hash"] and execute["ping.cancel"]["requires_governance_hash"]
    assert search["ping.list"]["annotations"]["readOnlyHint"] is True
    assert "ping.arm" not in search and "ping.list" not in execute


def test_arm_forwards_trigger_label_deadline_and_session():
    server = _load_server()
    trigger = {"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"}
    calls, _ = _capture(server, server._ping_arm, {
        "project_id": "enceladus", "trigger": trigger, "label": "ship it", "deadline_hours": 2,
        "provider": "ENC-SES-1DX", "governance_hash": GOV})
    assert calls == [{"method": "POST", "url": f"{BASE}/pings", "query": None, "payload": {
        "project_id": "enceladus", "trigger": trigger, "label": "ship it", "armed_by": "ENC-SES-1DX",
        "deadline_hours": 2}}]


def test_writes_require_governance_hash_and_a_ping_id():
    server = _load_server()
    calls, out = _capture(server, server._ping_arm, {"project_id": "enceladus", "trigger": {}, "label": "x"})
    assert calls == [] and "error" in out
    calls, out = _capture(server, server._ping_fire, {"ping_id": "PING-0123456789ab", "governance_hash": GOV})
    assert calls == [] and "evidence_id" in out["error"]
    calls, _ = _capture(server, server._ping_cancel, {"ping_id": "../../components/x", "governance_hash": GOV})
    assert calls[0]["url"] == f"{BASE}/pings/..%2F..%2Fcomponents%2Fx/cancel"


def test_fire_cancel_and_list_paths():
    server = _load_server()
    pid = "PING-0123456789ab"
    calls, _ = _capture(server, server._ping_fire, {"ping_id": pid, "evidence_id": "DOC-419261DC0870",
                                                    "governance_hash": GOV})
    assert (calls[0]["url"], calls[0]["payload"]["evidence_id"]) == (f"{BASE}/pings/{pid}/fire", "DOC-419261DC0870")
    calls, _ = _capture(server, server._ping_cancel, {"ping_id": pid, "governance_hash": GOV})
    assert (calls[0]["method"], calls[0]["url"]) == ("POST", f"{BASE}/pings/{pid}/cancel")
    calls, _ = _capture(server, server._ping_list, {"project_id": "enceladus", "state": "armed"})
    assert (calls[0]["method"], calls[0]["url"], calls[0]["query"]) == (
        "GET", f"{BASE}/pings", {"project_id": "enceladus", "state": "armed"})
