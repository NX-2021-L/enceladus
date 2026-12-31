"""ENC-TSK-U25-0E: the ownership reads and the wider component.propose (BRD DOC-1CF837073748 R2.5).

The server routes are built separately; every response here is mocked in the shapes of build contract
DOC-55C8B13918F7 section 9.
"""

import asyncio
import importlib.util
import json
import pathlib
import sys
from unittest.mock import patch

MODULE_PATH = pathlib.Path(__file__).with_name("server.py")
SPEC = importlib.util.spec_from_file_location("enceladus_server_ownership_reads_u25", MODULE_PATH)
server = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = server
SPEC.loader.exec_module(server)

REPO = "NX-2021-L/enceladus"


def _call(handler, args, response=None):
    captured = []

    def fake_request(method, path="", payload=None, query=None):
        captured.append((method, path, payload, query))
        return response if response is not None else {"success": True}

    loop = asyncio.new_event_loop()
    try:
        with patch.object(server, "_require_governance_hash", return_value=None), \
             patch.object(server, "_coordination_api_request", side_effect=fake_request):
            content = loop.run_until_complete(handler(args))
    finally:
        loop.close()
    return json.loads(content[0].text), captured


def test_actions_are_registered_as_reads():
    for action in ("component.list", "component.owner", "component.manifest"):
        assert action in server._SEARCH_ACTIONS
        assert action not in server._EXECUTE_ACTIONS


def test_list_returns_claims_and_filters_on_lifecycle_status():
    rows = [
        {"component_id": "comp-a", "component_name": "A", "lifecycle_status": "production",
         "required_transition_type": "github_pr_deploy", "ownership_claims": [f"{REPO}:a/**"], "description": "x"},
        {"component_id": "comp-b", "component_name": "B", "lifecycle_status": "deprecated", "transition_type": "code_only"},
    ]
    body, sent = _call(server._component_list, {"project_id": "enceladus"}, {"success": True, "components": rows})
    assert sent == [("GET", "/components", None, {"project_id": "enceladus"})]
    assert body["count"] == 2
    assert body["components"][0]["ownership_claims"] == [f"{REPO}:a/**"]
    assert "description" not in body["components"][0]
    assert body["components"][1]["required_transition_type"] == "code_only"
    assert body["components"][1]["ownership_claims"] == []

    body, _ = _call(server._component_list, {"project_id": "enceladus", "lifecycle_status": "production"},
                    {"success": True, "components": rows})
    assert [c["component_id"] for c in body["components"]] == ["comp-a"]


def test_list_passes_a_server_error_through():
    error = {"error": "Failed to list components"}
    body, _ = _call(server._component_list, {"project_id": "enceladus"}, error)
    assert body == error


def test_owner_sends_paths_as_a_json_array():
    reply = {"success": True, "repo": REPO, "manifest_hash": "h",
             "owners": [{"path": "a/x.py", "component_id": "comp-a", "claim": f"{REPO}:a/**", "companion": False}]}
    body, sent = _call(server._component_owner, {"repo": REPO, "path": "a/x.py"}, reply)
    assert body == reply
    method, path, _, query = sent[0]
    assert (method, path) == ("GET", "/components")
    assert query["kind"] == "ownership" and query["repo"] == REPO
    assert json.loads(query["paths"]) == ["a/x.py"]

    _, sent = _call(server._component_owner, {"repo": REPO, "path": "a/x.py", "paths": ["b c/[id].ts", "a/x.py"]})
    assert json.loads(sent[0][3]["paths"]) == ["b c/[id].ts", "a/x.py"]


def test_owner_and_manifest_refuse_missing_input_without_a_call():
    for handler, args in ((server._component_owner, {"repo": REPO}), (server._component_owner, {"path": "a"}),
                          (server._component_manifest, {}), (server._component_list, {})):
        body, sent = _call(handler, args)
        assert "error" in body and not sent


def test_manifest_reads_the_ownership_route():
    reply = {"success": True, "repo": REPO, "manifest_hash": None, "claims": [], "companions": []}
    body, sent = _call(server._component_manifest, {"repo": REPO}, reply)
    assert body == reply
    assert sent == [("GET", "/components", None, {"kind": "ownership", "repo": REPO})]


def test_propose_passes_claims_on():
    claims = [f"{REPO}:a/**", f"{REPO}:tools/*"]
    _, sent = _call(server._component_propose, {
        "display_name": "A", "project_id": "enceladus", "ownership_claims": claims, "planned_claims": claims,
        "governance_hash": "h"})
    payload = sent[0][2]
    assert payload["ownership_claims"] == payload["planned_claims"] == claims
    assert payload["source_paths"] == []
    assert "proposal_type" not in payload and "changes" not in payload


def test_propose_passes_required_checks_on():
    checks = [f"{REPO}:.github/workflows/ci.yml"]
    for value in (checks, []):
        _, sent = _call(server._component_propose, {
            "display_name": "A", "project_id": "enceladus", "required_checks": value, "governance_hash": "h"})
        assert sent[0][2]["required_checks"] == value
    _, sent = _call(server._component_propose, {
        "display_name": "A", "project_id": "enceladus", "governance_hash": "h"})
    assert "required_checks" not in sent[0][2]
    from mcp_server.action_schemas import ACTION_INPUT_SCHEMAS
    assert "required_checks" in ACTION_INPUT_SCHEMAS["component_propose"]["properties"]


def test_propose_a_repository_manifest():
    changes = [{"action": "set_claims", "component_id": "comp-a", "ownership_claims": [f"{REPO}:a/**"]}]
    _, sent = _call(server._component_propose, {
        "proposal_type": "manifest", "repo": REPO, "project_id": "enceladus", "display_name": "enceladus manifest",
        "description": "d", "proposing_agent_session_id": "ENC-SES-000", "changes": changes, "governance_hash": "h"})
    method, path, payload, _ = sent[0]
    assert (method, path) == ("POST", "/components/propose")
    assert payload["proposal_type"] == "manifest" and payload["repo"] == REPO and payload["changes"] == changes
    assert "source_paths" not in payload and "requested_minimum_transition_type" not in payload
