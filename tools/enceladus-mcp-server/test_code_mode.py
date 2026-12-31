import asyncio
import importlib.util
import json
import os
import pathlib
import sys
import uuid
from unittest.mock import patch


MODULE_PATH = pathlib.Path(__file__).with_name("server.py")


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _load_server(**env):
    module_name = f"enceladus_server_code_mode_{uuid.uuid4().hex}"
    # ENC-TSK-Q47: keep these tests hermetic (no health probe / route call).
    env = {"ENCELADUS_COMPACT_CONTEXT_ROUTE": "off", **env}
    with patch.dict(os.environ, env, clear=False):
        spec = importlib.util.spec_from_file_location(module_name, MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module


def _tool_dump(tool):
    model_dump = getattr(tool, "model_dump", None)
    if callable(model_dump):
        return model_dump(exclude_none=True)
    to_dict = getattr(tool, "dict", None)
    if callable(to_dict):
        return to_dict()
    return {
        "name": getattr(tool, "name", ""),
        "description": getattr(tool, "description", ""),
        "inputSchema": getattr(tool, "inputSchema", {}),
    }


def test_code_mode_list_tools_exposes_only_four_tools_and_reduces_payload_size():
    raw_server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="raw")
    code_server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    raw_tools = _run(raw_server.list_tools())
    code_tools = _run(code_server.list_tools())

    assert [tool.name for tool in code_tools] == [
        "search",
        "coordination",
        "get_compact_context",
        "execute",
    ]

    raw_blob = json.dumps([_tool_dump(tool) for tool in raw_tools], sort_keys=True)
    code_blob = json.dumps([_tool_dump(tool) for tool in code_tools], sort_keys=True)
    assert len(code_blob) < len(raw_blob) * 0.3


def test_code_mode_rejects_external_raw_tool_calls():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    result = _run(server.call_tool("tracker_get", {"record_id": "ENC-TSK-852"}))

    assert "not exposed in code mode" in result[0].text


def test_search_uses_boundary_scoped_raw_tools():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    async def _tracker_list(args):
        assert args["project_id"] == "enceladus"
        return server._result_text(
            {
                "count": 1,
                "records": [{"id": "ENC-TSK-852", "type": "task"}],
                "next_cursor": None,
            }
        )

    server._TOOL_HANDLERS["tracker_list"] = _tracker_list

    with patch.dict(os.environ, {"COORDINATION_ALLOWED_RAW_TOOLS": "tracker_list"}, clear=False):
        ok = json.loads(
            _run(
                server.call_tool(
                    "search",
                    {"action": "tracker.list", "arguments": {"project_id": "enceladus"}},
                )
            )[0].text
        )
        blocked = json.loads(
            _run(
                server.call_tool(
                    "search",
                    {"action": "tracker.get", "arguments": {"record_id": "ENC-TSK-852"}},
                )
            )[0].text
        )

    assert ok["success"] is True
    assert ok["result"]["records"][0]["id"] == "ENC-TSK-852"
    assert ok["underlying_calls"][0]["tool"] == "tracker_list"
    assert blocked["success"] is False
    assert blocked["error"]["code"] == "boundary_denied"


def test_search_registers_tracker_embeddings_for_action():
    """ENC-FTR-089 / ENC-TSK-I89: tracker.embeddings_for is a registered search
    action that forwards record_ids to the graph query API as a csv with
    search_type=embeddings_for."""
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    assert server._SEARCH_ACTIONS["tracker.embeddings_for"]["tool"] == "tracker_embeddings_for"
    assert "tracker_embeddings_for" in server._TOOL_HANDLERS

    captured = {}

    def _fake_graph_request(query=None):
        captured["query"] = query
        return {
            "success": True,
            "model_id": "amazon.titan-embed-text-v2:0",
            "dimension": 256,
            "returned_count": 2,
            "embeddings": [
                {"record_id": "ENC-TSK-001", "embedding": [0.1] * 256, "dimension": 256},
                {"record_id": "ENC-ISS-002", "embedding": [0.2] * 256, "dimension": 256},
            ],
            "matrix": [[0.1] * 256, [0.2] * 256],
            "missing": [],
        }

    with patch.object(server, "_graph_query_api_request", _fake_graph_request):
        payload = json.loads(
            _run(
                server.call_tool(
                    "search",
                    {
                        "action": "tracker.embeddings_for",
                        "arguments": {
                            "project_id": "enceladus",
                            "record_ids": ["ENC-TSK-001", "ENC-ISS-002"],
                        },
                    },
                )
            )[0].text
        )

    assert payload["success"] is True
    assert captured["query"]["search_type"] == "embeddings_for"
    assert captured["query"]["project_id"] == "enceladus"
    assert captured["query"]["record_ids"] == "ENC-TSK-001,ENC-ISS-002"
    assert payload["result"]["returned_count"] == 2
    assert len(payload["result"]["matrix"]) == 2


def test_tracker_embeddings_for_requires_record_ids():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    result = _run(server._tracker_embeddings_for({"project_id": "enceladus"}))
    payload = json.loads(result[0].text)
    assert "record_ids is required" in payload["error"]


def test_projects_prefix_map_handler_calls_resolver_not_projects_api_directly():
    """Direct handler test: _projects_prefix_map must go through _get_prefix_map()
    and must not itself call _projects_api_request (that call belongs solely to
    the resolver's own cache-miss path)."""
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    def _fail_if_called(*_args, **_kwargs):
        raise AssertionError("_projects_prefix_map must not call _projects_api_request directly")

    with patch.object(server, "_get_prefix_map", return_value={"ENC": "enceladus"}), patch.object(
        server, "_projects_api_request", _fail_if_called
    ):
        result = _run(server._projects_prefix_map({}))

    payload = json.loads(result[0].text)
    assert payload == {
        "prefixes": {"ENC": "enceladus"},
        "source": "project_service.prefix union alias_prefixes",
        "generated_at": payload["generated_at"],
    }
    assert payload["generated_at"].endswith("Z")


def test_search_registers_projects_prefix_map_action():
    """ENC-TSK-P74 / FR-B4-2: projects.prefix_map is a registered read-only
    search action that reuses the existing _get_prefix_map() resolver
    (ENC-TSK-O47) verbatim -- no additional table scan -- and returns only
    the prefix->project_id mapping plus provenance metadata (no record
    bodies)."""
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    assert server._SEARCH_ACTIONS["projects.prefix_map"]["tool"] == "projects_prefix_map"
    assert "projects_prefix_map" in server._TOOL_HANDLERS

    calls = {"count": 0}

    def _fake_get_prefix_map(*, _refresh=False):
        calls["count"] += 1
        return {"ENC": "enceladus", "HFY": "harrisonfamily", "OLD": "enceladus"}

    with patch.object(server, "_get_prefix_map", _fake_get_prefix_map), patch.dict(
        os.environ, {"COORDINATION_ALLOWED_RAW_TOOLS": "projects_prefix_map"}, clear=False
    ):
        payload = json.loads(
            _run(
                server.call_tool(
                    "search",
                    {"action": "projects.prefix_map", "arguments": {}},
                )
            )[0].text
        )

    assert payload["success"] is True
    result = payload["result"]
    assert result["prefixes"] == {"ENC": "enceladus", "HFY": "harrisonfamily", "OLD": "enceladus"}
    assert result["source"] == "project_service.prefix union alias_prefixes"
    assert "generated_at" in result and result["generated_at"].endswith("Z")
    # No additional table scan: the resolver is invoked exactly once, and the
    # response carries no record bodies -- only prefixes/source/generated_at.
    assert calls["count"] == 1
    assert set(result.keys()) == {"prefixes", "source", "generated_at"}


def test_projects_prefix_map_is_deferred_not_eager_loaded():
    """ENC-TSK-G15: projects_prefix_map must not be added to EAGER_LOAD_TOOLS
    -- it stays reachable only via the 'search' meta-tool (deferred by
    default), matching every other recently added search action."""
    from tool_defer_loading import EAGER_LOAD_TOOLS

    assert "projects_prefix_map" not in EAGER_LOAD_TOOLS
    assert "projects.prefix_map" not in EAGER_LOAD_TOOLS


def test_get_compact_context_preserves_existing_codemap_payload():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    record_context = {
        "success": True,
        "record": {"id": "ENC-TSK-852", "type": "task", "title": "Implement code mode"},
        "budget": {"requested_max_tokens": 2500, "estimated_output_tokens": 300},
    }
    code_map = {
        "project_id": "enceladus",
        "components": [{"component_id": "comp-enceladus-mcp-server", "primary": "tools/enceladus-mcp-server/server.py"}],
    }

    async def _get_issue_context(_args):
        return server._result_text(record_context)

    async def _get_code_map(_args):
        return server._result_text(code_map)

    async def _documents_search(_args):
        return server._result_text({"documents": [{"document_id": "DOC-B49A1CF616B2"}]})

    async def _governance_dictionary(_args):
        return server._result_text({"entity": "tracker.task", "fields": {"status": {"type": "enum"}}})

    async def _projects_get(_args):
        return server._result_text({"project": {"project_id": "enceladus", "prefix": "ENC"}})

    server._TOOL_HANDLERS["get_issue_context"] = _get_issue_context
    server._TOOL_HANDLERS["get_code_map"] = _get_code_map
    server._TOOL_HANDLERS["documents_search"] = _documents_search
    server._TOOL_HANDLERS["governance_dictionary"] = _governance_dictionary
    server._TOOL_HANDLERS["projects_get"] = _projects_get

    with patch.dict(
        os.environ,
        {
            "COORDINATION_ALLOWED_RAW_TOOLS": (
                "get_issue_context,get_code_map,documents_search,governance_dictionary,projects_get"
            )
        },
        clear=False,
    ):
        payload = json.loads(
            _run(
                server.call_tool(
                    "get_compact_context",
                    {
                        "mode": "task",
                        "record_id": "ENC-TSK-852",
                        "project_id": "enceladus",
                    },
                )
            )[0].text
        )

    assert payload["success"] is True
    assert payload["result"]["record_context"] == record_context
    assert payload["result"]["code_map"] == code_map
    assert payload["result"]["related_documents"]["documents"][0]["document_id"] == "DOC-B49A1CF616B2"


def test_execute_dry_run_resolves_without_calling_mutation_handler():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    calls = {"tracker_set": 0}

    async def _tracker_set(_args):
        calls["tracker_set"] += 1
        return server._result_text({"success": True})

    server._TOOL_HANDLERS["tracker_set"] = _tracker_set

    with patch.dict(os.environ, {"COORDINATION_ALLOWED_RAW_TOOLS": "tracker_set"}, clear=False):
        payload = json.loads(
            _run(
                server.call_tool(
                    "execute",
                    {
                        "dry_run": True,
                        "steps": [
                            {
                                "action": "tracker.set",
                                "arguments": {
                                    "record_id": "ENC-TSK-852",
                                    "field": "priority",
                                    "value": "P1",
                                    "governance_hash": "abc123",
                                },
                            }
                        ],
                    },
                )
            )[0].text
        )

    assert payload["success"] is True
    assert payload["dry_run"] is True
    assert payload["step_results"][0]["status"] == "dry_run"
    assert payload["underlying_calls"][0]["tool"] == "tracker_set"
    assert calls["tracker_set"] == 0


import pytest


def _execute_with_counting_handler(server, tool, steps, top_level=None):
    calls = []

    async def _handler(args):
        calls.append(dict(args))
        return server._result_text({"success": True})

    server._TOOL_HANDLERS[tool] = _handler
    arguments = {"steps": steps}
    if top_level is not None:
        arguments["dry_run"] = top_level
    with patch.dict(os.environ, {"COORDINATION_ALLOWED_RAW_TOOLS": tool}, clear=False):
        payload = json.loads(_run(server.call_tool("execute", arguments))[0].text)
    return payload, calls


_MUTATION_STEPS = {
    "tracker.set": ("tracker_set", {"record_id": "ENC-TSK-852", "field": "priority", "value": "P1"}),
    "documents.put": ("documents_put", {"project_id": "enceladus", "title": "t", "content": "# DOC\nbody", "description": "d"}),
    "checkout.advance": ("advance_task_status", {"record_id": "ENC-TSK-852", "target_status": "committed", "provider": "ENC-SES-000", "sci": "ENC-SES-000"}),
}


@pytest.mark.parametrize("dry_location", ["step", "arguments"])
@pytest.mark.parametrize("action", sorted(_MUTATION_STEPS))
def test_execute_step_level_dry_run_never_invokes_mutation_iss755(action, dry_location):
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    tool, base_args = _MUTATION_STEPS[action]
    arguments = {**base_args, "governance_hash": "abc123"}
    step = {"action": action, "arguments": arguments}
    if dry_location == "step":
        step["dry_run"] = True
    else:
        arguments["dry_run"] = True

    payload, calls = _execute_with_counting_handler(server, tool, [step])

    assert calls == [], f"{action} was invoked despite {dry_location}-level dry_run"
    assert payload["step_results"][0]["status"] == "dry_run", payload
    assert payload["step_results"][0]["resolved_call"]["action"] == action
    assert payload["underlying_calls"][0]["status"] == "dry_run"


def test_execute_step_dry_run_only_short_circuits_that_step_and_keeps_on_error_iss755():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    args = {"record_id": "ENC-TSK-852", "field": "priority", "value": "P1", "governance_hash": "abc123"}
    payload, calls = _execute_with_counting_handler(
        server,
        "tracker_set",
        [
            {"action": "tracker.set", "dry_run": True, "arguments": dict(args)},
            {"action": "tracker.set", "arguments": dict(args)},
            {"action": "tracker.set", "arguments": {**args, "dry_run": False}},
        ],
    )

    statuses = [s["status"] for s in payload["step_results"]]
    assert statuses == ["dry_run", "success", "success"], payload
    assert len(calls) == 2


def test_execute_top_level_dry_run_short_circuits_every_step_iss755():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    args = {"record_id": "ENC-TSK-852", "field": "priority", "value": "P1", "governance_hash": "abc123"}
    payload, calls = _execute_with_counting_handler(
        server, "tracker_set", [{"action": "tracker.set", "arguments": dict(args)}] * 2, top_level=True
    )
    assert calls == []
    assert [s["status"] for s in payload["step_results"]] == ["dry_run", "dry_run"]


def test_execute_tool_description_states_dry_run_levels_iss755():
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    tools = _run(server.list_tools())
    description = next(_tool_dump(t)["description"] for t in tools if t.name == "execute")
    lowered = description.lower()
    assert "top-level dry_run" in lowered and "step-level dry_run" in lowered and "arguments.dry_run" in lowered and "never invokes" in lowered


def test_canonical_governance_hash_ddb_reads_same_record_as_coordination_api():
    """ENC-TSK-I29 / AC#1: the MCP write-validation path resolves the governance
    hash from the same canonical governance-version record the coordination API
    serves -- same table, same record id, consistent read."""
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")

    captured = {}

    class _FakeDdb:
        def get_item(self, TableName=None, Key=None, ConsistentRead=None, **_kwargs):
            captured["TableName"] = TableName
            captured["Key"] = Key
            captured["ConsistentRead"] = ConsistentRead
            return {"Item": {"governance_hash": {"S": "e" * 64}}}

    with patch.object(server, "_get_ddb", return_value=_FakeDdb()):
        result = server._get_canonical_governance_hash_ddb()

    assert result == "e" * 64
    assert captured["TableName"] == server.GOVERNANCE_VERSION_TABLE
    assert captured["Key"] == {"version_id": {"S": server.GOVERNANCE_VERSION_RECORD_ID}}
    assert captured["ConsistentRead"] is True
    # Aligned to the coordination API's canonical record identity.
    assert server.GOVERNANCE_VERSION_RECORD_ID == "governance-version-current"


def _run_record_mode_hybrid(args_extra, reply=None):
    """ENC-TSK-Q43: drive get_compact_context mode=task and capture hybrid kwargs."""
    server = _load_server(ENCELADUS_MCP_INTERFACE_MODE="code")
    from mcp_server.runtime import RUNTIME

    record_context = {
        "success": True,
        "project_id": "enceladus",
        "record": {
            "id": "ENC-TSK-Q33",
            "type": "task",
            "title": "Feed  sync\nfix",
            "intent": "Purge stale   IDB leftovers",
        },
    }
    captured = {}

    async def _get_issue_context(_args):
        return server._result_text(record_context)

    def _hybrid(**kwargs):
        captured.update(kwargs)
        return reply or {"success": True, "nodes": [], "signal_availability": {}}

    server._TOOL_HANDLERS["get_issue_context"] = _get_issue_context
    saved = RUNTIME.invoke_hybrid_retrieval
    RUNTIME.invoke_hybrid_retrieval = _hybrid
    try:
        with patch.dict(os.environ, {"COORDINATION_ALLOWED_RAW_TOOLS": "get_issue_context"}, clear=False):
            payload = json.loads(
                _run(
                    server.call_tool(
                        "get_compact_context",
                        {"mode": "task", "record_id": "ENC-TSK-Q33", "project_id": "enceladus", **args_extra},
                    )
                )[0].text
            )
    finally:
        RUNTIME.invoke_hybrid_retrieval = saved
    return payload, captured


def test_degraded_hybrid_reply_reaches_the_compact_context_v41_0b():
    reply = {"success": True, "nodes": [], "signal_availability": {"graph": False}, "degraded": True, "degraded_signals": ["graph"]}
    payload, _ = _run_record_mode_hybrid({}, reply)
    assert payload["result"]["hybrid_retrieval"]["degraded_signals"] == ["graph"]
    assert "failed signals graph" in json.dumps(payload)


def test_record_mode_derives_hybrid_query_from_record_q43():
    payload, captured = _run_record_mode_hybrid({})
    assert captured["query_text"] == "Feed sync fix Purge stale IDB leftovers"
    assert captured["anchor_record_id"] == "ENC-TSK-Q33"
    hybrid = payload["result"]["hybrid_retrieval"]
    assert hybrid["query_source"] == "derived_from_record"
    assert hybrid["query_head"] == "Feed sync fix Purge stale IDB leftovers"


def test_record_mode_caller_query_passes_through_q43():
    payload, captured = _run_record_mode_hybrid({"query": "my explicit query"})
    assert captured["query_text"] == "my explicit query"
    hybrid = payload["result"]["hybrid_retrieval"]
    assert hybrid["query_source"] == "caller"
    assert hybrid["query_head"] == "my explicit query"
