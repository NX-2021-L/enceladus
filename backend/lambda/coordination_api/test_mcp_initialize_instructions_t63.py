"""ENC-TSK-T63-0A: the coordination_api MCP initialize result carries `instructions` at its top level.

Clients read `instructions` from the top level of the initialize result. Nested inside serverInfo it
reaches nobody (BRD DOC-DAA271DB76AF section 4.1 finding 11). No AWS, no network: the MCP server
module is replaced by a stub that only points at the real tool_defer_loading.py beside server.py.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
SERVER_PY = HERE.parents[2] / "tools" / "enceladus-mcp-server" / "server.py"

_spec = importlib.util.spec_from_file_location("coordination_lambda_t63", HERE / "lambda_function.py")
coordination_lambda = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = coordination_lambda
_spec.loader.exec_module(coordination_lambda)

import mcp_integration  # noqa: E402  (coordination_api dir is on sys.path under pytest)


def _initialize():
    stub = SimpleNamespace(__file__=str(SERVER_PY))
    with patch.object(coordination_lambda, "_load_mcp_server_module", return_value=stub), patch.object(
        mcp_integration, "_load_mcp_server_module", return_value=stub
    ), patch.object(mcp_integration, "_TOOL_DEFER_LOADING_MODULE", None):
        return coordination_lambda._dispatch_mcp_jsonrpc_method("initialize", {})


class InitializeInstructionsTests(unittest.TestCase):
    def test_initialize_result_carries_top_level_instructions(self):
        result = _initialize()
        self.assertIn("instructions", result)
        text = result["instructions"]
        self.assertIsInstance(text, str)
        self.assertTrue(text.strip())
        self.assertIn("rule-block v1", text)
        self.assertLess(len(text), 1200)

    def test_instructions_are_not_nested_in_server_info(self):
        result = _initialize()
        self.assertNotIn("instructions", result["serverInfo"])
        self.assertEqual(result["serverInfo"]["name"], "enceladus")

    def test_initialize_still_reports_protocol_and_capabilities(self):
        result = _initialize()
        self.assertEqual(result["protocolVersion"], "2024-11-05")
        self.assertIn("tools", result["capabilities"])

    def test_missing_policy_module_omits_instructions_without_failing(self):
        with patch.object(coordination_lambda, "_load_mcp_server_module", return_value=SimpleNamespace(__file__="")), patch.object(
            mcp_integration, "_load_mcp_server_module", side_effect=RuntimeError("boom")
        ), patch.object(mcp_integration, "_TOOL_DEFER_LOADING_MODULE", None):
            result = coordination_lambda._dispatch_mcp_jsonrpc_method("initialize", {})
        self.assertNotIn("instructions", result)
        self.assertNotIn("instructions", result["serverInfo"])


if __name__ == "__main__":
    unittest.main()
