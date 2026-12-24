"""Tests for ENC-TSK-G15 deferred tool-loading policy."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from tool_defer_loading import (
    BM25_REPRESENTATIVE_QUERIES,
    EAGER_LOAD_TOOLS,
    ENCELADUS_MCP_SERVER_INSTRUCTIONS,
    GITHUB_RULE_BLOCK_VERSION,
    OPUS_TOOLSET_CACHE_MIN_TOKENS,
    SERVER_INSTRUCTIONS_MAX_CHARS,
    SONNET_TOOLSET_CACHE_MIN_TOKENS,
    TOOLSET_CACHE_TTL,
    anthropic_beta_headers,
    apply_toolset_cache_control,
    build_anthropic_deferred_tools_array,
    build_mcp_toolset,
    defer_loading_policy_summary,
    estimate_mcp_toolset_cache_eligible_tokens,
    estimate_tool_definition_token_footprint,
    expected_toolset_cache_hit_rate,
)


class ToolDeferLoadingPolicyTests(unittest.TestCase):
    def test_eager_load_tools_are_four_code_mode_meta_tools(self):
        self.assertEqual(
            set(EAGER_LOAD_TOOLS),
            {"search", "get_compact_context", "execute", "coordination"},
        )

    def test_build_mcp_toolset_defers_by_default(self):
        toolset = build_mcp_toolset()
        self.assertEqual(toolset["type"], "mcp_toolset")
        self.assertTrue(toolset["default_config"]["defer_loading"])
        for tool in EAGER_LOAD_TOOLS:
            self.assertFalse(toolset["configs"][tool]["defer_loading"])

    def test_build_anthropic_deferred_tools_array_registers_bm25(self):
        tools = build_anthropic_deferred_tools_array()
        self.assertEqual(len(tools), 2)
        self.assertEqual(tools[0]["type"], "tool_search_tool_bm25_20251119")
        self.assertEqual(tools[1]["type"], "mcp_toolset")
        self.assertEqual(
            tools[-1]["cache_control"],
            {"type": "ephemeral", "ttl": TOOLSET_CACHE_TTL},
        )

    def test_apply_toolset_cache_control_targets_last_tool(self):
        tools = apply_toolset_cache_control(
            [{"type": "tool_search_tool_bm25_20251119"}, {"type": "mcp_toolset"}]
        )
        self.assertNotIn("cache_control", tools[0])
        self.assertEqual(tools[1]["cache_control"]["ttl"], TOOLSET_CACHE_TTL)

    def test_mcp_toolset_exceeds_cache_minimums(self):
        eligibility = estimate_mcp_toolset_cache_eligible_tokens(deferred_tool_count=36)
        self.assertGreaterEqual(
            eligibility["catalog_tokens_est"], SONNET_TOOLSET_CACHE_MIN_TOKENS
        )
        self.assertGreaterEqual(
            eligibility["catalog_tokens_est"], OPUS_TOOLSET_CACHE_MIN_TOKENS
        )
        self.assertTrue(eligibility["meets_sonnet_minimum"])
        self.assertTrue(eligibility["meets_opus_minimum"])

    def test_server_instructions_name_the_four_tools_and_the_lifecycle_verbs(self):
        text = ENCELADUS_MCP_SERVER_INSTRUCTIONS.lower()
        for tool in EAGER_LOAD_TOOLS:
            self.assertIn(f"{tool}:", text)
        for keyword in ("tracker", "documents", "checkout", "deploy", "governance", "dispatch"):
            self.assertIn(keyword, text)

    def test_token_footprint_reduction_exceeds_seventy_percent(self):
        footprint = estimate_tool_definition_token_footprint(
            eager_tool_count=len(EAGER_LOAD_TOOLS),
            deferred_tool_count=36,
        )
        self.assertGreaterEqual(footprint["reduction_percent_est"], 70.0)

    def test_policy_summary_includes_representative_queries(self):
        summary = defer_loading_policy_summary(deferred_tool_count=36)
        self.assertEqual(summary["bm25_representative_queries"], list(BM25_REPRESENTATIVE_QUERIES))
        self.assertIn("advanced-tool-use", summary["anthropic_beta"])
        self.assertIn("mcp-client", summary["anthropic_beta"])
        self.assertTrue(summary["toolset_cache_eligibility"]["meets_opus_minimum"])
        self.assertEqual(
            summary["toolset_cache_control"],
            {"type": "ephemeral", "ttl": TOOLSET_CACHE_TTL},
        )

    def test_expected_toolset_cache_hit_rate_exceeds_sixty_percent(self):
        model = expected_toolset_cache_hit_rate(total_turns=10)
        self.assertGreaterEqual(model["hit_rate"], 0.6)
        self.assertTrue(model["meets_sixty_percent_ac"])



_DICTIONARY_PATH = (
    Path(__file__).resolve().parents[2]
    / "backend"
    / "lambda"
    / "coordination_api"
    / "governance_data_dictionary.json"
)


def _dictionary_rule_block_version() -> str:
    entities = json.loads(_DICTIONARY_PATH.read_text(encoding="utf-8"))["entities"]
    field = entities["mcp_server.deferred_tool_loading"]["fields"]["server_instructions_rule_block_version"]
    return str(field["value"])


class ServerInstructionsT63Tests(unittest.TestCase):
    """ENC-TSK-T63-0A: the text every client reads at initialize (BRD DOC-DAA271DB76AF 5.8, S1)."""

    def test_rule_block_version_in_text_equals_dictionary_entry(self):
        # Read the version out of the shipped text, not out of the constant it was built from,
        # so a hand edit of either side fails here.
        match = re.search(r"rule-block (v\d+)", ENCELADUS_MCP_SERVER_INSTRUCTIONS)
        self.assertIsNotNone(match, "server text must cite 'rule-block vN'")
        self.assertEqual(match.group(1), _dictionary_rule_block_version())
        self.assertEqual(GITHUB_RULE_BLOCK_VERSION, _dictionary_rule_block_version())

    def test_version_check_fails_when_the_two_differ(self):
        shifted = ENCELADUS_MCP_SERVER_INSTRUCTIONS.replace(
            f"rule-block {GITHUB_RULE_BLOCK_VERSION}", "rule-block v999"
        )
        match = re.search(r"rule-block (v\d+)", shifted)
        self.assertNotEqual(match.group(1), _dictionary_rule_block_version())

    def test_text_is_under_the_character_budget(self):
        self.assertEqual(SERVER_INSTRUCTIONS_MAX_CHARS, 1200)
        self.assertLess(len(ENCELADUS_MCP_SERVER_INSTRUCTIONS), SERVER_INSTRUCTIONS_MAX_CHARS)

    def test_text_names_no_action_that_is_not_live(self):
        # W3-C (ENC-TSK-T66-0C): the code read actions, the four pull request desk reads and the three desk writes
        # are live and named; the merge-when-green mode is not. Each wave that makes one live adds it to the text in
        # its own pull request and removes it from this list.
        text = ENCELADUS_MCP_SERVER_INSTRUCTIONS
        for live in ("code.repos", "code.tree", "code.search", "code.get",
                     "github.pr.status", "github.pr.list", "github.ci.failure", "github.deploy.status",
                     "github.pr.open", "github.pr.merge", "github.pr.update_branch"):
            self.assertIn(live, text)
        for not_live in ("merge_when_green", "github.pr.merge_when_green"):
            self.assertNotIn(not_live, text)

    def test_text_says_the_server_writes_the_cci_and_the_lease_gates_enceladus(self):
        text = " ".join(ENCELADUS_MCP_SERVER_INSTRUCTIONS.split())  # line breaks are layout
        self.assertIn("writes the CCI", text)
        self.assertRegex(text, r"enceladus they need io's delivery lease")
        self.assertIn("A merge needs io's word and is not a deploy", text)

    def test_every_code_action_in_the_text_is_registered(self):
        # The text may name only actions the registry holds (D-21).
        import re
        import sys

        shared = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
        if str(shared) not in sys.path:
            sys.path.append(str(shared))
        import server

        named = set(re.findall(r"\bcode\.[a-z]+\b", ENCELADUS_MCP_SERVER_INSTRUCTIONS))
        self.assertEqual(named, {"code.repos", "code.tree", "code.search", "code.get"})
        self.assertTrue(named <= set(server._SEARCH_ACTIONS))
        desk = set(re.findall(r"\bgithub\.[a-z]+\.[a-z_]+\b", ENCELADUS_MCP_SERVER_INSTRUCTIONS))
        reads = {"github.pr.status", "github.pr.list", "github.ci.failure", "github.deploy.status"}
        writes = {"github.pr.open", "github.pr.merge", "github.pr.update_branch", "github.commit.create"}
        self.assertEqual(desk, reads | writes)
        self.assertTrue(reads <= set(server._SEARCH_ACTIONS))
        self.assertTrue(writes <= set(server._EXECUTE_ACTIONS))

    def test_text_tells_a_session_to_call_code_repos_before_saying_a_repo_cannot_be_read(self):
        self.assertIn("Before saying a repo cannot be read, call", ENCELADUS_MCP_SERVER_INSTRUCTIONS.replace("\n", " "))

    def test_text_carries_no_credential_shaped_token(self):
        self.assertIsNone(re.search(r"gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}", ENCELADUS_MCP_SERVER_INSTRUCTIONS))

    def test_policy_summary_carries_the_text(self):
        summary = defer_loading_policy_summary(deferred_tool_count=36)
        self.assertEqual(summary["server_instructions"], ENCELADUS_MCP_SERVER_INSTRUCTIONS)

    def test_server_constructor_receives_the_text(self):
        # server.py builds the Server with the text; the SDK puts it in the initialize result.
        import sys

        shared = Path(__file__).resolve().parents[2] / "backend" / "lambda" / "shared_layer" / "python"
        if str(shared) not in sys.path:
            sys.path.append(str(shared))
        import server

        self.assertEqual(server.app.instructions, ENCELADUS_MCP_SERVER_INSTRUCTIONS)
        options = server.app.create_initialization_options()
        self.assertEqual(options.instructions, ENCELADUS_MCP_SERVER_INSTRUCTIONS)


if __name__ == "__main__":
    unittest.main()
