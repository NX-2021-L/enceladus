"""ENC-TSK-T85-0D: structural statistics on both engines, compared exactly; off by default."""
import io
import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

HERE = os.path.dirname(__file__)
# This lambda's own folder comes FIRST so `lambda_function` is this one's; the modules it vendors through
# .build_extras (graph_repo from graph_sync, dedup_convergence from graph_query_api) resolve from their owners,
# appended LAST, as test_dedup_probe_i10 does. The file must pass alone, not only after another test loaded things.
sys.path.insert(0, HERE)
sys.path.append(os.path.join(HERE, "..", "graph_sync"))
sys.path.append(os.path.join(HERE, "..", "graph_query_api"))

import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Repo:
    def __init__(self, nodes, rels, iso, fail=None):
        self.v = {"nodes": nodes, "relationships": rels, "isolated_nodes": iso}
        self.fail = fail

    def query_one(self, cypher, *a, **k):
        for name, c in lf.STRUCTURAL_STATEMENTS:
            if c == cypher:
                if self.fail == name:
                    raise RuntimeError("syntax")
                return {"v": self.v[name]}
        raise AssertionError(cypher)


class TwoEngineTests(unittest.TestCase):
    def test_equal_statistics_agree(self):
        r = lf._compare_structural(lf._structural_counts(_Repo(10, 20, 1)), lf._structural_counts(_Repo(10, 20, 1)))
        self.assertTrue(r["agree"])
        self.assertEqual(r["differences"], {})

    def test_one_off_by_one_is_a_difference(self):
        r = lf._compare_structural(lf._structural_counts(_Repo(10, 20, 1)), lf._structural_counts(_Repo(10, 19, 1)))
        self.assertFalse(r["agree"])
        self.assertEqual(r["differences"], {"relationships": {"primary": 20, "secondary": 19}})

    def test_failed_statement_is_never_agreement(self):
        sec = lf._structural_counts(_Repo(10, 20, 1, fail="isolated_nodes"))
        self.assertTrue(str(sec["isolated_nodes"]).startswith("error:"))
        self.assertFalse(lf._compare_structural(lf._structural_counts(_Repo(10, 20, 1)), sec)["agree"])

    def test_off_by_default(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GRAPH_STATS_COMPARE", None)
            os.environ.pop("GRAPH_ENGINE", None)
            self.assertIsNone(lf._two_engine_statistics(_Repo(1, 1, 0)))

    def test_stage_dual_write_turns_the_comparison_on_without_another_setting(self):
        with patch.dict(os.environ, {"GRAPH_ENGINE": "dual-write"}), \
                patch.object(graph_repo, "function_read_repository_from_env", return_value=_Repo(5, 6, 0)):
            os.environ.pop("GRAPH_STATS_COMPARE", None)
            self.assertTrue(lf._two_engine_statistics(_Repo(5, 6, 0))["agree"])
        with patch.dict(os.environ, {"GRAPH_ENGINE": "neo4j"}):
            os.environ.pop("GRAPH_STATS_COMPARE", None)
            self.assertIsNone(lf._two_engine_statistics(_Repo(5, 6, 0)))

    def test_function_name_falls_back_to_falkordb_function_name(self):
        env = {"FALKORDB_FUNCTION_NAME": "enceladus-graph-gamma-fn", "GRAPH_DUAL_WRITE_GRAPH": "g"}
        with patch.dict(os.environ, env):
            os.environ.pop("GRAPH_DUAL_WRITE_FUNCTION", None)
            self.assertEqual(graph_repo.function_read_repository_from_env()._fn, "enceladus-graph-gamma-fn")

    def test_on_without_function_reports_not_configured(self):
        with patch.dict(os.environ, {"GRAPH_STATS_COMPARE": "on"}), \
                patch.object(graph_repo, "function_read_repository_from_env", return_value=None):
            self.assertFalse(lf._two_engine_statistics(_Repo(1, 1, 0))["agree"])

    def test_on_compares_and_never_raises(self):
        with patch.dict(os.environ, {"GRAPH_STATS_COMPARE": "on"}), \
                patch.object(graph_repo, "function_read_repository_from_env", return_value=_Repo(5, 6, 0)):
            self.assertTrue(lf._two_engine_statistics(_Repo(5, 6, 0))["agree"])
        with patch.dict(os.environ, {"GRAPH_STATS_COMPARE": "on"}), \
                patch.object(graph_repo, "function_read_repository_from_env", side_effect=RuntimeError("x")):
            self.assertFalse(lf._two_engine_statistics(_Repo(5, 6, 0))["agree"])

    def test_function_read_repository_maps_header_and_rows(self):
        client = MagicMock()
        body = json.dumps({"header": [[1, "v"]], "rows": [[42]]}).encode()
        client.invoke.return_value = {"Payload": io.BytesIO(body)}
        repo = graph_repo.FunctionReadRepository("fn", "enc", client=client)
        self.assertEqual(repo.query_one("MATCH (n) RETURN count(n) AS v"), {"v": 42})
        sent = json.loads(client.invoke.call_args.kwargs["Payload"])
        self.assertEqual((sent["op"], sent["graph"]), ("query", "enc"))
        client.invoke.return_value = {"FunctionError": "Unhandled", "Payload": io.BytesIO(b"{}")}
        with self.assertRaises(RuntimeError):
            repo.query("RETURN 1")
        self.assertFalse(repo.health()["healthy"])


if __name__ == "__main__":
    unittest.main()
