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
    def setUp(self):
        lf._last_fiedler_comparison = {"agree": True, "primary": "0.5", "secondary": "0.5"}

    def tearDown(self):
        lf._last_fiedler_comparison = None

    def test_no_comparison_when_this_function_already_reads_falkordb(self):
        for extra in ({}, {"GRAPH_STATS_COMPARE": "on"}):
            with patch.dict(os.environ, dict({"GRAPH_ENGINE": "falkordb"}, **extra)), \
                    patch.object(graph_repo, "function_read_repository_from_env", return_value=_Repo(5, 6, 0)) as opened:
                with self.assertLogs(level="INFO") as cm:
                    self.assertIsNone(lf._two_engine_statistics(_Repo(5, 6, 0)))   # no result at all: never agreement
                opened.assert_not_called()
                self.assertTrue(any("FalkorDB with itself" in m for m in cm.output))

    def test_fiedler_is_part_of_the_comparison(self):
        env = {"GRAPH_STATS_COMPARE": "on"}
        with patch.dict(os.environ, env), patch.object(graph_repo, "function_read_repository_from_env",
                                                       return_value=_Repo(5, 6, 0)):
            ok = lf._two_engine_statistics(_Repo(5, 6, 0))
            self.assertTrue(ok["agree"])
            self.assertEqual(ok["fiedler"]["primary"], "0.5")
            lf._last_fiedler_comparison = {"agree": False, "primary": "0.5", "secondary": "0.5000000000000001",
                                           "difference": "1.1102230246251565e-16"}
            bad = lf._two_engine_statistics(_Repo(5, 6, 0))
            self.assertFalse(bad["agree"])
            self.assertIn("fiedler", bad["differences"])
            lf._last_fiedler_comparison = None  # not fetched or not compared this run: not agreement
            none = lf._two_engine_statistics(_Repo(5, 6, 0))
            self.assertFalse(none["agree"])
            self.assertEqual(none["fiedler"]["reason"], "no Fiedler comparison this run")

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


class TimeBoundTests(unittest.TestCase):
    """ENC-TSK-T85-0G: no retry, 8 s per read, 20 s for the whole comparison."""

    def test_the_client_config_never_retries_and_reads_with_the_short_timeout(self):
        seen = {}

        def fake_client(service, config=None, **kw):
            seen["config"] = config
            return MagicMock(invoke=MagicMock(return_value={"Payload": io.BytesIO(b"{}")}))

        with patch("boto3.client", fake_client):
            graph_repo.FunctionReadRepository("fn", "g").read("RETURN 1")
        cfg = seen["config"]
        self.assertEqual(cfg.retries, {"total_max_attempts": 1})
        self.assertEqual(cfg.read_timeout, 8.0)

    def test_a_read_timeout_is_attempted_once_against_a_real_client(self):
        import socket
        import threading

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        accepted = []
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            conns = []
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    accepted.append(1)
                    conns.append(c)  # accept and never answer
                except OSError:
                    pass
            for c in conns:
                c.close()

        th = threading.Thread(target=serve, daemon=True)
        th.start()
        env = {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x", "AWS_DEFAULT_REGION": "us-west-2"}
        try:
            with patch.dict(os.environ, env):
                repo = graph_repo.FunctionReadRepository(
                    "fn", "g", read_timeout_s=0.4, endpoint_url=f"http://127.0.0.1:{srv.getsockname()[1]}")
                with self.assertRaises(Exception):
                    repo.read("RETURN 1")
        finally:
            stop.set()
            th.join(2)
            srv.close()
        self.assertEqual(len(accepted), 1, "a timed-out read must not be sent a second time")

    def test_the_budget_stops_the_comparison_before_the_next_read(self):
        import time as _t

        class _Slow:
            n = 0

            def invoke(self, **kw):
                _Slow.n += 1
                _t.sleep(0.06)
                return {"Payload": io.BytesIO(json.dumps({"header": [[1, "v"]], "rows": [[1]]}).encode())}

        repo = graph_repo.FunctionReadRepository("fn", "g", client=_Slow(), budget_s=0.1)
        sec = lf._structural_counts(repo)
        self.assertEqual(_Slow.n, 2)  # the third statement never reached the function
        self.assertEqual(sec["nodes"], 1)
        self.assertTrue(str(sec["isolated_nodes"]).startswith("error:"))
        self.assertIn("budget", sec["isolated_nodes"])
        self.assertFalse(lf._compare_structural(lf._structural_counts(_Repo(1, 1, 1)), sec)["agree"])

    def test_the_budget_counts_from_the_first_read_and_env_overrides_apply(self):
        env = {"GRAPH_DUAL_WRITE_FUNCTION": "fn", "GRAPH_DUAL_WRITE_GRAPH": "g",
               "GRAPH_STATS_COMPARE_READ_TIMEOUT_S": "3", "GRAPH_STATS_COMPARE_BUDGET_S": "9"}
        with patch.dict(os.environ, env):
            repo = graph_repo.function_read_repository_from_env()
        self.assertEqual((repo._read_timeout_s, repo._budget_s), (3.0, 9.0))
        with patch.dict(os.environ, {"GRAPH_DUAL_WRITE_FUNCTION": "fn", "GRAPH_DUAL_WRITE_GRAPH": "g"}):
            os.environ.pop("GRAPH_STATS_COMPARE_BUDGET_S", None)
            os.environ.pop("GRAPH_STATS_COMPARE_READ_TIMEOUT_S", None)
            repo = graph_repo.function_read_repository_from_env()
        self.assertEqual((repo._read_timeout_s, repo._budget_s), (8.0, 20.0))


if __name__ == "__main__":
    unittest.main()
