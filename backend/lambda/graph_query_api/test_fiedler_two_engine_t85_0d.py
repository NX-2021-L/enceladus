"""ENC-TSK-T85-0D criterion 1: the Fiedler value is computed on both engines and compared exactly."""
import os
import sys
import unittest
from pathlib import Path

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
sys.path.append(os.path.join(HERE, "..", "graph_sync"))

import graph_health_metric as ghm  # noqa: E402
import graph_repo  # noqa: E402


class _Session:
    def __init__(self, repo):
        self.repo = repo

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, cypher, **params):
        return self.repo.answer(cypher, params)


class _Engine(graph_repo.GraphRepository):
    """An engine over an explicit undirected edge list, answering the three statements the sample and the
    Laplacian use. Different row ORDER per engine on purpose: the sample must not depend on it."""
    engine = "test"
    engine_name = "test"

    def __init__(self, edges, reverse=False):
        self.edges = edges
        self.reverse = reverse

    def session(self, **kw):
        return _Session(self)

    def answer(self, cypher, params):
        adj = {}
        for a, b in self.edges:
            adj.setdefault(a, set()).add(b)
            adj.setdefault(b, set()).add(a)
        if "ORDER BY d DESC" in cypher:
            seed = sorted(adj, key=lambda n: (-len(adj[n]), n))[0]
            return [{"seed": seed, "d": len(adj[seed])}]
        if "RETURN DISTINCT b.record_id AS nbr" in cypher:
            out = sorted({m for n in params["frontier"] for m in adj.get(n, ())})
            return [{"nbr": x} for x in (reversed(out) if self.reverse else out)]
        if "RETURN DISTINCT a.record_id AS s" in cypher:
            ids = set(params["ids"])
            rows = [{"s": a, "t": b} for a in adj for b in adj[a] if a in ids and b in ids]
            return list(reversed(rows)) if self.reverse else rows
        raise AssertionError(cypher)


RING = [(f"N{i:02d}", f"N{(i + 1) % 12:02d}") for i in range(12)] + [("N00", "N06"), ("N03", "N09")]


def _lap():
    import lambda_function as lf
    return lf._query_laplacian


class FiedlerComparisonTests(unittest.TestCase):
    def _primary(self, engine):
        return ghm.compute_fiedler_value(engine, "enceladus", query_laplacian_fn=_lap())

    def test_same_graph_agrees_exactly_whatever_the_row_order(self):
        a, b = _Engine(RING), _Engine(RING, reverse=True)
        p = self._primary(a)
        self.assertTrue(p["ok"])
        r = ghm.compare_fiedler_on_secondary(p, b, "enceladus", query_laplacian_fn=_lap())
        self.assertTrue(r["agree"], r)
        self.assertEqual(r["primary"], r["secondary"])

    def test_one_edge_more_is_a_difference_with_both_values(self):
        p = self._primary(_Engine(RING))
        r = ghm.compare_fiedler_on_secondary(p, _Engine(RING + [("N01", "N07")]), "enceladus", query_laplacian_fn=_lap())
        self.assertFalse(r["agree"])
        self.assertNotEqual(r["primary"], r["secondary"])
        self.assertIn("difference", r)

    def test_a_gap_in_the_last_digit_is_not_agreement(self):
        p = {"ok": True, "lambda2": 0.5, "n": 3}
        orig = ghm.compute_fiedler_value
        try:
            ghm.compute_fiedler_value = lambda *a, **k: {"ok": True, "lambda2": 0.5 + 1e-16, "n": 3}
            r = ghm.compare_fiedler_on_secondary(p, object(), "enceladus", query_laplacian_fn=None)
        finally:
            ghm.compute_fiedler_value = orig
        self.assertFalse(r["agree"])
        self.assertEqual(r["difference"], repr(abs(0.5 - (0.5 + 1e-16))))

    def test_failed_sides_are_never_agreement_and_never_raise(self):
        class Boom(_Engine):
            def answer(self, cypher, params):
                raise graph_repo.SecondaryBudgetExceeded("budget of 90 s used up")
        p = self._primary(_Engine(RING))
        r = ghm.compare_fiedler_on_secondary(p, Boom(RING), "enceladus", query_laplacian_fn=_lap())
        self.assertFalse(r["agree"])
        self.assertIn("budget", r["reason"])
        r2 = ghm.compare_fiedler_on_secondary({"ok": False, "error": "x"}, _Engine(RING), "enceladus", query_laplacian_fn=_lap())
        self.assertFalse(r2["agree"])

    def test_publish_attaches_the_comparison_and_publishes_the_same_metric(self):
        class CW:
            def __init__(self):
                self.data = []

            def put_metric_data(self, Namespace, MetricData):
                self.data.append(MetricData)
        cw1, cw2 = CW(), CW()
        out1 = ghm.run_publish_graph_health(_Engine(RING), cw1, query_laplacian_fn=_lap())
        out2 = ghm.run_publish_graph_health(_Engine(RING), cw2, query_laplacian_fn=_lap(),
                                            get_secondary_fn=lambda: _Engine(RING, reverse=True))
        self.assertNotIn("comparison", out1["results"][0])
        self.assertTrue(out2["results"][0]["comparison"]["agree"])
        self.assertEqual(cw1.data[0][0]["Value"], cw2.data[0][0]["Value"])

    def test_secondary_is_off_outside_the_stage(self):
        import lambda_function as lf
        from unittest.mock import patch
        with patch.dict(os.environ, {"GRAPH_ENGINE": "neo4j"}):
            os.environ.pop("GRAPH_STATS_COMPARE", None)
            self.assertIsNone(lf._fiedler_secondary_repository())
        with patch.dict(os.environ, {"GRAPH_ENGINE": "dual-write", "FALKORDB_FUNCTION_NAME": "fn",
                                     "GRAPH_DUAL_WRITE_GRAPH": "g"}):
            repo = lf._fiedler_secondary_repository()
            self.assertEqual(repo._budget_s, lf.FIEDLER_COMPARE_BUDGET_DEFAULT_S)

    def test_no_comparison_when_this_function_already_reads_falkordb(self):
        import lambda_function as lf
        from unittest.mock import patch
        env = {"GRAPH_ENGINE": "falkordb", "GRAPH_STATS_COMPARE": "on", "FALKORDB_FUNCTION_NAME": "fn", "GRAPH_DUAL_WRITE_GRAPH": "g"}
        with patch.dict(os.environ, env), self.assertLogs(level="INFO") as cm:
            self.assertIsNone(lf._fiedler_secondary_repository())
        self.assertTrue(any("already reads FalkorDB" in m for m in cm.output))
        # and without a second engine nothing is attached, so nothing can read as agreement
        out = ghm.run_publish_graph_health(_Engine(RING), type("CW", (), {"put_metric_data": lambda *a, **k: None})(),
                                           query_laplacian_fn=_lap(), get_secondary_fn=lf._fiedler_secondary_repository)
        self.assertNotIn("comparison", out["results"][0])

    def test_the_numbers_hold_together_with_the_caller(self):
        """graph_health_metrics invokes once (no retry) with a read timeout and has its own limit. The first computation is allowed 20 s
        (gamma's reading runs a few seconds), the comparison is its budget plus ONE read (8 s) plus connect (2 s), and both must end before the
        caller gives up; the caller's wait must leave room inside its own limit for the rest of its run (45 s)."""
        import re
        import lambda_function as lf
        src = (Path(HERE).parent / "graph_health_metrics" / "lambda_function.py").read_text()
        wait = int(re.search(r"^FIEDLER_INVOKE_READ_TIMEOUT_S = (\d+)", src, re.M).group(1))
        limit = int(re.search(r"^FUNCTION_LIMIT_S = (\d+)", src, re.M).group(1))
        self.assertIn('"total_max_attempts": 1', src)
        first, comparison = 20.0, lf.FIEDLER_COMPARE_BUDGET_DEFAULT_S + 8.0 + 2.0
        self.assertLess(first + comparison, 60.0)     # also under boto3's default read timeout, should the config ever be lost
        self.assertLess(first + comparison, wait)
        self.assertLessEqual(wait + 45, limit)


if __name__ == "__main__":
    unittest.main()
