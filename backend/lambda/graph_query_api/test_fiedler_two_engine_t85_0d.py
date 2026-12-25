"""ENC-TSK-T85-0D criterion 1: the Fiedler value is computed on both engines and compared exactly."""
import os
import sys
import unittest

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
            self.assertEqual(repo._budget_s, 90.0)


if __name__ == "__main__":
    unittest.main()
