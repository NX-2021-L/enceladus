"""ENC-TSK-T85-0D: the lambda2 walk is seeded only on a node that has a record_id.

A Project node is written with project_id alone, and every record points to it. Without the filter the
seed query's top row has a null record_id, the sampler returns None and the alphabetical fallback gives
a disconnected sample (no Fiedler value). Fake driver, no live graph.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import graph_health_metric as ghm  # noqa: E402
import lambda_function as lf  # noqa: E402
from test_laplacian_giant_component_r80_0j import _Driver, _Session, _ring  # noqa: E402


class _HubSession(_Session):
    """Adds what Cypher does with the hub: its rows group under a null record_id and outrank every node."""

    def __init__(self, adj, edges, seen):
        super().__init__(adj, edges)
        self.seen = seen

    def run(self, cypher, **params):
        if "AS seed" in cypher:
            self.seen.append(cypher)
            if "n.record_id IS NOT NULL" not in cypher:
                return [{"seed": None, "d": len(self.adj)}]
        return super().run(cypher, **params)


class _HubDriver(_Driver):
    def __init__(self, edges, isolated=()):
        super().__init__(edges, isolated)
        self.seed_statements = []

    def session(self):
        return _HubSession(self.adj, self.edges, self.seed_statements)


class SeedNeedsRecordIdTest(unittest.TestCase):
    def test_higher_degree_node_without_record_id_does_not_take_the_seed(self):
        driver = _HubDriver(_ring("N", 12), isolated=["AAA-STUB"])
        sel = lf._laplacian_select_vertices(driver, "enceladus", {"limit": 500})
        self.assertEqual(sel["sampling"], "giant_component_bfs")
        self.assertEqual(sel["component_size"], 12)
        self.assertIn("n.record_id IS NOT NULL", driver.seed_statements[0])
        res = ghm.compute_fiedler_value(driver, "enceladus", query_laplacian_fn=lf._query_laplacian)
        self.assertTrue(res["ok"], res)
        self.assertGreater(res["lambda2"], 1e-3)

    def test_same_value_as_a_graph_without_the_hub(self):
        with_hub = ghm.compute_fiedler_value(
            _HubDriver(_ring("N", 12)), "enceladus", query_laplacian_fn=lf._query_laplacian)
        without = ghm.compute_fiedler_value(
            _Driver(_ring("N", 12)), "enceladus", query_laplacian_fn=lf._query_laplacian)
        self.assertAlmostEqual(with_hub["lambda2"], without["lambda2"])


if __name__ == "__main__":
    unittest.main()
