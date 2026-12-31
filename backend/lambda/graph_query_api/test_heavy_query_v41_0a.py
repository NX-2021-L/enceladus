"""ENC-TSK-V41-0A: deep walks are marked heavy for the graph function, a refused one answers 503 GRAPH_BUSY, and an unfiltered
neighbors walk above the depth limit is refused before the engine is asked. Function-backed engine only."""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402
import test_layer_refusals_t87_1p as base  # noqa: E402


class _Client(base._FakeClient):
    def __init__(self):
        super().__init__()
        self.refuse_heavy = False

    def invoke(self, FunctionName, InvocationType, Payload):
        p = json.loads(Payload)
        if self.refuse_heavy and p.get("heavy"):
            self.calls.append(p)
            return {"Payload": io.BytesIO(json.dumps({"error": "heavy_query_busy"}).encode())}
        return super().invoke(FunctionName, InvocationType, Payload)


def _with(case, **qs):
    path, params = base.CASES[case]
    return path, dict(params, **qs)


class HeavyQueries(base._HandlerMixin, unittest.TestCase):
    """The mixin's own handler tests run here too, over the marking engine."""

    def _attach_layer(self):
        sys.modules.update(base._stand_in_layer())

    def setUp(self):
        super().setUp()
        self.client = _Client()
        p = mock.patch.object(gr.FunctionEngine, "_lambda", lambda s: self.client)
        p.start()
        self.addCleanup(p.stop)

    def marked(self, case):
        before = len(self.client.calls)
        status, body = self.call(*case)
        self.assertEqual(status, 200, body)
        return [c["cypher"] for c in self.client.calls[before:] if c.get("heavy")]

    def test_depth_three_marks_only_the_walk(self):
        for case, needle in (("neighbors", "path_lists"), ("traversal", "RETURN DISTINCT id(n) AS nid")):
            with self.subTest(case=case):
                marked = self.marked(_with(case, depth="3"))
                self.assertEqual(len(marked), 1, marked)
                self.assertIn(needle, marked[0])

    def test_shallow_walks_and_the_other_searches_are_never_marked(self):
        for case in ("neighbors", "traversal", "path", "keyword", "hybrid_with_anchor"):
            with self.subTest(case=case):
                self.assertEqual(self.marked(base.CASES[case]), [])

    def test_the_mark_does_not_outlive_its_request(self):
        self.marked(_with("neighbors", depth="3"))
        self.assertEqual(self.marked(base.CASES["neighbors"]), [])

    def test_a_refused_deep_query_answers_503_graph_busy(self):
        self.client.refuse_heavy = True
        status, body = self.call(*_with("neighbors", depth="3"))
        self.assertEqual(status, 503, body)
        envelope = body["error_envelope"]
        self.assertEqual(envelope["code"], "GRAPH_BUSY", body)
        self.assertTrue(envelope["retryable"])
        self.assertIn("deep graph queries", json.dumps(body))

    def test_unfiltered_neighbors_above_the_limit_is_refused_without_asking_the_engine(self):
        for depth in ("4", "5"):
            before = len(self.client.calls)
            status, body = self.call(*_with("neighbors", depth=depth))
            self.assertEqual(status, 400, body)
            self.assertIn("edge_types", json.dumps(body))
            self.assertEqual([c for c in self.client.calls[before:] if "path_lists" in c.get("cypher", "")], [])

    def test_neighbors_with_an_edge_types_filter_may_go_deeper_and_is_marked(self):
        marked = self.marked(_with("neighbors", depth="5", edge_types="CHILD_OF"))
        self.assertEqual(len(marked), 1, marked)


if __name__ == "__main__":
    unittest.main()
