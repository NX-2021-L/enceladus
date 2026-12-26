"""ENC-TSK-T87-1W: the plane's read-compare block that sends the present walk statement and its fixed-length form to FalkorDB side by side (read only,
informative). A fake function answers each statement from the reference semantics of the walk."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "backend", "lambda", "graph_query_api"))
import graph_plane_ops as ops  # noqa: E402
import falkordb_forms as ff  # noqa: E402
from test_walk_hopwise_t87_1v import reference_trail_walk  # noqa: E402

TYPES = dict(ff.WALK_EDGE_WEIGHTS)


def _graph():
    # node ids 0..: ANCHORS A0 (hub, degree 4), A1, A2 with a few relationships; a foreign-project node
    nodes = {0: ("HUB", "enceladus"), 1: ("B", "enceladus"), 2: ("C", "enceladus"), 3: ("D", "enceladus"), 4: ("E", "q"), 5: ("F", "enceladus")}
    edges = [(1, "CHILD_OF", 1, 0, None), (2, "CHILD_OF", 2, 0, None), (3, "RELATED_TO", 3, 0, 0.5), (4, "BELONGS_TO", 4, 0, None),
             (5, "IMPLEMENTS", 1, 2, None), (6, "ADDRESSES", 5, 3, None), (7, "ADDRESSES", 1, 2, None)]
    return nodes, edges


class _Fn:
    def __init__(self, broken=None, free=0.9, differ=None):
        self.nodes, self.edges = _graph()
        self.calls, self.broken, self.free, self.differ = [], broken, free, differ

    def memory(self):
        return {"used_memory_rss": int((1 - self.free) * 1000), "total_system_memory": 1000}

    def query(self, cypher, params=None):
        params = params or {}
        self.calls.append(cypher)
        if cypher == ops.walk_degree_statement(ff):
            deg = {}
            for _eid, t, a, b, _f in self.edges:
                for end in (a, b):
                    rid = self.nodes[end][0]
                    deg[rid] = deg.get(rid, 0) + 1
            return [{"rid": r, "deg": d} for r, d in deg.items()]
        rid, pid = params["rid"], params["project_id"]
        if self.broken == rid:
            raise RuntimeError("graph function error: ResponseError: Query timed out")
        for hops in (2, 3):
            if cypher == ff.walk_present_cypher(hops):
                ref = reference_trail_walk(self.nodes, self.edges, rid, pid, hops, TYPES, ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY)
                return [{"rid": k, "score": v} for k, v in ref.items()]
        for n in (1, 2, 3):
            if cypher == ff.walk_fixed_cypher(n):
                ref = reference_trail_walk(self.nodes, self.edges, rid, pid, n, TYPES, ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY)
                lower = reference_trail_walk(self.nodes, self.edges, rid, pid, n - 1, TYPES, ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY) if n > 1 else {}
                rows = [{"rid": k, "score": v - lower.get(k, 0.0)} for k, v in ref.items()]
                if self.differ == rid and n == 1:
                    rows = [dict(r, score=r["score"] * 1.01) for r in rows]
                return rows
        raise AssertionError(cypher[:80])


class WalkFixedCheckTests(unittest.TestCase):
    def _run(self, fn, **kw):
        ticks = iter(range(0, 100000))
        return ops.walk_fixed_evidence(fn, "enceladus", clock=lambda: 0.0, sleep=lambda s: None, timer=lambda: float(next(ticks)) / 1000.0, **kw)

    def test_equal_walks_are_reported_equal_with_times_and_a_ratio(self):
        out = self._run(_Fn())
        self.assertTrue(out["informative"] and out["read_only"])
        s = out["summary"]
        self.assertEqual(s["anchors_compared"], s["anchors_listed"])
        self.assertTrue(s["all_equal"], out)
        self.assertEqual(s["anchors_differing"], [])
        self.assertIsNotNone(s["fixed_over_present"])
        row = out["anchors"][0]
        self.assertEqual(len(row["present_ms"]["each"]), ops.WALK_CHECK_REPEATS)
        self.assertEqual(row["hops"], 3)
        self.assertEqual(out["anchors"][0]["why"], "best_connected")

    def test_a_difference_is_named_by_record_id_and_worst_relative_difference(self):
        out = self._run(_Fn(differ="HUB"))
        s = out["summary"]
        self.assertFalse(s["all_equal"])
        self.assertIn("HUB", s["anchors_differing"])
        self.assertGreater(s["worst_relative_difference"], 1e-6)

    def test_an_engine_time_limit_is_recorded_for_that_anchor_only(self):
        out = self._run(_Fn(broken="HUB"))
        row = next(r for r in out["anchors"] if r["record_id"] == "HUB")
        self.assertTrue(row["engine_time_limit"] and "comparison" not in row)
        self.assertIn("HUB", out["summary"]["anchors_with_error"])
        self.assertTrue(any("comparison" in r for r in out["anchors"] if r["record_id"] != "HUB"))

    def test_low_free_memory_skips_every_anchor_and_says_so(self):
        out = self._run(_Fn(free=0.1))
        self.assertEqual(out["summary"]["anchors_compared"], 0)
        self.assertTrue(all("skipped" in r for r in out["anchors"]))

    def test_the_check_names_record_ids_and_numbers_only(self):
        import json
        text = json.dumps(self._run(_Fn()))
        for banned in ("title", "intent", "description", "embedding"):
            self.assertNotIn(banned, text)

    def test_the_score_comparison(self):
        same = ops.walk_compare_scores({"A": 1.0, "B": 0.5}, {"A": 1.0 + 1e-12, "B": 0.5})
        self.assertTrue(same["equal"] and same["top_scores_equal"])
        diff = ops.walk_compare_scores({"A": 1.0, "B": 0.5}, {"A": 1.0, "B": 0.51, "C": 0.1})
        self.assertFalse(diff["equal"])
        self.assertEqual((diff["only_in_fixed"], diff["differing"]), (["C"], ["B"]))

    def test_the_anchor_choice_is_the_best_connected_then_a_fixed_sample(self):
        degrees = {f"R{i:03d}": i for i in range(1, 60)}
        picks = ops.walk_check_anchors(degrees)
        self.assertEqual([p["rid"] for p in picks[:3]], ["R059", "R058", "R057"])
        self.assertEqual(len(picks), ops.WALK_CHECK_BEST_CONNECTED + ops.WALK_CHECK_SAMPLE)
        self.assertEqual(picks, ops.walk_check_anchors(dict(degrees)))      # the same ones on every run


if __name__ == "__main__":
    unittest.main()
