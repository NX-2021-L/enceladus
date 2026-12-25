"""ENC-TSK-T87-0S: the largest real answer of the reader's chunked node read, against a fake function (no AWS, no engine)."""
import json
import unittest
from unittest import mock

import graph_plane_ops as ops


def _node(rid, text="", emb=True, labels=("Task",)):
    props = {"record_id": rid, "project_id": "enceladus", "title": "t" + text}
    if emb:
        props["embedding"] = [0.5] * 256
    return {"properties": props, "labels": list(labels)}


class FakeFn:
    """Nodes 1..N with edges: node 1 is the hub (connected to all), node 2 carries a long text, node 6 sits at the median degree."""

    def __init__(self, n=450, big=None):
        self.nodes = {i: _node("T%03d" % i, "x" * (5000 if i == 2 else 10)) for i in range(1, n + 1)}
        self.deg = {i: 1 for i in self.nodes}
        self.deg[1] = n - 1
        self.deg[3] = 5
        self.calls, self.max_rows, self.fail_on = [], 0, None

    def query(self, cypher, params=None, **kw):
        params = dict(params or {})
        self.calls.append((cypher, params))
        if self.fail_on and self.fail_on in cypher:
            raise RuntimeError("engine said no")
        if cypher == ops.LARGEST_DEGREE_READ:
            rows = [{"nid": i, "rid": n["properties"]["record_id"], "deg": self.deg[i]} for i, n in self.nodes.items()]
        elif cypher == ops.LARGEST_NODE_PAGE:
            rows = [{"nid": i, "n": n} for i, n in sorted(self.nodes.items()) if i >= params["after"]][: params["page"]]
        elif cypher == ops.LARGEST_EDGE_TYPES:
            rows = [{"t": "RELATES_TO", "c": 9}, {"t": "CHILD_OF", "c": 1}]
        elif "RETURN DISTINCT id(n) AS nid LIMIT $limit" in cypher:
            rows = [{"nid": i} for i in list(self.nodes)[: params["limit"]]]
        elif "id(n) IN $ids" in cypher:
            assert len(params["ids"]) <= ops.LARGEST_NODE_FETCH_CHUNK
            rows = [{"nid": i, "n": self.nodes[i]} for i in params["ids"]]
        else:
            raise AssertionError(cypher)
        self.max_rows = max(self.max_rows, len(rows))
        return rows


class LargestAnswer(unittest.TestCase):
    def test_the_three_nodes_are_the_best_connected_the_most_property_bytes_and_the_median_degree(self):
        pick = ops.largest_answer_pick(FakeFn(), "enceladus")["picks"]
        by = {p["why"]: p for p in pick}
        self.assertEqual(by["best_connected"]["rid"], "T001")
        self.assertEqual(by["most_property_bytes"]["rid"], "T002")
        self.assertGreater(by["most_property_bytes"]["node_bytes"], 5000)
        self.assertEqual(by["median_degree"]["degree"], 1)

    def test_the_answer_is_read_in_chunks_of_the_readers_size_and_counts_bytes_without_the_vector(self):
        fn = FakeFn()
        ev = ops.largest_answer_evidence(fn)
        r = next(x for x in ev["reads"] if x["why"] == "best_connected" and x["depth"] == 2)
        self.assertEqual((r["ids"], r["chunks"], r["nodes_read"], r["truncated_by"], r["edge_type"]), (450, 3, 450, "none", "RELATES_TO"))
        self.assertLess(r["answer_bytes"], 450 * 300 + 5100)                                  # a vector would be 256 numbers a node
        self.assertGreater(r["largest_reply_bytes"], 200 * 1000)                              # the reply carries it
        fetch = [c for c in fn.calls if "id(n) IN $ids" in c[0]]
        self.assertTrue(all(len(c[1]["ids"]) <= 200 for c in fetch))
        self.assertEqual({d["depth"] for d in ev["reads"]}, {2, 5})

    def test_a_walk_at_the_limit_is_reported_and_the_size_budget_cuts_the_answer(self):
        fn = FakeFn()
        with mock.patch.object(ops, "LARGEST_ANSWER_MAX_BYTES", 20_000):
            ev = ops.largest_answer_evidence(fn)
        r = next(x for x in ev["reads"] if x["why"] == "best_connected")
        self.assertEqual(r["truncated_by"], "size")
        self.assertLess(r["nodes_read"], 450)
        self.assertLessEqual(r["answer_bytes"], 20_000)

    def test_the_time_budget_stops_the_reading_after_the_first_chunk(self):
        t = [0.0]

        def clock():
            t[0] += 3.0                                                                         # every look at the clock costs 3 s
            return t[0]
        r = ops.largest_answer_read(FakeFn(), "enceladus", 1, "T001", ops._falkordb_forms(), 2, "RELATES_TO", 9999, clock=clock)
        self.assertEqual(r["truncated_by"], "time")
        self.assertGreaterEqual(r["chunks"], 1)
        self.assertLess(r["chunks"], 3)

    def test_the_limit_is_one_below_the_engines_cap(self):
        fn = FakeFn()
        ops.largest_answer_evidence(fn)
        walk = [c for c in fn.calls if "RETURN DISTINCT id(n) AS nid LIMIT $limit" in c[0]]
        self.assertEqual({c[1]["limit"] for c in walk}, {9999})
        self.assertIn("-[:RELATES_TO*1..5]-(related)", walk[-1][0])

    def test_a_failed_read_is_recorded_and_the_others_still_run(self):
        fn = FakeFn()
        orig = fn.query
        n = [0]

        def flaky(cypher, params=None, **kw):
            if "RETURN DISTINCT id(n) AS nid LIMIT $limit" in cypher:
                n[0] += 1
                if n[0] == 1:
                    raise RuntimeError("timeout 10 s")
            return orig(cypher, params, **kw)
        fn.query = flaky
        ev = ops.largest_answer_evidence(fn)
        self.assertIn("error", ev["reads"][0])
        self.assertIn("ids", ev["reads"][1])

    def test_no_node_text_and_no_vector_is_in_the_evidence_and_every_reply_stays_small(self):
        fn = FakeFn()
        ev = ops.largest_answer_evidence(fn)
        dump = json.dumps(ev)
        self.assertNotIn("embedding", dump)
        self.assertNotIn("xxxxxxxx", dump)
        self.assertNotIn("0.5, 0.5", dump)
        self.assertLessEqual(fn.max_rows, 450)
        self.assertFalse(any(w in c[0] for c in fn.calls for w in ("CREATE", "SET ", "DELETE", "MERGE")))

    def test_it_is_part_of_the_read_compare_command_and_never_decides_passed(self):
        src = open(ops.__file__).read()
        self.assertIn('evidence["largest_answer_read"] = largest_answer_evidence(', src)
        self.assertIn('evidence["largest_answer_read"] = {"error"', src)

    def test_the_size_limited_part_is_skipped_and_said_after_the_total_time(self):
        t = [0.0]

        def clock():
            t[0] += 400.0
            return t[0]
        ev = ops.largest_answer_evidence(FakeFn(), clock=clock)
        self.assertTrue(any("skipped" in r for r in ev["reads"]))


if __name__ == "__main__":
    unittest.main()
