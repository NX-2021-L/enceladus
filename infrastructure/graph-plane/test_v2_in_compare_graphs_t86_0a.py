"""ENC-TSK-T86-0A to 0D: compare-graphs also proves V2 on a rehearsal key, from the same export, as its own evidence document.
Against fakes only (no AWS, no engine). The fake engine answers from its own copy of the graph, written independently of the reference code."""
import gzip
import inspect
import json
import math
import random
import unittest
from unittest import mock

import graph_plane_ops as ops

DIM = 32


def _gz(rows):
    return gzip.compress("\n".join(json.dumps(r) for r in rows).encode())


def _vec(seed):
    r = random.Random(seed)
    return [r.uniform(-1, 1) for _ in range(DIM)]


def build_graph(anchors, extra_tasks=30):
    """Tasks T0.. with vectors, a CHILD_OF chain, RELATES_TO links, one Project hub every task belongs to."""
    ids = list(anchors) + [f"X-{i}" for i in range(extra_tasks)]
    nodes = [{"eid": "p", "labels": ["Project"], "properties": {"project_id": "enceladus"}}]
    for i, rid in enumerate(ids):
        nodes.append({"eid": rid, "labels": ["Task"], "properties": {"record_id": rid, "project_id": "enceladus", "title": f"task {rid} alpha{i % 5}",
                                                                     "updated_at": "2026-12-20T00:00:00Z", "embedding": _vec(i)}})
    rels = []
    n = 0

    def rel(t, a, b):
        nonlocal n
        n += 1
        rels.append({"eid": f"r{n}", "type": t, "start_eid": a, "end_eid": b, "properties": {}})

    for i in range(1, len(ids)):
        rel("RELATES_TO", ids[i - 1], ids[i])          # a chain: distances 1, 2, 3 exist from any anchor
        rel("BELONGS_TO", ids[i], "p")
        if i % 3 != 2:
            rel("CHILD_OF", ids[i], ids[i - 1])
    return nodes, rels, ids


class FakeEngine:
    """Answers the V2 statements from its own copy of the graph; ``bend`` lets a test make it answer wrongly."""
    graph = "rehearsal-20261225"

    def __init__(self, nodes, rels, bend=None):
        self.nodes = {n["eid"]: n for n in nodes}
        self.rels = rels
        self.bend = bend or {}
        self.edge_list_calls = 0
        self.fail_neo4j_form = False

    def _key(self, eid):
        p = self.nodes[eid]["properties"]
        return p.get("record_id") or p.get("project_id")

    def _adj(self, types):
        adj = {}
        for r in self.rels:
            if r["type"] in types:
                adj.setdefault(r["start_eid"], set()).add(r["end_eid"])
                adj.setdefault(r["end_eid"], set()).add(r["start_eid"])
        return adj

    def query(self, cypher, params=None):
        params = params or {}
        if "db.idx.vector.queryNodes" in cypher:
            a = params["rid"]
            v = self.nodes[a]["properties"]["embedding"]
            sc = []
            for k, n in self.nodes.items():
                w = n["properties"].get("embedding")
                if w:
                    dot = sum(x * y for x, y in zip(v, w))
                    sc.append((1 - dot / (math.sqrt(sum(x * x for x in v)) * math.sqrt(sum(x * x for x in w))), k))
            sc.sort()
            rows = [{"id": k, "score": s} for s, k in sc[:11]]
            return self.bend.get("vector", lambda r: r)(rows)
        if cypher == ops.EDGE_LIST_CYPHER:
            self.edge_list_calls += 1
            rows = [{"i": i} for i in range(len(self.rels))]
            return rows[params["skip"]:params["skip"] + params["n"]]
        if "shortestPath" in cypher:
            types = {t.strip("`") for t in cypher.split("[:")[1].split("*")[0].split("|")}
            if self.fail_neo4j_form and cypher.startswith("MATCH (a {record_id: $a}), (b {record_id: $b}), p ="):
                raise RuntimeError("Unknown function 'shortestPath' in this position")
            adj = self._adj(types)
            dist, frontier = {params["a"]: 0}, [params["a"]]
            for d in range(1, 4):
                nxt = []
                for u in frontier:
                    for v in sorted(adj.get(u, ())):
                        if v not in dist:
                            dist[v] = d
                            nxt.append(v)
                frontier = nxt
            h = dist.get(params["b"])
            h = self.bend.get("hops", lambda a, b, x: x)(params["a"], params["b"], h)
            return [{"hops": h}] if h is not None else []
        raise AssertionError("unexpected statement: " + cypher[:80])


ANCHORS = ops.V2_ANCHORS


class V2Tests(unittest.TestCase):
    def setUp(self):
        self.nodes, self.rels, self.ids = build_graph(ANCHORS)
        self.model = ops._export_model(_gz(self.nodes), _gz(self.rels))

    def export(self):
        return {"run_prefix": "p/", "integrity": "ok"}, _gz(self.nodes), _gz(self.rels)

    def test_there_are_forty_anchors_and_the_live_key_is_refused(self):
        self.assertEqual(len(ANCHORS), 40)
        self.assertTrue(ops.is_live_key("enceladus"))
        self.assertFalse(ops.is_live_key("rehearsal-20261225"))
        fn = FakeEngine(self.nodes, self.rels)
        fn.graph = "enceladus"
        with self.assertRaises(ops.EmptyRefused):
            ops.prove_v2(fn, self.export(), "r", None, index_labels=["Task"])

    def test_vector_top10_passes_when_exact_and_fails_below_threshold(self):
        ok = ops.vector_top_check(FakeEngine(self.nodes, self.rels), self.model, list(ANCHORS), ["Task"])
        self.assertTrue(ok["passed"], ok)
        self.assertEqual(ok["anchors_scored"], 40)
        self.assertGreaterEqual(ok["mean_overlap"], 0.9)
        # the engine returns the wrong half: overlap drops under 0.9, a failure, the threshold untouched
        bad = ops.vector_top_check(FakeEngine(self.nodes, self.rels, bend={"vector": lambda rows: rows[:1] + rows[6:]}), self.model, list(ANCHORS), ["Task"])
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["threshold_mean_overlap"], 0.9)

    def test_an_anchor_missing_from_the_export_is_counted_and_fails(self):
        nodes = [n for n in self.nodes if n["eid"] != ANCHORS[0]]
        model = ops._export_model(_gz(nodes), _gz(self.rels))
        out = ops.vector_top_check(FakeEngine(self.nodes, self.rels), model, list(ANCHORS), ["Task"])
        self.assertEqual(out["not_scored"][0]["anchor"], ANCHORS[0])
        self.assertFalse(out["passed"])

    def test_shortest_paths_both_forms_all_lengths_with_timings(self):
        fn = FakeEngine(self.nodes, self.rels)
        out = ops.shortest_paths_check(fn, self.model, list(ANCHORS))
        self.assertTrue(out["passed"], out)
        self.assertNotIn("BELONGS_TO", out["edge_types"])                    # the Project hub is left out
        for form in ("neo4j_form", "with_bound_form"):
            self.assertEqual(out["forms"][form]["different"], 0)
            self.assertEqual(set(out["forms"][form]["timing_by_length"]), {"1", "2", "3"})
            self.assertEqual(out["forms"][form]["timing_by_length"]["2"]["calls"], 10)

    def test_a_wrong_hop_count_in_either_form_fails(self):
        fn = FakeEngine(self.nodes, self.rels, bend={"hops": lambda a, b, h: (h + 1) if h == 3 else h})
        out = ops.shortest_paths_check(fn, self.model, list(ANCHORS))
        self.assertFalse(out["passed"])
        self.assertTrue(out["wrong_answers"])

    def test_the_neo4j_form_may_be_refused_and_is_counted_not_hidden(self):
        fn = FakeEngine(self.nodes, self.rels)
        fn.fail_neo4j_form = True
        out = ops.shortest_paths_check(fn, self.model, list(ANCHORS))
        self.assertTrue(out["passed"])
        self.assertEqual(out["neo4j_form_note"], "refused by the engine")
        self.assertEqual(out["forms"]["neo4j_form"]["rejected"], 30)
        self.assertIn("Unknown function", out["forms"]["neo4j_form"]["first_error"])

    def test_both_forms_flag_is_derived_from_the_counts(self):
        out = ops.shortest_paths_check(FakeEngine(self.nodes, self.rels), self.model, list(ANCHORS))
        self.assertTrue(out["both_forms_ran_on_the_engine"])
        # the engine answers nothing at all for a form: counts do not add up to the pairs, the flag is false
        fn = FakeEngine(self.nodes, self.rels)
        real = fn.query

        def q(cypher, params=None):
            if cypher.startswith("MATCH (a {record_id: $a}), (b {record_id: $b}), p ="):
                return []
            return real(cypher, params)

        fn.query = q
        out2 = ops.shortest_paths_check(fn, self.model, list(ANCHORS))
        self.assertEqual(out2["forms"]["neo4j_form"]["different"], 30)
        self.assertFalse(out2["passed"])

    def test_production_still_sends_the_with_bound_form_to_falkordb(self):
        """Reads graph_query_api's source: the path search and the pathway walk send the shortestPath bound in a WITH clause to every engine but neo4j."""
        import os
        import re
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "backend", "lambda", "graph_query_api", "lambda_function.py")
        src = open(path, encoding="utf-8").read()
        p = src[src.index("def _query_path("):]
        p = p[:p.index("paths = []")]
        neo, other = p.split("    else:", 1)
        self.assertIn('== "neo4j"', neo)
        self.assertRegex(neo, r"path = shortestPath\(")                       # the Neo4j branch binds the path in MATCH
        self.assertRegex(other, r"WITH a, b, shortestPath\(")                  # every other engine binds it in WITH
        self.assertNotRegex(other, r"path = shortestPath\(")
        w = src[src.index("    def _walk():"):]
        w = w[:w.index("_pex = concurrent.futures")]
        w_neo, w_other = w.split("# Other engines:", 1)
        self.assertRegex(w_neo, r"MATCH path = shortestPath\(")
        self.assertRegex(w_other, r"WITH anchor, target, ")
        self.assertNotRegex(w_other, r"MATCH path = shortestPath\(")
        self.assertTrue(ops.shortest_paths_check(FakeEngine(self.nodes, self.rels), self.model, list(ANCHORS))["production_sends_to_falkordb"]["with_bound_form"])

    def test_edge_list_equals_the_relationships_of_the_export(self):
        fn = FakeEngine(self.nodes, self.rels)
        out = ops.edge_list_check(fn, self.model, len(self.rels))
        self.assertTrue(out["passed"])
        self.assertEqual(out["edges_in_engine_edge_list"], len(self.rels))
        fn.rels = self.rels[:-1]                                              # one edge missing in the engine
        self.assertFalse(ops.edge_list_check(fn, self.model, len(self.rels))["passed"])

    def test_ranking_does_not_use_the_edge_list(self):
        # (1) by construction: no ranking part names the edge list
        for part in (ops.vector_top_check, ops.keyword_top_check, ops.exact_vector_top, ops.hot_path_set_check):
            self.assertNotIn("edge_list", inspect.getsource(part))
        # (2) by behaviour: with the edge list made to fail, vector and keyword parts give the same answers
        base_v = ops.vector_top_check(FakeEngine(self.nodes, self.rels), self.model, list(ANCHORS), ["Task"])
        with mock.patch.object(ops, "edge_list_count", side_effect=AssertionError("ranking read the edge list")), \
                mock.patch.object(ops, "EDGE_LIST_CYPHER", "UNUSED"):
            again = ops.vector_top_check(FakeEngine(self.nodes, self.rels), self.model, list(ANCHORS), ["Task"])
        self.assertEqual(base_v["per_anchor"], again["per_anchor"])

    def test_the_evidence_carries_the_cap_note_and_the_canon_limit_is_untouched(self):
        with mock.patch.object(ops, "hot_path_set_check", return_value={"passed": False}):
            out = ops.prove_v2(FakeEngine(self.nodes, self.rels), self.export(), "r", None, index_labels=["Task"], scorer_index_factory=mock.MagicMock())
        self.assertIn("R02, R24 and R63", out["cap_note"])
        self.assertIn("ENC-TSK-T85-1C", out["cap_note"])
        self.assertEqual(ops._canon_module().LIMIT_ALL, 10000)

    def test_no_new_workflow_input_and_no_new_command(self):
        import re
        src = inspect.getsource(ops.main)
        self.assertIn("is_live_key(a.graph)", src)
        self.assertEqual(ops.EVIDENCE_COMMANDS.count("compare-graphs"), 1)
        self.assertNotIn("compare-graphs-v2", ops.EVIDENCE_COMMANDS)

    def _run_main(self, graph, v2_passed):
        emitted = []
        fake = mock.MagicMock()
        argv = ["compare-graphs", "--plane", "gamma", "--graph", graph, "--evidence-sink", "function"]
        with mock.patch.object(ops, "GraphFunction", return_value=fake), \
                mock.patch.object(ops, "compare_graphs", return_value={"command": "compare-graphs", "passed": True}), \
                mock.patch.object(ops, "read_export", return_value=({}, b"", b"")), \
                mock.patch.object(ops, "find_keyword_reference", return_value=(None, {"found": None})), \
                mock.patch.object(ops, "_neo4j_digest", side_effect=RuntimeError("no digest")), \
                mock.patch.object(ops, "prove_v2", return_value={"command": "compare-graphs", "part": "v2", "passed": v2_passed}), \
                mock.patch.object(ops, "emit", side_effect=lambda cmd, rid, ev, *a, **k: emitted.append((cmd, rid, ev.get("part")))), \
                mock.patch.dict("sys.modules", {"boto3": mock.MagicMock()}):
            code = ops.main(argv)
        return code, emitted

    def test_main_emits_v2_as_its_own_document_on_a_rehearsal_key_only(self):
        code, emitted = self._run_main("rehearsal-20261225", True)
        self.assertEqual(code, 0)
        self.assertEqual([e[2] for e in emitted], [None, "v2"])
        self.assertEqual({e[0] for e in emitted}, {"compare-graphs"})
        self.assertRegex(emitted[1][1], r"^[0-9a-f]{32}$")                      # the function's evidence op takes exactly this form
        code, emitted = self._run_main("rehearsal-20261225", False)
        self.assertEqual(code, 1)                                   # a failed V2 is a failure of the run
        code, emitted = self._run_main("enceladus", False)          # the live key: V2 is not run, one document
        self.assertEqual((code, len(emitted)), (0, 1))


if __name__ == "__main__":
    unittest.main()
