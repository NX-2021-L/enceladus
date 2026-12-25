"""ENC-TSK-T87-0U: the exact pair set of the dedup signal against the reader's pairs and the export's, with a planted miss, a planted tie and a planted edge
score (fake function, no AWS, no engine)."""
import json
import math
import unittest

import graph_plane_ops as ops

THR, K = 0.95, 4


def vec(angle, extra=0.0):
    return [math.cos(angle), math.sin(angle), extra, 0.0]


def score(a, b):
    ua, ub = ops._unit_vector(a), ops._unit_vector(b)
    return (1.0 + sum(x * y for x, y in zip(ua, ub))) / 2.0


def node(eid, rid, v, pid="p", sup=None):
    return (eid, rid, pid, sup, ops._unit_vector(v))


def norm(a, b):
    a, b = a.strip().upper(), b.strip().upper()
    return (a, b) if a <= b else (b, a)


# angle for score s against angle 0: (1 + cos a) / 2 = s  ->  a = acos(2 s - 1)
def angle_for(s):
    return math.acos(2.0 * s - 1.0)


def planted():
    """Hub H at angle 0. A, B, M neighbours inside the threshold; E at score 0.95 + 5e-7 (an edge score); X another project and S a superseded node, both nearer
    than A (they take places of the cut); F1, F2 far."""
    return [
        node(1, "H", vec(0.0)),
        node(2, "A", vec(angle_for(0.999))),
        node(3, "B", vec(angle_for(0.998))),
        node(6, "M", vec(angle_for(0.99))),
        node(7, "E", vec(angle_for(0.95 + 5e-7))),
        node(8, "X", vec(angle_for(0.9995)), pid="other"),
        node(9, "S", vec(angle_for(0.9993)), sup="H"),
        node(10, "F1", vec(2.0)), node(11, "F2", vec(2.5)),
    ]


def tie_group():
    """Q with two neighbours T1 and T2 at EQUAL scores (opposite sides): with k = 2 the second place of Q's list is T1 or T2, arbitrarily."""
    a = angle_for(0.97)
    return [node(21, "Q", vec(3.0)), node(22, "T1", vec(3.0 + a)), node(23, "T2", vec(3.0 - a))]


class Dedup:
    DEFAULT_VECTOR_TOP_K = K
    DEFAULT_COSINE_THRESHOLD = THR
    DEFAULT_LABEL_VECTOR_INDEXES = {"Task": "x"}
    normalize_pair = staticmethod(norm)


class Exact(unittest.TestCase):
    def test_the_exact_set_cuts_at_k_over_all_nodes_before_the_filters(self):
        ex = ops.exact_pair_set(planted(), "p", 4, THR, norm)
        # H's nearest 4 over ALL nodes: H itself, X (other project), S (superseded), A: the filters leave only A
        self.assertIn(("A", "H"), ex["pairs"])
        self.assertNotIn(("B", "H"), ex["pairs"])
        self.assertNotIn(("H", "X"), ex["pairs"])

    def test_equal_scores_that_straddle_the_cut_make_the_pair_a_boundary_pair_and_other_pairs_not(self):
        ex = ops.exact_pair_set(tie_group(), "p", 2, THR, norm)
        self.assertEqual(len(ex["pairs"]), 2)                         # Q-T1 (from T1's list) and Q-T2: each is in the other's list too
        # Q's list holds T1 or T2 on a straddled cut; but T1's and T2's own lists hold Q without a tie: not a boundary pair
        self.assertFalse(any(v["boundary"] for v in ex["pairs"].values()))
        self.assertEqual(ex["kth"]["Q"], score(vec(3.0), vec(3.0 + angle_for(0.97))))
        ex3 = ops.exact_pair_set(planted(), "p", 4, THR, norm)
        self.assertIsNone(ex3["kth"]["H"])                            # no tie at H's cut


class Difference(unittest.TestCase):
    def setUp(self):
        self.nodes = planted()
        self.ex = ops.exact_pair_set(self.nodes, "p", 8, THR, norm)

    def reader_from(self, ex, drop=(), add=None):
        r = {k: v["score"] for k, v in ex["pairs"].items() if k not in drop}
        r.update(add or {})
        return r

    def test_a_perfect_reader_has_nothing_missing_and_nothing_extra(self):
        d = ops.classify_pair_difference(self.ex, self.reader_from(self.ex), THR)
        self.assertEqual((d["missing"], d["extra"], d["common"], d["exact_pairs"]), (0, 0, d["exact_pairs"], d["reader_pairs"]))
        self.assertEqual((d["missing_beyond"], d["extra_beyond"]), (0, 0))

    def test_a_planted_miss_is_beyond_ties_and_edge_and_is_named(self):
        self.assertIn(("H", "M"), self.ex["pairs"])
        self.assertFalse(self.ex["pairs"][("H", "M")]["boundary"])
        d = ops.classify_pair_difference(self.ex, self.reader_from(self.ex, drop=[("H", "M")]), THR)
        self.assertEqual((d["missing"], d["missing_beyond"], d["missing_ties"], d["missing_edge"]), (1, 1, 0, 0))
        self.assertEqual(d["missing_beyond_examples"][0]["pair"], ["H", "M"])

    def test_a_planted_tie_is_counted_as_a_tie_and_not_as_a_real_miss(self):
        # an asymmetric tie: R has T1 and T2 at equal score but T1 and T2 each have a nearer node of their own, so (R, T2) exists in R's list only
        a = angle_for(0.97)
        nodes = [node(31, "R", vec(3.0)), node(32, "T1", vec(3.0 + a)), node(33, "T2", vec(3.0 - a)),
                 node(34, "U1", vec(3.0 + a + angle_for(0.999))), node(35, "U2", vec(3.0 - a - angle_for(0.999)))]
        ex = ops.exact_pair_set(nodes, "p", 2, THR, norm)
        tied = [key for key, v in ex["pairs"].items() if v["boundary"]]
        self.assertTrue(tied)                                          # the pair (R, T1) or (R, T2) is in R's list on a straddled cut only
        reader = {k: v["score"] for k, v in ex["pairs"].items() if k not in tied}
        # the reader's list for R holds the other tied node instead
        other = ("R", "T2") if tied[0] == ("R", "T1") else ("R", "T1")
        reader[other] = 0.97
        d = ops.classify_pair_difference(ex, reader, THR)
        self.assertEqual((d["missing"], d["missing_ties"], d["missing_beyond"]), (1, 1, 0))
        self.assertEqual((d["extra"], d["extra_ties"], d["extra_beyond"]), (1, 1, 0))

    def test_a_planted_edge_score_is_an_edge_and_not_beyond(self):
        ex = ops.exact_pair_set(self.nodes, "p", 10, THR, norm)
        self.assertIn(("E", "H"), ex["pairs"])
        self.assertFalse(ex["pairs"][("E", "H")]["boundary"])
        self.assertAlmostEqual(ex["pairs"][("E", "H")]["score"], 0.95 + 5e-7, places=9)
        d = ops.classify_pair_difference(ex, self.reader_from(ex, drop=[("E", "H")]), THR)
        self.assertEqual((d["missing"], d["missing_edge"], d["missing_beyond"]), (1, 1, 0))
        d2 = ops.classify_pair_difference(ex, self.reader_from(ex, add={("E", "F1"): 0.96}), THR)       # extra pair below the threshold by its exact score
        self.assertEqual(d2["extra"], 1)

    def test_a_record_with_a_twin_in_the_exact_set_and_none_in_the_readers_is_named(self):
        ex = ops.exact_pair_set(self.nodes, "p", 10, THR, norm)
        gone = [k for k in ex["pairs"] if "M" in k]
        d = ops.classify_pair_difference(ex, self.reader_from(ex, drop=gone), THR)
        self.assertEqual(d["records_with_twin_exact_only"], 1)
        self.assertEqual(d["records_with_twin_exact_only_examples"], ["M"])
        self.assertEqual(d["records_with_twin_reader_only"], 0)

    def test_at_most_20_examples_of_the_beyond_kind_are_listed(self):
        nodes = [node(1, "H", vec(0.0))] + [node(10 + i, "N%02d" % i, vec(angle_for(0.999 - i * 1e-4))) for i in range(30)]
        ex = ops.exact_pair_set(nodes, "p", 40, THR, norm)
        d = ops.classify_pair_difference(ex, {}, THR)
        self.assertGreater(d["missing_beyond"], 20)
        self.assertEqual(len(d["missing_beyond_examples"]), 20)


class Evidence(unittest.TestCase):
    def run_ev(self, reader_rows, export=None, **kw):
        nodes = planted()
        units = {n[1]: n[4] for n in nodes if n[2] == "p" and n[3] in (None, "")}
        return ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, units, 1)}, export_nodes=export, reader_rows=lambda lab: reader_rows,
                                     dedup=Dedup, **kw)

    def exact_rows(self):
        ex = ops.exact_pair_set(planted(), "p", K, THR, norm)
        return [{"a": a, "b": b, "score": v["score"]} for (a, b), v in ex["pairs"].items()]

    def test_the_union_and_the_label_rows_for_a_perfect_reader(self):
        ev = self.run_ev(self.exact_rows())
        t = ev["labels"]["Task"]
        self.assertEqual((t["missing"], t["extra"]), (0, 0))
        u = ev["union"]
        self.assertEqual((u["missing"], u["extra"], u["common"]), (0, 0, u["exact_pairs_function_vectors"]))
        self.assertIn("started_at", ev)
        self.assertNotIn("embedding", json.dumps(ev))

    def test_a_missing_pair_in_the_readers_rows_shows_in_the_label_and_the_union(self):
        rows = [r for r in self.exact_rows() if {r["a"], r["b"]} != {"H", "A"}]
        ev = self.run_ev(rows)
        self.assertEqual(ev["labels"]["Task"]["missing_beyond"], 1)
        self.assertEqual(ev["union"]["missing"], 1)
        self.assertEqual(ev["union"]["examples_missing"], [["A", "H"]])

    def test_the_export_exact_set_is_compared_with_the_function_exact_set(self):
        same = {"Task": planted()}
        ev = self.run_ev(self.exact_rows(), export=same)
        self.assertEqual(ev["labels"]["Task"]["export_vs_function_exact"]["only_export"], 0)
        changed = planted()
        changed[3] = node(6, "M", vec(-2.0))                                 # M moved away in the export: its pair only exists on the function side
        ev = self.run_ev(self.exact_rows(), export={"Task": changed})
        self.assertGreaterEqual(ev["labels"]["Task"]["export_vs_function_exact"]["only_function"], 1)
        self.assertEqual(ev["union"]["export_exact_vs_function_exact"]["only_export"], 0)

    def test_the_budget_skips_later_labels_and_says_so_and_a_failure_is_recorded(self):
        class Two(Dedup):
            DEFAULT_LABEL_VECTOR_INDEXES = {"Task": "x", "Issue": "y"}
        t = [0.0]

        def clock():
            t[0] += 1000.0
            return t[0]
        nodes = planted()
        ev = ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, {}, 1), "Issue": (nodes, {}, 1)}, reader_rows=lambda lab: [], dedup=Two, clock=clock, budget_s=1500.0)
        self.assertIn("skipped", ev["labels"]["Issue"])
        ev = ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, {}, 1)}, reader_rows=lambda lab: (_ for _ in ()).throw(RuntimeError("boom")), dedup=Dedup)
        self.assertIn("boom", ev["labels"]["Task"]["error"])

    def test_the_reader_side_runs_the_real_vector_neighbors_over_the_given_engine(self):
        graph_repo = ops._seam_modules()[0]
        seen = []

        class Engine(graph_repo.FunctionEngine):
            def __init__(self):
                super().__init__("fn", "g", client=object())

            def result_cap(self):
                return 10000

            def module_version(self):
                return 60003

            def query(self, cypher, params=None, read_only=False):
                seen.append((cypher, dict(params or {})))
                if "RETURN n.record_id AS rid" in cypher:
                    return [{"rid": "H"}] if params["after"] == "" else []
                return [{"a": "H", "b": "A", "score": 0.99, "a_ts": None, "b_ts": None}]
        rows = ops.reader_pair_rows(None, "Task", "p", 25, 0.95, engine_factory=lambda fn: Engine())
        self.assertEqual([(r["a"], r["b"]) for r in rows], [("H", "A")])
        pair = [p for c, p in seen if "fetch" in p][0]
        self.assertEqual((pair["k"], pair["fetch"], pair["thr"]), (25, 145, 0.95))
        self.assertIn("[0..$k]", [c for c, p in seen if "fetch" in p][0])

    def test_the_plane_client_gives_the_function_engine_the_planes_invoke(self):
        graph_repo = ops._seam_modules()[0]
        calls = []

        def invoke(payload):
            calls.append(payload)
            return {"module_version": 60003, "config": {"RESULTSET_SIZE": 10000}}
        fn = ops.GraphFunction("gamma", "g", invoke=invoke)
        eng = graph_repo.FunctionEngine(fn.name, fn.graph, client=ops._PlaneLambdaClient(fn))
        self.assertEqual(eng.module_version(), 60003)
        self.assertEqual(calls[0]["op"], "health")

    def test_the_dedup_labels_k_and_threshold_come_from_the_dedup_module(self):
        dd = ops._dedup_module()
        self.assertEqual((dd.DEFAULT_VECTOR_TOP_K, dd.DEFAULT_COSINE_THRESHOLD), (25, 0.95))
        self.assertEqual(list(dd.DEFAULT_LABEL_VECTOR_INDEXES), ["Task", "Issue", "Feature", "Plan", "Lesson", "Document"])
        self.assertEqual(dd.normalize_pair(" b ", "a"), ("A", "B"))

    def test_it_is_part_of_the_read_compare_command_with_its_own_error_and_the_task_vectors_are_read_once(self):
        src = open(ops.__file__).read()
        self.assertIn('evidence["pair_set_exact"] = pair_set_evidence(', src)
        self.assertIn('evidence["pair_set_exact"] = {"error"', src)
        self.assertIn('nodes_read=read_cache["Task"]', src)


class LiveMeansNull(unittest.TestCase):
    """Every statement of the reader says superseded_by IS NULL: an empty string is NOT live (the exact set must leave such a node out as the statements do)."""

    def nodes(self):
        base = planted()
        base.append(node(40, "EMPTY", vec(angle_for(0.9992)), sup=""))      # nearest to H after X and S, carries superseded_by ""
        return base

    def test_a_node_with_an_empty_string_is_not_live_in_the_exact_set_neither_as_a_query_nor_as_a_result(self):
        ex = ops.exact_pair_set(self.nodes(), "p", 6, THR, norm)
        self.assertFalse([k for k in ex["pairs"] if "EMPTY" in k])
        self.assertNotIn("EMPTY", ex["live"])
        self.assertNotIn("EMPTY", ex["kth"])

    def test_it_takes_a_place_of_the_cut_as_any_node_does(self):
        with_empty = ops.exact_pair_set(self.nodes(), "p", 4, THR, norm)
        without = ops.exact_pair_set(planted(), "p", 4, THR, norm)
        # H's nearest 4 over all nodes: H, X, S, A without the extra node; with it EMPTY takes the place of A (a node that is not live still takes a place)
        self.assertIn(("A", "H"), without["pairs"])
        self.assertNotIn(("A", "H"), with_empty["pairs"])

    def test_read_label_nodes_and_the_reference_use_is_null_only(self):
        rows = [{"eid": 1, "rid": "H", "pid": "p", "sup": None, "emb": [1.0, 0.0, 0.0, 0.0]},
                {"eid": 2, "rid": "EMPTY", "pid": "p", "sup": "", "emb": [1.0, 0.1, 0.0, 0.0]}]

        class Fn:
            def query(self, cypher, params=None, **kw):
                return rows if params["after"] == 0 else []
        allnodes, units, pages = ops.read_label_nodes(Fn(), "Task", "p")
        self.assertEqual(sorted(units), ["H"])
        self.assertEqual(len(allnodes), 2)
        near = ops.reference_cut_first(allnodes, allnodes[0][4], 2, "p", None)
        self.assertEqual([r for r, _ in near], ["H"])                      # EMPTY takes the second place and is not returned

    def test_the_evidence_counts_the_empty_strings_on_both_sides_and_null_or_missing_is_none(self):
        nodes = self.nodes()
        units = {n[1]: n[4] for n in nodes if n[2] == "p" and n[3] is None}
        export = {"Task": nodes + [node(41, "EMPTY2", vec(1.0), sup="")]}
        ev = ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, units, 1)}, export_nodes=export, reader_rows=lambda lab: [], dedup=Dedup)
        t = ev["labels"]["Task"]
        self.assertEqual((t["empty_superseded_by_function"], t["empty_superseded_by_export"]), (1, 2))

    def test_the_export_reader_turns_null_and_a_missing_key_into_none_and_keeps_the_empty_string(self):
        from unittest import mock
        rows = [{"id": "1", "labels": ["Task"], "props": {"record_id": "A", "project_id": "p", "embedding": [0.1] * 40, "superseded_by": None}},
                {"id": "2", "labels": ["Task"], "props": {"record_id": "B", "project_id": "p", "embedding": [0.1] * 40}},
                {"id": "3", "labels": ["Task"], "props": {"record_id": "C", "project_id": "p", "embedding": [0.1] * 40, "superseded_by": ""}}]
        with mock.patch.object(ops, "read_export", return_value=({}, b"", b"")), mock.patch.object(ops, "_read_ndjson_gz", return_value=rows), \
                mock.patch.object(ops, "_node_fields", side_effect=lambda r: (r["id"], r["labels"], r["props"])):
            out = ops.export_label_nodes(object(), "b", "p/", ["Task"])
        self.assertEqual([(n[1], n[3]) for n in out["Task"]], [("A", None), ("B", None), ("C", "")])


class UnionIsWhole(unittest.TestCase):
    def test_complete_only_when_every_label_was_computed(self):
        class Two(Dedup):
            DEFAULT_LABEL_VECTOR_INDEXES = {"Task": "x", "Issue": "y"}
        nodes = planted()
        units = {n[1]: n[4] for n in nodes if n[2] == "p" and n[3] is None}
        ok = ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, units, 1), "Issue": (nodes, units, 1)}, reader_rows=lambda lab: [], dedup=Two)
        self.assertEqual((ok["union"]["complete"], ok["union"]["labels_missing"]), (True, []))

        def reader(lab):
            if lab == "Issue":
                raise RuntimeError("boom")
            return []
        bad = ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, units, 1), "Issue": (nodes, units, 1)}, reader_rows=reader, dedup=Two)
        self.assertEqual((bad["union"]["complete"], bad["union"]["labels_missing"]), (False, ["Issue"]))
        t = [0.0]

        def clock():
            t[0] += 1000.0
            return t[0]
        skipped = ops.pair_set_evidence(None, "p", fn_nodes={"Task": (nodes, units, 1), "Issue": (nodes, units, 1)}, reader_rows=lambda lab: [], dedup=Two,
                                        clock=clock, budget_s=1500.0)
        self.assertFalse(skipped["union"]["complete"])
        self.assertEqual(skipped["union"]["labels_missing"], ["Issue"])


if __name__ == "__main__":
    unittest.main()
