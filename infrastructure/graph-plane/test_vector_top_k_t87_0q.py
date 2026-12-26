"""ENC-TSK-T87-0Q: the exact top-k from stored vectors against the index lists, against a fake function (no AWS, no engine)."""
import json
import random
import unittest
from unittest import mock

import graph_plane_ops as ops

K, FETCH, THR = 5, 15, 0.95


def _vectors():
    """12 near-identical vectors (cluster A: every list is full at k=5), 4 in cluster B (3 neighbours each: partial), 10 singles (none)."""
    rnd = random.Random(7)
    vecs = {}
    base_a = [1.0, 0.2, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    base_b = [0.0, 0.0, 1.0, 0.3, 0.0, 0.0, 0.0, 0.0]
    for i in range(12):
        vecs["A%02d" % i] = [x + rnd.uniform(-0.05, 0.05) for x in base_a]
    for i in range(4):
        vecs["B%02d" % i] = [x + rnd.uniform(-0.05, 0.05) for x in base_b]
    for i in range(10):
        v = [0.0] * 8
        v[(i % 4) + 4] = 1.0
        v[i % 8] += 0.5 * i
        vecs["S%02d" % i] = v
    return vecs


def _nodes(extra=True):
    """rid -> (project, superseded_by, vector). With ``extra``: an other-project node and a superseded node placed exactly on the cluster A base, so
    they sit INSIDE the first k of every A node (nearer than most A nodes are)."""
    out = {r: ("enceladus", None, v) for r, v in _vectors().items()}
    if extra:
        out["XA"] = ("other", None, [1.0, 0.2, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
        out["SA"] = ("enceladus", "A00", [1.0, 0.2, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
    return out


class FakeFn:
    """Answers the statements of the check as the engine would: the index returns the nearest `fetch` results of ALL nodes (the node itself included);
    the reader's statements cut at k FIRST and filter after; the raw statement filters after the index call. ``drop`` = {(kind, rid)}: that list loses its
    nearest entry; ``swap`` = {(kind, rid)}: that list loses its last entry and gets the next one in the engine's order (an equal score is a tie)."""

    def __init__(self, nodes, drop=(), swap=()):
        self.nodes, self.calls, self.max_rows, self.drop, self.swap = nodes, [], 0, set(drop), set(swap)
        self.eids = {r: i + 1 for i, r in enumerate(sorted(nodes))}
        self.units = {r: ops._unit_vector(v[2]) for r, v in nodes.items()}

    def _order(self, q):
        return sorted(((r, (1.0 + sum(a * b for a, b in zip(q, u))) / 2.0) for r, u in self.units.items()), key=lambda t: (-t[1], self.eids[t[0]]))

    def _live(self, r, project="enceladus"):
        return self.nodes[r][0] == project and self.nodes[r][1] is None

    def query(self, cypher, params=None, **kw):
        params = dict(params or {})
        self.calls.append((cypher, params))
        if "RETURN id(n) AS eid, n.record_id AS rid, n.project_id AS pid, n.superseded_by AS sup, n.embedding AS emb" in cypher:
            rows = [{"eid": self.eids[r], "rid": r, "pid": self.nodes[r][0], "sup": self.nodes[r][1], "emb": self.nodes[r][2]}
                    for r in sorted(self.nodes, key=lambda r: self.eids[r]) if self.eids[r] >= params["after"]][: params["page"]]
        elif "RETURN n.record_id AS a, h.b AS b" in cypher:
            allr = self._order(self.units[params["rid"]])
            keep = [(r, sc) for r, sc in allr[: params["k"]] if r != params["rid"] and self._live(r, params["pid"]) and sc >= params["thr"]]
            rows = self._tamper("reader", params["rid"], [{"a": params["rid"], "b": r, "score": sc} for r, sc in keep], allr, params["k"], "b")
        elif "ORDER BY score ASC LIMIT $k" in cypher:
            rid = next(r for r, u in self.units.items() if all(abs(a - b) < 1e-12 for a, b in zip(u, params["vec"])) and self._live(r, params["pid"]))
            allr = self._order(params["vec"])
            keep = [(r, sc) for r, sc in allr[: params["k"]] if self._live(r, params["pid"])]
            rows = self._tamper("vs", rid, [{"rid": r, "dist": 2.0 * (1.0 - sc), "labels": ["Task"]} for r, sc in keep], allr, params["k"], "rid")
        elif "AS b, 1.0 - score / 2.0 AS s" in cypher:
            allr = self._order(self.units[params["rid"]])
            rows = [{"b": r, "s": sc} for r, sc in allr[: params["fetch"]] if r != params["rid"] and self._live(r, "enceladus")]
        elif cypher == "CALL db.indexes()":
            return [{"label": "Task", "properties": ["embedding"], "type": "VECTOR", "options": {"dimension": 8}}, {"label": "Issue", "type": "RANGE"}]
        else:
            raise AssertionError(cypher)
        self.max_rows = max(self.max_rows, len(rows))
        return rows

    def _tamper(self, kind, rid, rows, allr, k, key):
        if (kind, rid) in self.drop and rows:
            return rows[1:]
        if (kind, rid) in self.swap and rows:
            return rows[:-1] + [dict(rows[-1], **{key: "ZZ_TIE"})]
        return rows


def _walk(x):
    if isinstance(x, dict):
        for v in x.values():
            yield from _walk(v)
    elif isinstance(x, (list, tuple)):
        yield x
        for v in x:
            yield from _walk(v)


class ListStats(unittest.TestCase):
    def test_a_swap_between_equal_scores_counts_as_a_tie_and_not_as_a_miss(self):
        exact = [("a", 0.99), ("b", 0.98)]
        other = [("a", 0.99), ("c", 0.98 + 5e-7)]
        st = ops._list_stats(exact, other, None, 10)
        self.assertEqual((st["missing"], st["missing_ties"], st["missing_beyond_ties"]), (1, 1, 0))
        self.assertEqual((st["extra"], st["extra_ties"], st["extra_beyond_ties"]), (1, 1, 0))
        self.assertEqual(st["share_found"], 0.5)
        self.assertEqual(st["share_found_with_ties"], 1.0)

    def test_a_real_miss_is_beyond_ties(self):
        st = ops._list_stats([("a", 0.99), ("b", 0.97)], [("a", 0.99)], None, 10)
        self.assertEqual((st["missing"], st["missing_ties"], st["missing_beyond_ties"]), (1, 0, 1))
        st = ops._list_stats([("a", 0.99)], [("a", 0.99), ("c", 0.90)], None, 10)
        self.assertEqual((st["extra"], st["extra_beyond_ties"]), (1, 1))

    def test_a_perfect_list_reads_zero_missing_and_a_share_of_one(self):
        st = ops._list_stats([("a", 0.99), ("b", 0.98)], [("a", 0.99), ("b", 0.98)], None, 10)
        self.assertEqual((st["missing"], st["extra"], st["share_found"], st["max_score_diff"]), (0, 0, 1.0, 0.0))

    def test_the_score_difference_per_common_pair_is_listed_with_record_ids_when_asked(self):
        exact = [("a", 0.99), ("b", 0.98), ("c", 0.97)]
        other = [("a", 0.989), ("c", 0.9705), ("z", 0.5)]
        self.assertNotIn("pair_diffs", ops._list_stats(exact, other, None, 10))            # off by default: the other callers' numbers do not grow
        st = ops._list_stats(exact, other, None, 10, True)
        self.assertEqual(st["pair_diffs"], {"a": 0.001, "c": 0.0005})                      # only the common pairs, rounded to 6 places, ids and numbers only
        self.assertEqual(st["max_score_diff"], 0.001)

    def test_the_node_rows_of_the_vector_top_k_check_carry_the_pair_differences(self):
        # growth of one node's entry for 25 common pairs: three lists (index, reader, vector search) x 25 x about 25 bytes
        exact = [("ENC-TSK-%03d" % i, 0.99 - i / 1000.0) for i in range(25)]
        other = [(r, sc - 0.000123) for r, sc in exact]
        with_pairs = ops._list_stats(exact, other, None, 25, True)
        without = ops._list_stats(exact, other, None, 25)
        grow = len(json.dumps(with_pairs)) - len(json.dumps(without))
        self.assertEqual(len(with_pairs["pair_diffs"]), 25)
        self.assertTrue(500 < grow < 1100, grow)

    def test_the_reference_cuts_at_k_over_all_nodes_before_the_filters(self):
        nodes = [(1, "N", "p", None, [1.0, 0.0]), (2, "O", "q", None, [0.99, 0.14]), (3, "S", "p", "N", [0.98, 0.2]), (4, "A", "p", None, [0.97, 0.24]),
                 (5, "B", "p", None, [0.9, 0.43]), (6, "C", "p", None, [0.8, 0.6])]
        units = [(e, r, p, s, ops._unit_vector(v)) for e, r, p, s, v in nodes]
        q = units[0][4]
        got = ops.reference_cut_first(units, q, 4, "p", 0.0, drop_rid="N")     # nearest 4: N, O (other project), S (superseded), A
        self.assertEqual([r for r, _ in got], ["A"])
        self.assertEqual([r for r, _ in ops.reference_cut_first(units, q, 4, "p", None)], ["N", "A"])   # vector_search: the node itself stays, no threshold


class VectorTopK(unittest.TestCase):
    def run_check(self, fn=None, **kw):
        fn = fn or FakeFn(_nodes())
        return fn, ops.vector_top_k_evidence(fn, "Task", "enceladus", k=K, threshold=THR, fetch=FETCH, pool=100, per_class=4, **kw)

    def test_the_sample_has_the_three_classes_by_the_live_exact_lists_and_all_nodes_are_read(self):
        fn, ev = self.run_check()
        c = ev["classes"]
        self.assertEqual(set(c), {"full", "partial", "none"})
        self.assertEqual((c["full"]["nodes"], c["partial"]["nodes"], c["none"]["nodes"]), (4, 4, 4))
        self.assertEqual(ev["vectors_read_all_projects"], 28)                 # 26 live + the other-project and the superseded node
        self.assertEqual(ev["vectors_read"], 26)                              # the sample and the older shapes stay on the live nodes of the project
        full = c["full"]
        self.assertEqual(full["exact_n"], 4 * K)
        self.assertEqual(full["exact_n_k_minus_1"], 4 * (K - 1))
        self.assertEqual(full["index_fetch_n"], 4 * K)                        # the older shape: 145 candidates, filtered, then cut
        self.assertEqual(full["index_k_n"], 4 * 2)                            # k results of ALL nodes (itself, XA, SA inside them): two live neighbours

    def test_a_perfect_index_reads_zero_missing_and_a_share_of_one_for_the_reader_statements_even_with_other_project_and_superseded_nodes_inside_k(self):
        _, ev = self.run_check()
        full = ev["classes"]["full"]
        self.assertEqual(full["reader_exact_n"], 4 * 2)                        # N itself, XA and SA take three of the five places: two neighbours
        self.assertEqual(full["vs_exact_n"], 4 * 3)                            # vector_search keeps the node itself: itself and two neighbours
        for tag in ("reader", "vs"):
            self.assertEqual((full[tag + "_missing"], full[tag + "_missing_beyond_ties"], full[tag + "_extra"]), (0, 0, 0), tag)
        self.assertEqual((full["reader_share_found"], full["vs_share_found"]), (1.0, 1.0))
        for cls in ("partial", "none"):
            agg = ev["classes"][cls]
            self.assertEqual((agg["reader_missing"], agg["vs_missing"], agg["reader_extra"], agg["vs_extra"]), (0, 0, 0, 0), cls)
            if agg["reader_exact_n"]:
                self.assertEqual(agg["reader_share_found"], 1.0)
        self.assertLess(full["reader_max_score_diff"], 1e-9)

    def test_the_node_rows_carry_the_score_difference_per_common_pair(self):
        _, ev = self.run_check()
        node = next(n for n in ev["nodes"] if n["class"] == "full")
        for key in ("index_with_k", "reader_neighbors", "vector_search"):
            pd = node[key]["pair_diffs"]
            self.assertEqual(len(pd), node[key]["common"], key)
            self.assertTrue(all(isinstance(r, str) and isinstance(v, float) and v < 1e-6 for r, v in pd.items()), key)
        self.assertNotIn("pair_diffs", node["index_with_145"])                # the older shape is not repeated per pair

    def test_a_dropped_neighbour_gives_one_missing_for_each_statement(self):
        _, probe = self.run_check()
        node = next(n["id"] for n in probe["nodes"] if n["class"] == "full")
        fn = FakeFn(_nodes(), drop={("reader", node), ("vs", node)})
        _, ev = self.run_check(fn)
        full = ev["classes"]["full"]
        self.assertEqual((full["reader_missing"], full["reader_missing_beyond_ties"]), (1, 1))
        self.assertEqual((full["vs_missing"], full["vs_missing_beyond_ties"]), (1, 1))
        self.assertLess(full["reader_share_found"], 1.0)

    def test_score_differences_lowest_scores_and_overlap_are_reported_per_node(self):
        _, ev = self.run_check()
        node = next(n for n in ev["nodes"] if n["class"] == "full")
        st = node["index_with_145"]
        self.assertEqual(st["common"], K)
        self.assertLess(st["max_score_diff"], 1e-9)
        self.assertGreaterEqual(st["lowest_index"], THR)
        self.assertEqual(st["lowest_exact"], st["lowest_index"])
        self.assertIn("missing_beyond_ties", node["reader_neighbors"])

    def test_an_older_shape_index_that_drops_a_neighbour_shows_up_as_missing_and_a_score_error_as_a_difference(self):
        fn = FakeFn(_nodes())
        orig = fn.query

        def lossy(cypher, params=None, **kw):
            rows = orig(cypher, params, **kw)
            if "AS b, 1.0 - score / 2.0 AS s" in cypher and rows:
                rows = [dict(r, s=r["s"] - 0.001) for r in rows[1:]]
            return rows
        fn.query = lossy
        _, ev = self.run_check(fn)
        full = ev["classes"]["full"]
        self.assertGreaterEqual(full["missing_fetch"], 4)
        self.assertAlmostEqual(full["max_score_diff"], 0.001, places=6)

    def test_the_export_vectors_give_the_neo4j_side_exact_list_and_a_changed_vector_is_seen(self):
        vecs = {r: v[2] for r, v in _nodes().items() if v[0] == "enceladus" and v[1] is None}
        same = self.run_check(export_vectors={r: list(v) for r, v in vecs.items()})[1]
        self.assertEqual(same["export_vectors"], len(vecs))
        self.assertEqual(same["classes"]["full"]["export_exact_common"], same["classes"]["full"]["export_exact_n"])
        changed = {r: list(v) for r, v in vecs.items()}
        for i in range(12):
            v = [0.0] * 8
            v[i % 8] = 1.0
            v[(i + 3) % 8] += 0.2 * i
            changed["A%02d" % i] = v
        diff = self.run_check(export_vectors=changed)[1]
        self.assertLess(diff["classes"]["full"]["export_exact_common"], diff["classes"]["full"]["export_exact_n"])

    def test_no_vector_is_in_the_evidence_and_every_read_stays_small(self):
        fn, ev = self.run_check()
        self.assertNotIn('"emb"', json.dumps(ev))
        self.assertFalse([x for x in _walk(ev) if len(x) >= 8 and all(isinstance(v, float) for v in x)])
        self.assertLess(fn.max_rows, 200)
        self.assertFalse(any(w in c[0] for c in fn.calls for w in ("CREATE", "SET ", "DELETE", "MERGE")))

    def test_the_vectors_of_all_projects_are_read_in_pages_by_node_id_without_a_project_filter(self):
        with mock.patch.object(ops, "VECTOR_TOPK_PAGE", 7):
            fn, ev = self.run_check()
        pages = [c for c in fn.calls if "RETURN id(n) AS eid" in c[0]]
        self.assertEqual([c[1]["after"] for c in pages], [0, 8, 15, 22, 29][: len(pages)])
        self.assertEqual(len(pages), 5)                                       # 28 nodes in pages of 7: the last page is empty
        self.assertTrue(all("project_id = $pid" not in c[0] and "superseded_by IS NULL" not in c[0] for c in pages))
        self.assertTrue(all(c[1]["page"] == 7 for c in pages))

    def test_vector_search_is_measured_with_its_own_overlap_numbers(self):
        _, ev = self.run_check()
        node = next(n for n in ev["nodes"] if n["class"] == "full")
        vs = node["vector_search"]
        self.assertEqual((vs["exact_n"], vs["common"], vs["missing"]), (3, 3, 0))     # itself and two neighbours
        self.assertEqual(vs["share_found"], 1.0)

    def test_the_reader_shape_comes_from_the_readers_statement_not_from_a_copy(self):
        stmt = ops.reader_neighbors_statement("Task")
        graph_repo = ops._seam_modules()[0]
        self.assertEqual(stmt, graph_repo.NEIGHBORS_PAGE_QUERY.format(label="Task", prop="embedding").replace(
            "n.record_id > $after AND n.record_id <= $last", "n.record_id = $rid"))
        self.assertIn("[0..$k]", stmt)
        vs, fetch = ops.reader_vector_search("Task", 25)
        self.assertEqual(fetch, 145)
        self.assertEqual(vs, graph_repo.vector_search_statement("Task", "embedding", True, True, "record_id")[0])
        with mock.patch.object(graph_repo, "NEIGHBORS_PAGE_QUERY", "MATCH (n:{label}) RETURN n"):
            with self.assertRaises(RuntimeError):
                ops.reader_neighbors_statement("Task")

    def test_the_statements_use_the_function_engines_own_index_call(self):
        fn, _ = self.run_check()
        idx = [c for c in fn.calls if "AS b, 1.0 - score / 2.0 AS s" in c[0]]
        self.assertTrue(idx and {c[1]["fetch"] for c in idx} == {K, FETCH})
        self.assertIn("WHERE m.record_id <> n.record_id AND m.project_id = $pid AND m.superseded_by IS NULL", idx[0][0])
        self.assertIn("1.0 - score / 2.0", idx[0][0])

    def test_it_is_part_of_the_read_compare_command_and_never_decides_passed(self):
        src = open(ops.__file__).read()
        self.assertIn('evidence["vector_top_k"] = vector_top_k_evidence(', src)
        self.assertIn('evidence["vector_top_k"] = {"error"', src)

    def test_the_export_reader_keeps_only_this_labels_live_vectors(self):
        rows = [{"id": "1", "labels": ["Task"], "props": {"record_id": "T1", "project_id": "enceladus", "embedding": [0.1] * 40}},
                {"id": "2", "labels": ["Task"], "props": {"record_id": "T2", "project_id": "enceladus", "superseded_by": "T1", "embedding": [0.1] * 40}},
                {"id": "3", "labels": ["Issue"], "props": {"record_id": "I1", "project_id": "enceladus", "embedding": [0.1] * 40}},
                {"id": "4", "labels": ["Task"], "props": {"record_id": "T3", "project_id": "other", "embedding": [0.1] * 40}}]
        with mock.patch.object(ops, "read_export", return_value=({}, b"", b"")), mock.patch.object(ops, "_read_ndjson_gz", return_value=rows), \
                mock.patch.object(ops, "_node_fields", side_effect=lambda r: (r["id"], r["labels"], r["props"])):
            out = ops.export_vectors_for(object(), "b", "p/", "Task", "enceladus")
        self.assertEqual(list(out), ["T1"])


if __name__ == "__main__":
    unittest.main()
