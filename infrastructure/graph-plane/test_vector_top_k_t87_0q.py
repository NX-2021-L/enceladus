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
        vecs["A%02d" % i] = [x + rnd.uniform(-0.01, 0.01) for x in base_a]
    for i in range(4):
        vecs["B%02d" % i] = [x + rnd.uniform(-0.01, 0.01) for x in base_b]
    for i in range(10):
        v = [0.0] * 8
        v[(i % 4) + 4] = 1.0
        v[i % 8] += 0.5 * i
        vecs["S%02d" % i] = v
    return vecs


class FakeFn:
    """Answers the three statements of the check from the vectors; the index returns the nearest `fetch` results including the node itself,
    then the statement's WHERE drops the node itself (the shape of db.idx.vector.queryNodes)."""

    def __init__(self, vecs, pages=None):
        self.vecs, self.calls, self.max_rows = vecs, [], 0
        self.units = {r: ops._unit_vector(v) for r, v in vecs.items()}

    def query(self, cypher, params=None, **kw):
        params = dict(params or {})
        self.calls.append((cypher, params))
        if "RETURN id(n) AS eid, n.record_id AS rid, n.embedding AS emb" in cypher:
            ids = sorted(self.vecs)
            rows = [{"eid": i + 1, "rid": r, "emb": self.vecs[r]} for i, r in enumerate(ids) if i + 1 >= params["after"]][: params["page"]]
        elif "RETURN n.record_id AS a, h.b AS b" in cypher:
            # the reader's neighbour statement (graph_repo.NEIGHBORS_PAGE_QUERY): the index results ordered, CUT at k (the node itself included), then filtered
            q = self.units[params["rid"]]
            allr = sorted(((r, (1.0 + sum(a * b for a, b in zip(q, u))) / 2.0) for r, u in self.units.items()), key=lambda t: (-t[1], t[0]))
            near = allr[: params["k"]]
            rows = [{"a": params["rid"], "b": r, "score": sc} for r, sc in near if r != params["rid"] and sc >= params["thr"]]
        elif "ORDER BY score ASC LIMIT $k" in cypher:
            q = params["vec"]
            allr = sorted(((r, (1.0 + sum(a * b for a, b in zip(q, u))) / 2.0) for r, u in self.units.items()), key=lambda t: (-t[1], t[0]))
            rows = [{"rid": r, "dist": 2.0 * (1.0 - sc), "labels": ["Task"]} for r, sc in allr[: params["k"]]]
        elif "db.idx.vector.queryNodes" in cypher:
            q = self.units[params["rid"]]
            allr = sorted(((r, (1.0 + sum(a * b for a, b in zip(q, u))) / 2.0) for r, u in self.units.items()), key=lambda t: (-t[1], t[0]))
            rows = [{"b": r, "s": sc} for r, sc in allr[: params["fetch"]] if r != params["rid"]]
        elif cypher == "CALL db.indexes()":
            return [{"label": "Task", "properties": ["embedding"], "type": "VECTOR", "options": {"dimension": 8}}, {"label": "Issue", "type": "RANGE"}]
        else:
            raise AssertionError(cypher)
        self.max_rows = max(self.max_rows, len(rows))
        return rows


def _walk(x):
    if isinstance(x, dict):
        for v in x.values():
            yield from _walk(v)
    elif isinstance(x, (list, tuple)):
        yield x
        for v in x:
            yield from _walk(v)


class VectorTopK(unittest.TestCase):
    def run_check(self, fn=None, **kw):
        fn = fn or FakeFn(_vectors())
        return fn, ops.vector_top_k_evidence(fn, "Task", "enceladus", k=K, threshold=THR, fetch=FETCH, pool=100, per_class=4, **kw)

    def test_the_sample_has_the_three_classes_and_the_two_index_shapes_are_told_apart(self):
        fn, ev = self.run_check()
        c = ev["classes"]
        self.assertEqual(set(c), {"full", "partial", "none"})
        self.assertEqual((c["full"]["nodes"], c["partial"]["nodes"], c["none"]["nodes"]), (4, 4, 4))
        full = c["full"]
        self.assertEqual(full["exact_n"], 4 * K)                      # five neighbours at the threshold for each of four nodes
        self.assertEqual(full["exact_n_k_minus_1"], 4 * (K - 1))      # the Neo4j shape: k results include the node itself
        self.assertEqual(full["index_k_n"], 4 * (K - 1))              # the index asked for k gives k - 1 neighbours
        self.assertEqual(full["index_fetch_n"], 4 * K)                # asked for 145 (here 15) and cut at k gives k
        self.assertEqual((full["missing_fetch"], full["extra_fetch"]), (0, 0))
        self.assertEqual(full["missing_k"], 4)                        # one neighbour short for each full node
        partial = [n["exact_n"] for n in ev["nodes"] if n["class"] == "partial"]
        self.assertTrue(all(0 < x < K for x in partial))
        self.assertEqual(c["partial"]["exact_n"], sum(partial))
        self.assertEqual(c["partial"]["index_k_n"], c["partial"]["index_fetch_n"])   # a list that is not full is the same in both shapes
        self.assertEqual(c["none"]["exact_n"], 0)
        self.assertEqual(full["reader_n"], 4 * (K - 1))               # the reader's statement now cuts at k first: k - 1 neighbours, like Neo4j
        self.assertEqual(full["reader_missing"], 4)                   # one short of the exact list of k, as designed
        self.assertEqual(c["partial"]["reader_n"], c["partial"]["exact_n"])

    def test_score_differences_lowest_scores_and_overlap_are_reported_per_node(self):
        _, ev = self.run_check()
        node = next(n for n in ev["nodes"] if n["class"] == "full")
        st = node["index_with_145"]
        self.assertEqual(st["common"], K)
        self.assertLess(st["max_score_diff"], 1e-9)                   # the fake index scores are the exact ones
        self.assertGreaterEqual(st["lowest_index"], THR)
        self.assertEqual(st["lowest_exact"], st["lowest_index"])

    def test_an_index_that_drops_a_neighbour_shows_up_as_missing_and_a_score_error_as_a_difference(self):
        fn = FakeFn(_vectors())
        orig = fn.query

        def lossy(cypher, params=None, **kw):
            rows = orig(cypher, params, **kw)
            if "AS b, 1.0 - score / 2.0 AS s" in cypher and rows:
                rows = [dict(r, s=r["s"] - 0.001) for r in rows[1:]]    # lose the nearest, shift every score
            return rows
        fn.query = lossy
        _, ev = self.run_check(fn)
        full = ev["classes"]["full"]
        self.assertEqual(full["missing_fetch"], 4)
        self.assertAlmostEqual(full["max_score_diff"], 0.001, places=6)

    def test_the_export_vectors_give_the_neo4j_side_exact_list_and_a_changed_vector_is_seen(self):
        vecs = _vectors()
        same = self.run_check(export_vectors={r: list(v) for r, v in vecs.items()})[1]
        self.assertEqual(same["export_vectors"], len(vecs))
        self.assertEqual(same["classes"]["full"]["export_exact_common"], same["classes"]["full"]["export_exact_n"])
        changed = {r: list(v) for r, v in vecs.items()}
        for i in range(12):                                            # every A vector moved to its own direction
            v = [0.0] * 8
            v[i % 8] = 1.0
            v[(i + 3) % 8] += 0.2 * i
            changed["A%02d" % i] = v
        diff = self.run_check(export_vectors=changed)[1]
        self.assertLess(diff["classes"]["full"]["export_exact_common"], diff["classes"]["full"]["export_exact_n"])

    def test_no_vector_is_in_the_evidence_and_every_read_stays_small(self):
        fn, ev = self.run_check()
        text = json.dumps(ev)
        self.assertNotIn('"emb"', text)
        self.assertFalse([x for x in _walk(ev) if len(x) >= 8 and all(isinstance(v, float) for v in x)])
        self.assertLess(fn.max_rows, 200)                              # a page of vectors or a list of at most `fetch` rows
        self.assertTrue(all(c[0].lstrip().startswith(("MATCH", "CALL")) for c in fn.calls))   # reads only
        self.assertFalse(any(w in c[0] for c in fn.calls for w in ("CREATE", "SET ", "DELETE", "MERGE")))

    def test_the_vectors_are_read_in_pages_by_node_id(self):
        with mock.patch.object(ops, "VECTOR_TOPK_PAGE", 7):
            fn, ev = self.run_check()
        pages = [c[1] for c in fn.calls if "RETURN id(n) AS eid" in c[0]]
        self.assertEqual(ev["vectors_read"], 26)
        self.assertEqual([p["after"] for p in pages], [0, 8, 15, 22])
        self.assertTrue(all(p["page"] == 7 for p in pages))

    def test_vector_search_is_measured_with_its_own_overlap_numbers(self):
        _, ev = self.run_check()
        node = next(n for n in ev["nodes"] if n["class"] == "full")
        vs = node["vector_search"]
        self.assertEqual(vs["exact_n"], K)
        self.assertEqual(vs["common"], K - 1)                          # k results include the node itself: k - 1 of the exact neighbours
        self.assertEqual(vs["share_found"], 0.8)
        self.assertLess(vs["max_score_diff"], 1e-9)
        agg = ev["classes"]["full"]
        self.assertEqual((agg["vs_exact_n"], agg["vs_common"], agg["vs_missing"]), (4 * K, 4 * (K - 1), 4))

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
                ops.reader_neighbors_statement("Task")                 # a changed reader statement must not be measured silently as the old shape

    def test_the_statements_use_the_function_engines_own_index_call(self):
        fn, _ = self.run_check()
        idx = [c for c in fn.calls if "AS b, 1.0 - score / 2.0 AS s" in c[0]]
        self.assertTrue(idx and {c[1]["fetch"] for c in idx} == {K, FETCH})
        self.assertIn("WHERE m.record_id <> n.record_id AND m.project_id = $pid AND m.superseded_by IS NULL", idx[0][0])
        self.assertIn("1.0 - score / 2.0", idx[0][0])                  # the Neo4j scale, as the seam converts it

    def test_it_is_part_of_the_read_compare_command_and_never_decides_passed(self):
        src = open(ops.__file__).read()
        self.assertIn('evidence["vector_top_k"] = vector_top_k_evidence(', src)
        self.assertIn('evidence["vector_top_k"] = {"error"', src)      # a failure of the check is recorded, not raised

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
