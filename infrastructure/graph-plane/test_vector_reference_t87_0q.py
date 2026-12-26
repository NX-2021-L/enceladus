"""ENC-TSK-T87-0Q criterion 3: Neo4j's own vector index list (vector-reference.json, the sample stored in the file) against the exact list from the export's
vectors, cut first as the Neo4j reader does, per class. Informative, no vector in the result (fake data, no AWS, no engine)."""
import io
import json
import math
import unittest

import graph_plane_ops as ops

PID = "enceladus"


def vec(angle, z=0.0):
    return ops._unit_vector([math.cos(angle), math.sin(angle), z, 0.0])


def build():
    """A tight cluster C0..C29 (all within the threshold of each other: 'full' lists), a pair P0 P1 ('partial'), a loner L ('none'); X is another project and
    S a superseded node, both INSIDE the nearest of C0 (they take places of the cut); F far nodes."""
    nodes, pos = [], 0

    def add(rid, v, pid=PID, sup=None):
        nonlocal pos
        nodes.append((pos, rid, pid, sup, v))
        pos += 1

    for i in range(40):
        add(f"C{i}", vec(0.001 * i))
    add("X", vec(0.0004), pid="other")
    add("S", vec(0.0005), sup="C0")
    add("P0", vec(1.0))
    add("P1", vec(1.0 + 0.01))
    add("L", vec(2.2))
    for i in range(5):
        add(f"F{i}", vec(3.0 + 0.5 * i, 0.3))
    return nodes


def exact(nodes, rid, k=145):
    q = next(u for _p, r, _pid, _s, u in nodes if r == rid)
    return ops._cut_first_fast(nodes, q, k, PID, rid)


def reference(nodes, rids, tweak=None, k=145):
    out = {}
    for rid in rids:
        res = [{"record_id": r, "score": s, "updated_at": None} for r, s in exact(nodes, rid, k)[:25]]
        out[rid] = {"results": tweak(rid, res) if tweak else res}
    return {"as_of": "2026-12-26T03:20:00Z", "label": "Task", "project_id": PID, "index": "governed_task_embedding", "index_options": {"M": 16},
            "asked": k, "kept": 25, "k": 25, "pool": len(rids), "sample_rule": "the first N by sha1", "queried_ids": list(rids), "nodes": out}


SAMPLE = ["C20", "C21", "P0", "L"]


class Check(unittest.TestCase):
    def test_the_same_rule_on_both_sides_has_no_difference_and_the_classes_are_told_apart(self):
        nodes = build()
        out = ops.vector_reference_check(nodes, reference(nodes, SAMPLE))
        self.assertEqual(out["nodes_compared"], 4)
        self.assertEqual((out["classes"]["full"]["nodes"], out["classes"]["partial"]["nodes"], out["classes"]["none"]["nodes"]), (2, 1, 1))
        t = out["total"]
        self.assertEqual((t["missing_beyond"], t["extra_beyond"], t["missing_ties"], t["extra_ties"]), (0, 0, 0, 0))
        self.assertEqual(t["common"], t["exact_n"])
        self.assertEqual(t["max_score_diff"], 0.0)
        self.assertEqual(out["classes"]["full"]["mean_share_found"], 1.0)
        self.assertTrue(out["informative"])
        self.assertNotIn("passed", out)

    def test_the_other_project_and_the_superseded_node_take_places_of_the_cut(self):
        nodes = build()
        full = exact(nodes, "C0", 26)
        self.assertEqual(len(full), 23)                       # 26 places: C0 itself, X and S take three, 23 other live nodes are left: the cut comes first
        wrong = ops._cut_first_fast([n for n in nodes if n[2] == PID and n[3] is None], [u for _p, r, _pid, _s, u in nodes if r == "C0"][0], 26, PID, "C0")
        self.assertGreater(len(wrong), len(full))              # filtering before the cut would give a longer list

        def filter_first(rid, res):
            return [{"record_id": r, "score": s, "updated_at": None} for r, s in wrong]

        out = ops.vector_reference_check(nodes, reference(nodes, ["C0"], filter_first, k=26))
        self.assertGreater(out["total"]["extra_beyond"] + out["total"]["extra_ties"], 0)    # the reader that filters first is seen as having extras

    def test_a_swapped_member_and_a_score_shift_are_measured(self):
        nodes = build()

        def tweak(rid, res):
            res = [dict(r) for r in res]
            res[-1] = {"record_id": "F4", "score": 0.1, "updated_at": None}      # the last member replaced by a far node
            res[0]["score"] = res[0]["score"] - 0.001
            return res

        out = ops.vector_reference_check(nodes, reference(nodes, ["C20"], tweak))
        t = out["total"]
        self.assertEqual((t["missing_beyond"], t["extra_beyond"]), (1, 1))
        self.assertAlmostEqual(t["max_score_diff"], 0.001, places=6)
        self.assertEqual(out["nodes_with_beyond_differences"], ["C20"])
        self.assertLess(out["classes"]["full"]["mean_share_found"], 1.0)

    def test_an_equal_score_at_the_cut_is_a_tie_and_not_a_real_miss(self):
        nodes = build()
        ex = exact(nodes, "C0", 26)
        low_rid, low = ex[-1]

        def tweak(rid, res):
            # replace the last member by another node whose exact score equals the lowest one: which of equal scores is inside the cut is arbitrary
            return [dict(r) for r in res[:-1]] + [{"record_id": "F0", "score": low, "updated_at": None}]

        out = ops.vector_reference_check(nodes, reference(nodes, ["C0"], tweak, k=26))
        self.assertEqual((out["total"]["missing_beyond"], out["total"]["missing_ties"]), (0, 1))

    def test_an_error_entry_or_a_node_not_in_the_export_is_skipped_and_counted(self):
        nodes = build()
        ref = reference(nodes, SAMPLE)
        ref["nodes"]["C20"] = {"results": [], "error": "not read: time"}
        ref["nodes"]["GONE"] = {"results": [{"record_id": "C1", "score": 1.0, "updated_at": None}]}
        ref["queried_ids"].append("GONE")
        out = ops.vector_reference_check(nodes, ref)
        self.assertEqual((out["nodes_compared"], out["skipped_count"]), (3, 2))
        self.assertIn("not read: time", json.dumps(out["skipped"]))

    def test_no_reference_is_said_not_guessed(self):
        out = ops.vector_reference_check(build(), None, {"found": None})
        self.assertFalse(out["reference_found"])
        self.assertIn("no vector-reference.json", out["reason"])
        self.assertIn("holds no nodes", ops.vector_reference_check(build(), {"nodes": {}})["reason"])

    def test_the_sample_is_the_files_own_queried_ids_and_no_vector_or_id_list_is_in_the_result(self):
        nodes = build()
        ref = reference(nodes, SAMPLE)
        ref["queried_ids"] = ["C20", "L"]                      # the file says only two of its nodes were queried
        out = ops.vector_reference_check(nodes, ref)
        self.assertEqual(out["queried"], 2)
        self.assertEqual(out["nodes_compared"], 2)
        text = json.dumps(out)
        self.assertNotIn("[0.", text)                          # no list of numbers
        self.assertNotIn('"C1"', text)                         # no member of a list

    def test_the_finder_reads_the_nodes_map_from_three_places(self):
        doc = json.dumps(reference(build(), SAMPLE)).encode()
        files = {"run/new/vector-reference.json": doc, "prefix/latest.json": json.dumps({"manifest_key": "run/new/manifest.json"}).encode()}

        class S3:
            def get_object(self, Bucket, Key):
                if Key not in files:
                    raise KeyError(Key)
                return {"Body": io.BytesIO(files[Key])}

        beside = {"manifest": {"files": {"nodes": {"key": "run/new/nodes.ndjson.gz"}}}}
        got, where = ops.find_vector_reference(S3(), "b", "prefix/", beside)
        self.assertEqual((where["found"], where["same_export"]), ("beside the export", True))
        listed = {"manifest": {"files": {"nodes": {"key": "run/new/nodes.ndjson.gz"}, "vector_reference": {"key": "run/new/vector-reference.json"}}}}
        self.assertEqual(ops.find_vector_reference(S3(), "b", "prefix/", listed)[1]["found"], "beside the export (manifest.files)")
        old = {"manifest": {"files": {"nodes": {"key": "run/old/nodes.ndjson.gz"}}}}
        self.assertEqual(ops.find_vector_reference(S3(), "b", "prefix/", old)[1]["found"], "beside the latest export")
        self.assertIsNone(ops.find_vector_reference(S3(), "b", "none/", old)[0])

    def test_a_file_with_the_wrong_map_is_not_taken_and_the_keyword_finder_is_unchanged(self):
        files = {"run/new/vector-reference.json": json.dumps({"anchors": {"A": {}}}).encode(),
                 "run/new/keyword-reference.json": json.dumps({"anchors": {"A": {}}}).encode()}

        class S3:
            def get_object(self, Bucket, Key):
                if Key not in files:
                    raise KeyError(Key)
                return {"Body": io.BytesIO(files[Key])}

        block = {"manifest": {"files": {"nodes": {"key": "run/new/nodes.ndjson.gz"}}}}
        got, where = ops.find_vector_reference(S3(), "b", "p/", block)
        self.assertIsNone(got)                                   # a vector reference has a nodes map, not an anchors map
        self.assertTrue(where["tried"])
        self.assertEqual(ops.find_keyword_reference(S3(), "b", "p/", block)[1]["found"], "beside the export")

    def test_it_is_part_of_the_read_compare_command_with_its_own_error_and_never_decides_passed(self):
        src = open(ops.__file__, encoding="utf-8").read()
        i = src.index('evidence["vector_reference"] = vector_reference_evidence(')
        window = src[i - 400:i + 500]
        self.assertIn("try:", window)
        self.assertIn('evidence["vector_reference"] = {"error"', window)
        self.assertNotIn('"passed"', src[i:i + 300])


class RealDocument(unittest.TestCase):
    """The document is built by the BUILDER's own function (neo4j_backup _vector_reference) over a fake Neo4j session that answers as the engine does (the
    nearest `asked` candidates over all nodes, THEN the reader's filters, ORDER BY score DESC, LIMIT kept), so the writer and the reader are held together."""

    @staticmethod
    def writer():
        import test_graph_plane_ops as base
        return base._writer()

    def session(self, w, nodes):
        by = {rid: (pid, sup, u) for _p, rid, pid, sup, u in nodes}

        class Session:
            def __enter__(self_):
                return self_

            def __exit__(self_, *a):
                return False

            def run(self_, text, **params):
                q = getattr(text, "text", text)
                if q == w.VECTOR_REF_INDEX_STATEMENT:
                    return [{"name": "governed_task_embedding", "options": {"indexConfig": {"vector.dimensions": 4}}}]
                if q == w.VECTOR_REF_IDS_STATEMENT:
                    return [{"rid": r} for r, (pid, sup, _u) in by.items() if pid == params["pid"] and sup is None]
                assert q == w.VECTOR_REF_QUERY_STATEMENT, q
                me = by[params["rid"]][2]
                cands = sorted(((-(1.0 + sum(a * b for a, b in zip(me, u))) / 2.0, pos, rid) for pos, rid, pid, sup, u in nodes))[:params["asked"]]
                kept = [(-ns, rid) for ns, _pos, rid in cands if rid != params["rid"] and by[rid][0] == params["pid"] and by[rid][1] is None]
                return [{"rid": rid, "score": sc, "updated_at": None} for sc, rid in kept][:params["k"]]

        class Driver:
            def session(self_, **kw):
                return Session()

        return Driver()

    def document(self, nodes):
        w = self.writer()
        return w._vector_reference(self.session(w, nodes), "neo4j", "20261226T043847Z")

    def test_the_reader_takes_the_writers_document_and_finds_no_difference(self):
        nodes = build()
        doc = self.document(nodes)
        self.assertEqual((doc["asked"], doc["kept"], doc["pool"]), (145, 25, 150))
        self.assertIn("nodes", doc)
        self.assertEqual(sorted(doc["queried_ids"]), sorted(r for _p, r, pid, sup, _u in nodes if pid == PID and sup is None))
        out = ops.vector_reference_check(nodes, doc)
        self.assertEqual((out["asked"] if "asked" in out else 145, out["top"]), (145, 25))
        self.assertEqual(out["nodes_compared"], len(doc["queried_ids"]))
        self.assertEqual(out["skipped_count"], 0)
        t = out["total"]
        self.assertEqual((t["missing_beyond"], t["extra_beyond"], t["missing_ties"], t["extra_ties"]), (0, 0, 0, 0))
        self.assertEqual(t["common"], t["exact_n"])
        self.assertEqual(t["max_score_diff"], 0.0)
        self.assertEqual(out["classes"]["full"]["nodes"] + out["classes"]["partial"]["nodes"] + out["classes"]["none"]["nodes"], out["nodes_compared"])
        self.assertGreater(out["classes"]["full"]["nodes"], 0)

    def test_a_reader_that_cuts_at_25_before_the_filters_shows_up_against_the_writers_document(self):
        nodes = build()
        doc = self.document(nodes)
        # the same document read as if the exact side cut at 26 instead of at the file's "asked": the lists of nodes next to X and S differ
        doc2 = json.loads(json.dumps(doc))
        doc2["asked"] = 26
        out = ops.vector_reference_check(nodes, doc2)
        t = out["total"]
        self.assertGreater(t["extra_beyond"] + t["extra_ties"], 0)         # the file's lists hold members the 26-place cut would have lost to X and S

    def test_the_largest_component_says_which_sampled_nodes_lie_inside_and_outside(self):
        nodes = build()
        doc = self.document(nodes)
        ex = ops.exact_pair_set(nodes, PID, 25, 0.95, lambda a, b: (a, b) if a <= b else (b, a))
        comp = ops.largest_component(ex["pairs"])
        self.assertTrue(all(c.startswith("C") for c in comp) and len(comp) >= 38)
        out = ops.vector_reference_check(nodes, doc, component=comp)
        lc = out["largest_component"]
        self.assertEqual(lc["size"], len(comp))
        self.assertEqual(lc["sampled_inside"] + lc["sampled_outside"], out["nodes_compared"])
        self.assertGreaterEqual(lc["sampled_inside"], 38)
        self.assertEqual(lc["sampled_outside"], out["nodes_compared"] - lc["sampled_inside"])
        self.assertEqual(lc["inside"]["missing_beyond"] + lc["outside"]["missing_beyond"], out["total"]["missing_beyond"])
        self.assertEqual(ops.vector_reference_check(nodes, doc)["largest_component"]["available"], False)

    def test_largest_component_of_pairs(self):
        self.assertEqual(ops.largest_component([("a", "b"), ("b", "c"), ("x", "y")]), {"a", "b", "c"})
        self.assertEqual(ops.largest_component([("b", "a"), ("y", "x")]), {"a", "b"})      # equal sizes: the smaller id wins
        self.assertEqual(ops.largest_component([]), set())

    def test_the_vector_reference_is_read_after_the_pair_set_and_gets_its_component(self):
        src = open(ops.__file__, encoding="utf-8").read()
        self.assertLess(src.index('evidence["pair_set_exact"] = pair_set_evidence('), src.index('evidence["vector_reference"] = vector_reference_evidence('))
        self.assertIn('components.get("Task")', src)


if __name__ == "__main__":
    unittest.main()
