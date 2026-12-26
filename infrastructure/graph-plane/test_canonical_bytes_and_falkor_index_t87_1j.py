"""ENC-TSK-T87-0H/1J criterion 1: the canonical text size per statement and engine. ENC-TSK-T87-0Q/1J criterion 3: FalkorDB's own index beside Neo4j's
and the exact list (per class, inside and outside the largest component), with a time budget. Fakes only."""
import json
import unittest

import graph_plane_ops as ops
import test_vector_reference_t87_0q as vr

canon = ops._canon_module()


def stmt(rule, rid="R99"):
    return {"id": rid, "rule": rule, "params": [], "statement": "X"}


class CanonicalBytes(unittest.TestCase):
    def test_the_same_answer_has_the_same_size_and_the_same_digest_and_a_different_answer_neither(self):
        rows = [{"rid": "A", "score": 0.5}, {"rid": "B", "score": 0.25}]
        s = stmt("ranked")
        a = canon.run_statement(s, lambda t, p: (["rid", "score"], rows))
        b = canon.run_statement(s, lambda t, p: (["rid", "score"], [dict(r) for r in rows]))
        c = canon.run_statement(s, lambda t, p: (["rid", "score"], rows + [{"rid": "C", "score": 0.1}]))
        size = lambda doc_rows: ops.canonical_bytes_of(canon, "ranked", ["rid", "score"], doc_rows)  # noqa: E731
        self.assertEqual(a["d"], b["d"])
        self.assertEqual(size(rows), size([dict(r) for r in rows]))
        self.assertNotEqual(a["d"], c["d"])
        self.assertGreater(size(rows + [{"rid": "C", "score": 0.1}]), size(rows))
        self.assertGreater(size(rows), 0)

    def test_a_nodeset_counts_each_distinct_node_once_and_the_special_rules_use_their_cells(self):
        node = {"$graph": "node", "id": 1, "labels": ["Task"], "properties": {"record_id": "A", "status": "open", "title": "t"}}
        once = ops.canonical_bytes_of(canon, "nodeset", ["n"], [{"n": node}])
        twice = ops.canonical_bytes_of(canon, "nodeset", ["n"], [{"n": node}, {"n": dict(node, id=2)}])
        self.assertEqual(once, twice)                          # the engine id is left out: the same canonical node
        nb = ops.canonical_bytes_of(canon, "neighbors", ["neighbor", "start", "path_lists"], [{"neighbor": node, "start": node, "path_lists": []}])
        self.assertGreater(nb, 0)
        self.assertEqual(ops.canonical_bytes_of(canon, "flow", ["total"], [{"total": 7}]), len(canon._dump(["flow-total", 7]).encode()))

    def test_neo4j_gets_the_number_only_where_the_digests_are_equal_and_never_a_guess(self):
        eq = ops._neo4j_canonical({"d": "x1"}, {"d": "x1", "canonical_bytes": 1234})
        self.assertEqual(eq, {"canonical_bytes": 1234, "canonical_bytes_note": "equal digest, same canonical text"})
        ne = ops._neo4j_canonical({"d": "x1"}, {"d": "x2", "canonical_bytes": 1234})
        self.assertIsNone(ne["canonical_bytes"])
        self.assertIn("hashes, not rows", ne["canonical_bytes_note"])
        none = ops._neo4j_canonical({"d": "x1"}, {"d": "x1", "canonical_bytes": None})
        self.assertIsNone(none["canonical_bytes"])             # FalkorDB's size missing: still no number
        self.assertIsNone(ops._neo4j_canonical({}, {})["canonical_bytes"])

    def test_the_falkordb_side_records_the_size_of_what_it_hashed(self):
        class Fn:
            graph = "g"

            def _invoke(self, payload):
                if payload["op"] == "health":
                    return {}
                return {"header": ["rid", "score"], "rows": [["A", 0.5], ["B", 0.25]]}

        listed = {"R99": {"id": "R99", "class": "RUN", "rule": "ranked", "callers": [], "params": ["project_id", "limit"], "statement": "RETURN 1"}}
        docs = ops._falkordb_side(Fn(), canon, listed, ["R99"], None, forms=type("F", (), {"text": lambda self, s: s["statement"], "source": {}})())
        self.assertGreater(docs["R99"]["canonical_bytes"], 0)


class FalkorIndexBesideNeo4j(unittest.TestCase):
    def fn(self, nodes, bend=None, fail_for=None):
        by = {rid: (pid, sup, u) for _p, rid, pid, sup, u in nodes}

        class Fn:
            graph = "g"
            calls = 0

            def _invoke(self_, payload):
                self_.calls += 1
                assert payload["read_only"] is True
                rid, fetch = payload["params"]["rid"], payload["params"]["fetch"]
                if fail_for == rid:
                    raise RuntimeError("Query timed out")
                q = by[rid][2]
                got = ops.reference_cut_first(nodes, q, fetch, vr.PID, None, drop_rid=rid)
                if bend:
                    got = bend(rid, got)
                return {"header": ["b", "s"], "rows": [[r, s] for r, s in got]}

        return Fn()

    def test_the_lists_are_read_with_the_readers_rule_and_cut_at_kept(self):
        nodes = vr.build()
        fn = self.fn(nodes)
        lists, note = ops.falkordb_index_lists(fn, "Task", ["C20", "C0"])
        self.assertEqual(len(lists["C20"]), 25)
        self.assertEqual([r for r, _s in lists["C0"]][:3], ["C1", "C2", "C3"])
        self.assertEqual((note["nodes_read"], note["left_out_by_budget"], note["with_error"], note["asked"], note["kept"]), (2, 0, 0, 145, 25))
        self.assertTrue(all(lists["C20"][i][1] >= lists["C20"][i + 1][1] for i in range(24)))      # by score, best first

    def test_the_time_budget_counts_what_it_left_out_and_an_error_is_recorded(self):
        nodes = vr.build()
        t = [0.0]

        def clock():
            t[0] += 40.0
            return t[0]

        lists, note = ops.falkordb_index_lists(self.fn(nodes), "Task", ["C20", "C21", "P0", "L"], budget_s=60.0, clock=clock)
        self.assertGreater(note["left_out_by_budget"], 0)
        self.assertEqual(note["nodes_read"] + note["left_out_by_budget"], 4)
        lists, note = ops.falkordb_index_lists(self.fn(nodes, fail_for="P0"), "Task", ["C20", "P0"])
        self.assertEqual((note["with_error"], note["nodes_read"]), (1, 1))
        self.assertIn("Query timed out", note["errors"][0]["error"])

    def test_both_engines_stand_beside_the_exact_list_per_class_and_inside_and_outside_the_component(self):
        nodes = vr.build()
        ref = vr.reference(nodes, vr.SAMPLE)
        comp = {f"C{i}" for i in range(40)}

        def bend(rid, got):                                    # FalkorDB's index swaps its 25th member for a far node (the index then has a short, wrong tail)
            return got[:24] + [("F4", 0.1)] if rid == "C20" else got

        lists, note = ops.falkordb_index_lists(self.fn(nodes, bend), "Task", vr.SAMPLE)
        out = ops.vector_reference_check(nodes, ref, component=comp, falkor_lists=lists, falkor_note=note)
        self.assertEqual(out["total"]["missing_beyond"], 0)                # Neo4j's list is the exact one
        fk = out["falkordb_index"]
        self.assertEqual(fk["nodes_compared"], 4)
        self.assertEqual((fk["total"]["missing_beyond"], fk["total"]["extra_beyond"]), (1, 1))
        self.assertEqual(fk["nodes_with_beyond_differences"], ["C20"])
        self.assertEqual(fk["largest_component"]["sampled_inside"] + fk["largest_component"]["sampled_outside"], 4)
        self.assertEqual(fk["largest_component"]["inside"]["missing_beyond"], 1)
        self.assertEqual(fk["largest_component"]["outside"]["missing_beyond"], 0)
        sbs = out["side_by_side"]
        self.assertEqual(set(sbs), {"full", "partial", "none"})
        self.assertEqual(sbs["full"]["neo4j"]["missing_beyond"], 0)
        self.assertEqual(sbs["full"]["falkordb"]["missing_beyond"], 1)
        self.assertLess(sbs["full"]["falkordb"]["lowest_score_index"], sbs["full"]["neo4j"]["lowest_score_index"])    # the swapped far node scores lowest
        self.assertIn("lowest_score_index", out["classes"]["full"])
        self.assertIn("max_score_diff", fk["classes"]["full"])

    def test_without_falkordb_lists_the_neo4j_part_is_unchanged_and_the_block_says_not_asked(self):
        nodes = vr.build()
        out = ops.vector_reference_check(nodes, vr.reference(nodes, vr.SAMPLE))
        self.assertFalse(out["falkordb_index"]["available"])
        self.assertIsNone(out["side_by_side"])
        self.assertEqual(out["nodes_compared"], 4)

    def test_a_node_without_a_falkordb_list_is_counted_not_dropped_silently(self):
        nodes = vr.build()
        lists, note = ops.falkordb_index_lists(self.fn(nodes), "Task", ["C20"])
        out = ops.vector_reference_check(nodes, vr.reference(nodes, vr.SAMPLE), falkor_lists=lists, falkor_note=note)
        self.assertEqual((out["falkordb_index"]["nodes_compared"], out["falkordb_index"]["nodes_without_a_list"]), (1, 3))

    def test_the_evidence_function_asks_falkordb_for_the_same_stored_ids_and_the_wiring_passes_fn(self):
        src = open(ops.__file__, encoding="utf-8").read()
        self.assertIn('falkordb_index_lists(fn, "Task", ids,', src)
        self.assertIn('export_run_ts, components.get("Task"), fn)', src)
        self.assertNotIn("[0.", json.dumps(ops.vector_reference_check(vr.build(), vr.reference(vr.build(), vr.SAMPLE))))


if __name__ == "__main__":
    unittest.main()
