"""ENC-TSK-T87-1E: the three read-compare fixes of the run of 2026-12-26 (R02 two-step read, R58 whole-number floats, R05 named relationship)."""
import json
import unittest

import graph_plane_ops as ops

canon = ops._canon_module()
LISTED = ops.read_statements()


def node(eid, **props):
    return {"$graph": "node", "id": eid, "labels": ["Task"] if "record_id" in props else ["Project"], "properties": dict(props)}


# anchor -> neighbour engine ids; the nodes (a Project node without record_id stays in; a node shared by two anchors)
NODES = {1: node(1, record_id="A1", project_id="enceladus", title="t"), 2: node(2, record_id="A2", project_id="enceladus"),
         10: node(10, record_id="N10", project_id="enceladus"), 11: node(11, record_id="N11", project_id="enceladus"),
         12: node(12, project_id="enceladus"), 13: node(13, record_id="N13", project_id="enceladus")}
WALKS = {canon.ANCHORS[0]: [10, 11, 12], canon.ANCHORS[1]: [11, 13]}


class FakeFalkor:
    """The graph function: the walk returns ids, the node statement returns only the stable-key properties; a whole-node form returns every property."""

    def __init__(self, whole=False, cap=None):
        self.calls, self.whole = [], whole

    def execute(self, text, params):
        self.calls.append((text, params))
        if text == ops.NEIGHBOR_WALK:
            return ["nid"], [{"nid": i} for i in WALKS.get(params["record_id"], [])]
        if text == ops.NEIGHBOR_NODE_KEYS:
            rows = []
            for i in params["ids"]:
                n = NODES.get(i)
                if n is None:
                    continue
                p = n["properties"]
                rows.append({"nid": i, "labels": n["labels"], **{k: p.get(k) for k in ("record_id", "doc_id", "id", "item_id", "project_id")}})
            return ["nid"], rows
        raise AssertionError(text)


def whole_node_execute(text, params):
    """What the old form returned: one row per neighbour with the whole node, the start node and the listed paths."""
    ids = WALKS.get(params["record_id"], [])
    start = node(0, record_id=params["record_id"], project_id="enceladus", title="start", embedding=[0.1] * 4)
    return ["neighbor", "start", "path_lists"], [{"neighbor": dict(NODES[i], properties=dict(NODES[i]["properties"], embedding=[0.2] * 4)), "start": start,
                                                 "path_lists": [[{"type": "R"}]]} for i in ids]


class TwoStepNeighboursTests(unittest.TestCase):
    def setUp(self):
        self.stmt = LISTED["R02"]

    def test_the_digest_is_the_one_the_whole_node_form_gives(self):
        fk = FakeFalkor()
        two = ops._neighbors_two_step(fk.execute, canon, self.stmt, 10000)
        old = canon.run_statement(self.stmt, whole_node_execute, None, 10000, text=ops.NEIGHBOR_WALK)
        self.assertEqual(two["d"], old["d"])
        self.assertEqual(two["n"], old["n"])
        self.assertEqual([r["d"] for r in two["runs"]], [r["d"] for r in old["runs"]])
        self.assertEqual(two["n"], 5)                       # 3 + 2 neighbours; the Project node without record_id is one of them

    def test_a_neighbour_without_record_id_stays_in_with_its_project_key(self):
        two = ops._neighbors_two_step(FakeFalkor().execute, canon, self.stmt, 10000)
        keys = [e[0] for r in two["runs"] for e in r["entries"]]
        self.assertIn("enceladus", keys)

    def test_each_node_is_read_once_for_all_anchors_in_chunks_and_replies_carry_only_the_key_properties(self):
        fk = FakeFalkor()
        old_chunk = ops.NEIGHBOR_CHUNK
        ops.NEIGHBOR_CHUNK = 2
        try:
            ops._neighbors_two_step(fk.execute, canon, self.stmt, 10000)
        finally:
            ops.NEIGHBOR_CHUNK = old_chunk
        node_calls = [p["ids"] for t, p in fk.calls if t == ops.NEIGHBOR_NODE_KEYS]
        flat = [i for c in node_calls for i in c]
        self.assertEqual(sorted(flat), [10, 11, 12, 13])    # 11 is a neighbour of two anchors and is read once
        self.assertTrue(all(len(c) <= 2 for c in node_calls))
        self.assertNotIn("embedding", ops.NEIGHBOR_NODE_KEYS)
        walks = [t for t, _ in fk.calls if t == ops.NEIGHBOR_WALK]
        self.assertEqual(len(walks), 20)                    # one walk per anchor, ids only
        self.assertNotIn("collect(", ops.NEIGHBOR_WALK)

    def test_a_walk_at_the_cap_marks_the_run_capped_so_the_caller_fails_it(self):
        fk = FakeFalkor()
        doc = ops._neighbors_two_step(fk.execute, canon, self.stmt, 3)     # the first anchor returns 3 ids = the cap
        self.assertTrue(doc.get("capped"))

    def test_a_node_gone_between_the_walk_and_the_read_fails_the_run(self):
        fk = FakeFalkor()
        WALKS[canon.ANCHORS[2]] = [99]
        try:
            with self.assertRaises(RuntimeError):
                ops._neighbors_two_step(fk.execute, canon, self.stmt, 10000)
        finally:
            WALKS.pop(canon.ANCHORS[2])

    def test_the_form_text_names_where_it_came_from(self):
        forms = ops.FalkorForms(lambda t, p: ([], []), canon)
        self.assertIs(forms.text(self.stmt), ops.NEIGHBOR_WALK)
        self.assertIn("T87-1E", forms.source["R02"])


class SumAsFloatTests(unittest.TestCase):
    ROW_NEO = {"t": "CHILD_OF", "total": 12, "source_id": 5, "marked": 4, "unmarked": 3}
    ROW_FALKOR = {"t": "CHILD_OF", "total": 12, "source_id": 5.0, "marked": 4.0, "unmarked": 3.0}      # count(*) an int, the three sum() columns floats

    def test_the_canon_hashes_the_float_and_the_integer_differently(self):
        cols = ["t", "total", "source_id", "marked", "unmarked"]
        a = canon.digest_run("count", cols, [self.ROW_NEO])
        b = canon.digest_run("count", cols, [self.ROW_FALKOR])
        self.assertNotEqual(a["d"], b["d"])                                          # the proof: a float 5.0 is not an int 5 for the canon
        self.assertEqual(a["entries"][0][2]["total"], b["entries"][0][2]["total"])   # count(*) equal
        self.assertEqual({k for k in a["entries"][0][2] if a["entries"][0][2][k] != b["entries"][0][2][k]}, {"source_id", "marked", "unmarked"})

    def test_normalised_on_the_ops_side_the_digests_are_equal_and_fractions_and_other_types_stay(self):
        cols = ["t", "total", "source_id", "marked", "unmarked"]
        fixed = ops.whole_floats_to_ints([self.ROW_FALKOR])
        self.assertEqual(canon.digest_run("count", cols, fixed)["d"], canon.digest_run("count", cols, [self.ROW_NEO])["d"])
        out = ops.whole_floats_to_ints([{"a": 2.5, "b": None, "c": True, "d": "x", "e": float("nan"), "f": float("inf"), "g": 7}])[0]
        self.assertEqual((out["a"], out["b"], out["c"], out["d"], out["g"]), (2.5, None, True, "x", 7))
        self.assertTrue(out["e"] != out["e"] and out["f"] == float("inf"))

    def test_the_falkordb_side_applies_it_to_count_rule_statements_only(self):
        class Fn:
            graph = "g"

            def __init__(self, rows):
                self.rows = rows

            def _invoke(self, payload):
                return {"header": [[1, c] for c in self.rows[0]], "rows": [list(r.values()) for r in self.rows]}
        listed = {"R58": LISTED["R58"]}
        doc = ops._falkordb_side(Fn([self.ROW_FALKOR]), canon, listed, ["R58"], 10000)["R58"]
        neo = canon.run_statement(LISTED["R58"], lambda t, p: (list(self.ROW_NEO), [self.ROW_NEO]))
        self.assertEqual(doc["d"], neo["d"])
        self.assertEqual(canon.rule_of(LISTED["R58"]), "count")


class NamedRelationshipTests(unittest.TestCase):
    def test_the_form_is_the_listed_text_with_the_relationship_named_and_counted(self):
        listed = LISTED["R05"]["statement"]
        self.assertEqual(ops.R05_FALKORDB_FORM, listed.replace("-[]-", "-[r]-").replace("count(m) AS d", "count(r) AS d"))
        self.assertIn("-[r]-", ops.R05_FALKORDB_FORM)
        self.assertIn("count(r) AS d", ops.R05_FALKORDB_FORM)

    def test_forms_text_returns_it_for_r05_only_and_names_its_source(self):
        forms = ops.FalkorForms(lambda t, p: ([], []), canon)
        self.assertEqual(forms.text(LISTED["R05"]), ops.R05_FALKORDB_FORM)
        self.assertIn("T87-1E", forms.source["R05"])
        self.assertEqual(forms.text(LISTED["R42"]), LISTED["R42"]["statement"])       # other statements keep the listed text


if __name__ == "__main__":
    unittest.main()
