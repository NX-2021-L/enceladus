"""ENC-TSK-T87-0P: the statement run's check of the reader's ids-then-nodes form, against a fake function that holds the fixture graph."""
import re
import unittest

import graph_plane_ops as ops


def _node(i, **props):
    return {"$graph": "node", "id": i, "labels": ["IdT"], "properties": dict(props)}


NODES = {1: _node(1, record_id="IA", project_id="x", title="alpha seam", embedding=[0.1, 0.2]),
         2: _node(2, record_id="IB", project_id="x", title="beta"),
         3: _node(3, record_id="IC", project_id="x", title="gamma", embedding=[0.3, 0.4])}


class _Fn:
    """Answers the six statements of the check from NODES: what a correct engine returns for the fixture."""

    def __init__(self, drop_id_form_node=None, strip_embedding=False):
        self.calls, self.drop, self.strip = [], drop_id_form_node, strip_embedding

    def query(self, cypher, params=None, **kw):
        self.calls.append((cypher, dict(params or {})))
        if cypher.startswith("MATCH (n:IdT) DETACH DELETE") or cypher.startswith("CREATE (a:IdT"):
            return []
        if cypher == ops.ID_READ_TRAVERSAL:
            return [{"n": NODES[i]} for i in (3, 2, 1)]
        if cypher.endswith("RETURN DISTINCT id(n) AS nid LIMIT $limit"):
            assert params["limit"] == 9999
            return [{"nid": i} for i in (3, 2, 1) if i != self.drop]
        if cypher == ops.ID_READ_KEYWORD:
            return [{"n": NODES[1], "neighbors": [NODES[2]]}]
        if "RETURN DISTINCT id(n) AS nid, collect(DISTINCT id(neighbor)) AS nbrs" in cypher:
            return [{"nid": 1, "nbrs": [2]}]
        if cypher == "MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, n":
            out = []
            for i in params["ids"]:
                n = dict(NODES[i])
                if self.strip:
                    n["properties"] = {k: v for k, v in n["properties"].items() if k != "embedding"}
                out.append({"nid": i, "n": n})
            return out
        raise AssertionError(cypher)


class NodeIdReadChecks(unittest.TestCase):
    def setUp(self):
        self.forms = ops._falkordb_forms()

    def test_the_checks_use_the_text_the_reader_sends_and_pass_when_both_forms_agree(self):
        fn = _Fn()
        checks = ops.node_id_read_checks(fn, self.forms)
        self.assertEqual([c["name"] for c in checks], ["node_ids_traversal_then_nodes", "node_ids_keyword_then_nodes"])
        self.assertTrue(all(c["ok"] and c["required"] for c in checks), checks)
        sent = {c for c, _ in fn.calls}
        self.assertIn(self.forms.traversal_ids_cypher(ops.ID_READ_TRAVERSAL), sent)
        self.assertIn(self.forms.keyword_ids_cypher(ops.ID_READ_KEYWORD), sent)
        self.assertIn(self.forms.NODES_BY_ENGINE_IDS_CYPHER, sent)

    def test_a_node_the_id_form_misses_or_a_node_without_its_properties_fails_the_check(self):
        missing = ops.node_id_read_checks(_Fn(drop_id_form_node=2), self.forms)
        self.assertFalse(missing[0]["ok"])
        stripped = ops.node_id_read_checks(_Fn(strip_embedding=True), self.forms)
        self.assertFalse(stripped[0]["ok"])      # the by-id read must return every property, the embedding included

    def test_the_checks_are_part_of_the_statement_run(self):
        src = open(ops.__file__).read()
        self.assertIn("checks.extend(node_id_read_checks(fn, forms))", src)


if __name__ == "__main__":
    unittest.main()


class _WideFn:
    """50 IdW nodes; the projection either works (vector left out, fewer bytes) or the engine rejects it."""

    def __init__(self, reject=False, keep_vector=False):
        self.reject, self.keep = reject, keep_vector
        self.nodes = {i: _node(i, record_id="W%d" % i, project_id="x", title="wide", embedding=[0.01 * k for k in range(256)]) for i in range(1, 51)}

    def query(self, cypher, params=None, **kw):
        if "DETACH DELETE" in cypher or "UNWIND range(1, 50)" in cypher:
            return []
        if cypher.startswith("MATCH (n:IdW) RETURN id(n)"):
            return [{"nid": i} for i in self.nodes]
        if cypher == "MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, n":
            return [{"nid": i, "n": self.nodes[i]} for i in params["ids"]]
        if "n {.*, embedding: null} AS p" in cypher:
            if self.reject:
                raise RuntimeError("errMsg: Invalid input '{': expected ...")
            return [{"nid": i, "labels": ["IdW"], "p": dict(self.nodes[i]["properties"], embedding=(self.nodes[i]["properties"]["embedding"] if self.keep else None))}
                    for i in params["ids"]]
        raise AssertionError(cypher)


class VectorProjectionCheck(unittest.TestCase):
    def setUp(self):
        self.forms = ops._falkordb_forms()

    def test_a_working_projection_is_reported_with_bytes_and_time_of_both_forms_and_is_not_required(self):
        c = ops.node_vector_projection_check(_WideFn(), self.forms)
        self.assertTrue(c["ok"]) and self.assertFalse(c["required"])
        r = c["rows"][0]
        self.assertTrue(r["vector_left_out"] and r["other_properties_equal"] and r["rows_equal"])
        self.assertLess(r["projection_bytes"], r["whole_bytes"] / 5)
        self.assertEqual(r["nodes"], 50) and self.assertIn("whole_ms", r) and self.assertIn("projection_ms", r)

    def test_a_rejected_projection_is_an_answer_not_a_failure_of_the_run(self):
        c = ops.node_vector_projection_check(_WideFn(reject=True), self.forms)
        self.assertFalse(c["ok"]) and self.assertFalse(c["required"])
        self.assertIn("Invalid input", c["rows"][0]["projection_error"])
        self.assertIn("whole_bytes", c["rows"][0])

    def test_a_projection_that_keeps_the_vector_is_not_ok(self):
        self.assertFalse(ops.node_vector_projection_check(_WideFn(keep_vector=True), self.forms)["ok"])

    def test_it_is_part_of_the_statement_run_and_not_gating(self):
        self.assertIn("checks.append(node_vector_projection_check(fn, forms))", open(ops.__file__).read())
