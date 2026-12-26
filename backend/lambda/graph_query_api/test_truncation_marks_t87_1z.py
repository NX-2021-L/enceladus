"""ENC-TSK-T87-1Z: a result cut by a fixed cap says so. Driven through the FULL request handler over a FunctionEngine with a fake invoke client
(the stand-in layer always; the layer's real source where IOKIT_LAYER_SRC names it), for each search type, cut and not cut:

  * the handler passes ``truncated`` and ``truncated_by`` through (traversal cut by its limit, keyword, ...), compact form included;
  * neighbors and keyword (cap 100), laplacian (its limit), sheaf (100 nodes, 1000 edges) answer truncated true, truncated_by "limit" and the cap
    ONLY when one more really exists (one row past the cap is read; the statement text is unchanged, only its limit parameter);
  * with the cap not reached, or reached exactly, no mark and the reply keeps every field it had."""
import json
import unittest
from unittest import mock  # noqa: F401

import test_layer_refusals_t87_1p as base
from test_layer_refusals_t87_1p import _FakeClient, _HandlerMixin, gnode, _edge_row, _BY_RID  # noqa: F401

import lambda_function as lf


def synth(nid):
    return {"$graph": "node", "id": nid, "labels": ["Task"],
            "properties": {"record_id": f"SYN-TSK-{nid}", "project_id": "enceladus", "title": f"synthetic {nid}", "status": "open"}}


class CutClient(_FakeClient):
    """Answers the six cut-prone reads with as many rows as the case sets, never more than the statement's own limit parameter (as the engine does)."""

    def __init__(self):
        super().__init__()
        self.n = {"neighbors": 0, "keyword": 0, "traversal": 0, "sheaf_nodes": 0, "sheaf_edges": 0}
        self.result_cap = -1
        self.seen_limits = {}

    def _take(self, key, rows, params):
        lim = params.get("limit")
        self.seen_limits[key] = lim
        return rows if lim is None else rows[:int(lim)]

    def _rows(self, cy, params):
        if "path_lists" in cy and self.n["neighbors"]:
            rows = [{"neighbor": synth(2000 + i), "start": gnode(1), "path_lists": [[{"type": "CHILD_OF", "start": f"SYN-TSK-{2000 + i}", "end": "ENC-TSK-D31"}]]}
                    for i in range(self.n["neighbors"])]
            return self._take("neighbors", rows, params)
        if "AS nid" in cy and "nbrs" in cy and self.n["keyword"]:
            return self._take("keyword", [{"nid": 3000 + i, "nbrs": []} for i in range(self.n["keyword"])], params)
        if "MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, n" in cy and any(i >= 1000 for i in params.get("ids", [])):
            return [{"nid": i, "n": synth(i)} for i in params.get("ids", [])]
        if "RETURN DISTINCT id(n) AS nid" in cy and self.n["traversal"]:
            return self._take("traversal", [{"nid": 4000 + i} for i in range(self.n["traversal"])], params)
        if "n.record_id AS record_id" in cy and "embedding_dim" in cy:
            return self._take("sheaf_nodes", [{"record_id": f"SYN-TSK-{5000 + i}", "status": "open", "embedding_dim": 0}
                                              for i in range(self.n["sheaf_nodes"])], params)
        if "type(r) AS type" in cy and "startNode(r)" in cy:
            return self._take("sheaf_edges", [{"start": f"SYN-TSK-{5000 + i % 3}", "end": f"SYN-TSK-{5003 + i % 5}", "type": "RELATED_TO"}
                                               for i in range(self.n["sheaf_edges"])], params)
        if "DISTINCT n.record_id AS rid" in cy:
            rows = [{"rid": r} for r in params.get("ids", []) if r in _BY_RID]
            return self._take("laplacian", rows, params)
        return super()._rows(cy, params)

    def invoke(self, FunctionName, InvocationType, Payload):
        resp = super().invoke(FunctionName, InvocationType, Payload)
        if json.loads(Payload).get("op") == "health" and self.result_cap > 0:
            body = {"ok": True, "config": {"RESULTSET_SIZE": self.result_cap, "TIMEOUT_DEFAULT": 10000}, "module_version": 60003}
            import io
            return {"Payload": io.BytesIO(json.dumps(body).encode())}
        return resp


class _Cases(_HandlerMixin):
    def setUp(self):
        super().setUp()
        self.client = CutClient()
        from unittest import mock as _m
        p = _m.patch.object(base.gr.FunctionEngine, "_lambda", lambda s: self.client)
        p.start()
        self.addCleanup(p.stop)

    def get(self, qs):
        status, body = self.call("/graphsearch", dict({"project_id": "enceladus"}, **qs))
        self.assertEqual(status, 200, body)
        return body

    def assertNoMark(self, body):
        self.assertNotIn("truncated", body)
        self.assertNotIn("truncated_by", body)

    def assertLimitMark(self, body, cap):
        self.assertIs(body.get("truncated"), True, body.get("summary"))
        self.assertEqual(body.get("truncated_by"), "limit")
        self.assertEqual(body.get("limit"), cap)

    # ---- neighbors (cap 100)
    def test_neighbors_marks_a_cut_only_when_more_exists(self):
        q = {"search_type": "neighbors", "record_id": "ENC-TSK-D31", "depth": "1"}
        for n, cut in ((3, False), (100, False), (101, True), (400, True)):
            with self.subTest(neighbors=n):
                self.client.n["neighbors"] = n
                body = self.get(q)
                self.assertEqual(self.client.seen_limits["neighbors"], 101)            # one past the cap
                self.assertEqual(len(body["nodes"]), min(n, 100) + 1)                  # the answer is exactly what it was: the cap, plus the start node
                self.assertLimitMark(body, 100) if cut else self.assertNoMark(body)
                self.assertTrue(all(k in body for k in ("nodes", "edges", "paths", "summary", "query_cypher", "duration_ms", "success")))

    # ---- keyword (cap 100)
    def test_keyword_marks_a_cut_only_when_more_exists(self):
        q = {"search_type": "keyword", "query": "graph"}
        for n, cut in ((2, False), (100, False), (101, True)):
            with self.subTest(matches=n):
                self.client.n["keyword"] = n
                body = self.get(q)
                self.assertEqual(self.client.seen_limits["keyword"], 101)
                self.assertEqual(sum(1 for x in body["nodes"] if x.get("_match")), min(n, 100))
                self.assertLimitMark(body, 100) if cut else self.assertNoMark(body)

    # ---- traversal: a cut by the engine's row limit is passed through now (it was set and dropped)
    def test_traversal_cut_by_its_limit_is_in_the_reply(self):
        self.client.result_cap = 10                                                   # the engine's RESULTSET_SIZE: the walk asks for 9
        q = {"search_type": "traversal", "record_id": "ENC-TSK-D31", "depth": "2"}
        for n, cut in ((3, False), (20, True)):
            with self.subTest(walk=n):
                self.client.n["traversal"] = n
                body = self.get(q)
                self.assertLimitMark(body, 9) if cut else self.assertNoMark(body)

    # ---- laplacian (limit)
    def test_laplacian_marks_a_cut_only_when_more_exists(self):
        ids = "ENC-TSK-D31,ENC-TSK-009,ENC-TSK-V1"
        for limit, cut in ((2, True), (3, False), (500, False)):
            with self.subTest(limit=limit):
                body = self.get({"search_type": "laplacian", "record_ids": ids, "limit": str(limit)})
                self.assertEqual(self.client.seen_limits["laplacian"], limit + 1)
                self.assertEqual(len(body["vertex_map"]), min(3, limit))
                self.assertLimitMark(body, limit) if cut else self.assertNoMark(body)

    # ---- sheaf (100 nodes, 1000 edges)
    def test_sheaf_marks_a_cut_of_nodes_or_edges_only_when_more_exists(self):
        q = {"search_type": "sheaf_cohomology"}
        cases = ((100, 5, False, None), (101, 5, True, 100), (7, 1000, False, None), (7, 1001, True, 1000))
        for nodes, edges, cut, cap in cases:
            with self.subTest(nodes=nodes, edges=edges):
                self.client.n.update(sheaf_nodes=nodes, sheaf_edges=edges)
                body = self.get(q)
                if "h1_dim" not in body:
                    self.skipTest("sheaf module unavailable in this environment")
                self.assertLimitMark(body, cap) if cut else self.assertNoMark(body)
                self.assertEqual(body["node_count"], min(nodes, 100))


class StandInCutTests(_Cases, unittest.TestCase):
    def _attach_layer(self):
        base.sys.modules.update(base._stand_in_layer())


class RealLayerCutTests(_Cases, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (base.REAL_SRC and base.os.path.isdir(base.os.path.join(base.REAL_SRC, "iokit_graph"))):
            raise unittest.SkipTest("IOKIT_LAYER_SRC does not name io-kit's layer source")

    def _attach_layer(self):
        base.sys.path.insert(0, base.REAL_SRC)


class CompactFormTests(unittest.TestCase):
    def test_the_compact_form_keeps_the_marks(self):
        body = {"success": True, "nodes": [{"record_id": "A", "_labels": ["Task"]}], "edges": [], "paths": [], "summary": "s",
                "truncated": True, "truncated_by": "limit", "limit": 100}
        out = lf._project_hybrid_compact(body)
        self.assertEqual((out["truncated"], out["truncated_by"], out["limit"]), (True, "limit", 100))


if __name__ == "__main__":
    unittest.main()
