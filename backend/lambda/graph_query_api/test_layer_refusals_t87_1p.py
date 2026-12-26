"""ENC-TSK-T87-1P: io-kit's layer raises refusal classes of its own that carry this repository's names. A caller that caught only
graph_repo's class never saw them, so on FalkorDB every hybrid search ended in the general handler (GRAPH_UNAVAILABLE) and the
graph health probe said "unavailable". This module drives the FULL request handler over a FunctionEngine with a fake invoke client:

  * with a small stand-in of the layer (its own classes, its own refusal sites): always runs, never skipped;
  * with the layer's REAL source when IOKIT_LAYER_SRC names a directory holding ``iokit_graph`` and ``falkordb_graph_adapter``
    (git archive of io-kit's packages/falkordb/python/src): runs where that source exists (it is not in this repository).

Nothing here touches a real graph: the invoke client is a fake and the query embedding is a constant."""
import io
import json
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402

LAYER_MODULES = ("iokit_graph", "iokit_graph.seam", "iokit_graph.repository", "iokit_graph.truncation", "iokit_graph.adapter", "falkordb_graph_adapter")
REAL_SRC = (os.environ.get("IOKIT_LAYER_SRC") or "").strip()
LABELS = ("Task", "Issue", "Feature", "Plan", "Lesson", "Document")


def _stand_in_layer():
    """The layer's refusal classes and refusal sites, as the layer defines them (classes of their own, same names)."""
    seam = types.ModuleType("iokit_graph.seam")

    class UnsupportedOnEngine(RuntimeError):
        """The engine refuses this operation."""

    def prepare(query, params):
        low = query.lower()
        if "gds." in low or "db.index.fulltext" in low or "db.index.vector" in low:
            raise UnsupportedOnEngine("graph data science / fulltext / raw vector calls are refused on FalkorDB")
        return query, params

    seam.UnsupportedOnEngine, seam.prepare, seam.wrap_rows = UnsupportedOnEngine, prepare, (lambda rows: rows)
    repo_mod = types.ModuleType("iokit_graph.repository")

    class UnbatchableStatement(ValueError):
        """A captured statement the UNWIND rewrite cannot express."""

    repo_mod.UnbatchableStatement = UnbatchableStatement
    trunc = types.ModuleType("iokit_graph.truncation")

    class ResultTruncated(RuntimeError):
        def __init__(self, what, *, rows, cap=None, expected=None):
            self.what, self.rows, self.cap, self.expected = what, rows, cap, expected
            super().__init__(f"result_truncated: {what}: read {rows} rows")

    trunc.ResultTruncated = ResultTruncated
    pkg = types.ModuleType("iokit_graph")
    pkg.seam, pkg.repository, pkg.truncation = seam, repo_mod, trunc
    adapter = types.ModuleType("falkordb_graph_adapter")

    class StandInRepository:
        """The layer's repository over an engine: its refusals are the layer's own classes."""
        engine_name = "falkordb"

        def __init__(self, engine, **_opts):
            self.engine = engine

        @property
        def driver(self):
            return self.engine

        def session(self, **_kw):
            raise NotImplementedError

        def flush(self):
            return None

        def query_one(self, *_a, **_kw):
            return None

        def require_gds(self):
            raise UnsupportedOnEngine("graph data science (gds.*) is not available on FalkorDB")

        key_prop = "record_id"

        def require_vector_engine(self):
            return 60003

        def _require_vector_index(self, label, prop):
            return None

    adapter.bind_repository = lambda handle, engine=None, **o: StandInRepository(handle)
    adapter.open_repository = lambda creds, engine=None, **o: StandInRepository(None)
    return {"iokit_graph": pkg, "iokit_graph.seam": seam, "iokit_graph.repository": repo_mod, "iokit_graph.truncation": trunc,
            "falkordb_graph_adapter": adapter}


# A small graph in the function's own reply format (DOC-8522F1D7D3E8: a graph value is a map with the marker key "$graph"; node:
# id, labels, properties; relationship: id, type, start, end (engine node ids), properties; path: nodes, relationships in order).
_NODES = {
    1: ("Task", {"record_id": "ENC-TSK-D31", "project_id": "enceladus", "title": "graph engine switch", "status": "open"}),
    2: ("Task", {"record_id": "ENC-TSK-V1", "project_id": "enceladus", "title": "graph engine vector child", "status": "open"}),
    3: ("Task", {"record_id": "ENC-TSK-009", "project_id": "enceladus", "title": "graph engine second child", "status": "closed"}),
    4: ("Issue", {"record_id": "ENC-ISS-1", "project_id": "enceladus", "title": "graph engine issue", "status": "open"}),
}
_RELS = {  # id: (type, start engine id, end engine id)
    11: ("CHILD_OF", 2, 1),
    12: ("CHILD_OF", 3, 1),
    13: ("ADDRESSES", 4, 2),
}
_RID = {nid: props["record_id"] for nid, (_lb, props) in _NODES.items()}
_BY_RID = {rid: nid for nid, rid in _RID.items()}


def gnode(nid, with_embedding=True):
    label, props = _NODES[nid]
    props = dict(props, **({"embedding": [0.1] * 256} if with_embedding else {}))
    return {"$graph": "node", "id": nid, "labels": [label], "properties": props}


def grel(rid):
    typ, a, b = _RELS[rid]
    return {"$graph": "relationship", "id": rid, "type": typ, "start": a, "end": b, "properties": {}}


def gpath(*rel_ids):
    nodes, ids = [], []
    for r in rel_ids:
        for end in _RELS[r][1:]:
            if end not in ids:
                ids.append(end)
    return {"$graph": "path", "nodes": [gnode(i) for i in ids], "relationships": [grel(r) for r in rel_ids]}


def _edge_row(rel_id):
    typ, a, b = _RELS[rel_id]
    return {"type": typ, "start": _RID[a], "end": _RID[b]}


class _FakeClient:
    """The in-network graph function as the engine's invoke sees it: health, then the reply of each statement in the function's format
    (header, rows of plain values and "$graph" nodes, relationships and paths). Every statement the searches send is answered from the
    small graph above, so what runs behind the first reply (fallback scoring, node reads, edges, pathway) runs over real row shapes."""

    def __init__(self):
        self.calls = []
        self.unanswered = []

    def _rows(self, cy, params):
        if "a.embedding AS embedding" in cy:
            return [{"embedding": [0.1] * 256, "title": "graph engine switch", "intent": ""}]
        if "count(r) AS degree" in cy:
            return [{"degree": 3}]
        if "(anchor)-[:" in cy and "AS path_score" in cy:                       # the fallback walk's scoring
            return [{"rid": "ENC-TSK-V1", "score": 0.9}, {"rid": "ENC-TSK-009", "score": 0.8}, {"rid": "ENC-ISS-1", "score": 0.4}]
        if "AND id(n) >= $after" in cy:                                           # the keyword index load, a page of nodes by id
            after = int(params.get("after", 0))
            return [{"eid": nid, "rid": _RID[nid], "project_id": "enceladus", "labels": [_NODES[nid][0]], "title": _NODES[nid][1]["title"],
                     "intent": "", "description": "", "updated_at": "2026-12-26T00:00:00Z"} for nid in sorted(_NODES) if nid >= after]
        if "db.relationshipTypes" in cy:
            return [{"relationshipType": t} for t in ("CHILD_OF", "RELATED_TO", "BELONGS_TO", "DEPENDS_ON", "ADDRESSES", "HAS_PROJECT")]
        if "MATCH (:Project)-[r]-()" in cy:
            return []
        if "db.indexes()" in cy:
            return [{"label": lb, "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}} for lb in LABELS]
        if "queryNodes" in cy:
            label = cy.split("queryNodes('", 1)[1].split("'", 1)[0]
            return [{"rid": _RID[n], "dist": 0.2 + 0.1 * i, "labels": [label]} for i, n in enumerate((2, 3)) if _NODES[n][0] == label]
        if "n.record_id IN $rids RETURN n" in cy:                                 # node reads by record id
            return [{"n": gnode(_BY_RID[r])} for r in params.get("rids", []) if r in _BY_RID]
        if "MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, n" in cy:           # node reads by engine id
            return [{"nid": i, "n": gnode(i)} for i in params.get("ids", []) if i in _NODES]
        if "shortestPath((anchor)" in cy:                                         # the pathway walk
            return [{"etype": "CHILD_OF", "s": "ENC-TSK-V1", "e": "ENC-TSK-D31", "sk": "ENC-TSK-V1", "ek": "ENC-TSK-D31"},
                    {"etype": "ADDRESSES", "s": "ENC-ISS-1", "e": "ENC-TSK-V1", "sk": "ENC-ISS-1", "ek": "ENC-TSK-V1"}]
        if "path_lists" in cy:                                                    # neighbors: one row per neighbor
            return [{"neighbor": gnode(2), "start": gnode(1), "path_lists": [[_edge_row(11)]]},
                    {"neighbor": gnode(3), "start": gnode(1), "path_lists": [[_edge_row(12)]]},
                    {"neighbor": gnode(4), "start": gnode(1), "path_lists": [[_edge_row(11), _edge_row(13)]]}]
        if "shortestPath((a)" in cy:                                              # path
            return [{"path": gpath(11, 13)}]
        if "AS nid" in cy and "nbrs" in cy:                                       # keyword: engine ids of a match and of its neighbours
            return [{"nid": 1, "nbrs": [2, 3]}, {"nid": 2, "nbrs": [1, 4]}]
        if "RETURN DISTINCT id(n) AS nid" in cy:                                  # traversal: engine ids on the walk
            return [{"nid": 2}, {"nid": 3}, {"nid": 1}]
        if "RETURN DISTINCT a.record_id AS s, b.record_id AS t" in cy:            # laplacian edges among the vertex set
            ids = set(params.get("ids", []))
            return [{"s": _RID[a], "t": _RID[b]} for _t, a, b in _RELS.values() if _RID[a] in ids and _RID[b] in ids]
        if "DISTINCT n.record_id AS rid" in cy:                                   # laplacian vertex set
            return [{"rid": r} for r in params.get("ids", []) if r in _BY_RID]
        self.unanswered.append(cy[:200])
        return []

    def invoke(self, FunctionName, InvocationType, Payload):
        p = json.loads(Payload)
        self.calls.append(p)
        cy = p.get("cypher", "")
        if p.get("op") == "health":
            body = {"ok": True, "config": {"RESULTSET_SIZE": -1, "TIMEOUT_DEFAULT": 10000}, "module_version": 60003}
        else:
            rows = self._rows(cy, p.get("params") or {})
            body = {"header": [], "rows": rows, "counters": {}}
        return {"Payload": io.BytesIO(json.dumps(body).encode())}


CASES = {
    "hybrid": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "graph engine"}),
    "hybrid_with_anchor": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "graph engine", "anchor_record_id": "ENC-TSK-D31"}),
    "hybrid_vector_source_anchor": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "graph engine", "anchor_record_id": "ENC-TSK-D31",
                                                     "vector_source": "anchor"}),
    "hybrid_vector_source_titan": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "graph engine", "anchor_record_id": "ENC-TSK-D31",
                                                    "vector_source": "titan"}),
    "neighbors": ("/graphsearch", {"project_id": "enceladus", "search_type": "neighbors", "record_id": "ENC-TSK-D31", "depth": "2"}),
    "path": ("/graphsearch", {"project_id": "enceladus", "search_type": "path", "from_record_id": "ENC-TSK-D31", "to_record_id": "ENC-TSK-009"}),
    "traversal": ("/graphsearch", {"project_id": "enceladus", "search_type": "traversal", "record_id": "ENC-TSK-D31", "depth": "2"}),
    "keyword": ("/graphsearch", {"project_id": "enceladus", "search_type": "keyword", "query": "graph"}),
    "laplacian": ("/graphsearch", {"project_id": "enceladus", "search_type": "laplacian", "record_ids": "ENC-TSK-D31,ENC-TSK-009,ENC-TSK-1"}),
}


class _HandlerMixin:
    """The request handler on the function-backed FalkorDB stage, with a layer attached by ``_attach_layer``."""

    def _attach_layer(self):
        raise NotImplementedError

    def setUp(self):
        self._saved_modules = {m: sys.modules.pop(m, None) for m in LAYER_MODULES}
        self._saved_path = list(sys.path)
        self._attach_layer()
        env = {"GRAPH_ENGINE": "falkordb", "FALKORDB_FUNCTION_NAME": "fn", "GRAPH_DUAL_WRITE_GRAPH": "g", "AWS_DEFAULT_REGION": "us-west-2",
               "GRAPH_SIGNAL_MODE": "cypher_fallback"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = _FakeClient()
        self._kw_state = dict(lf._KW_STATE)
        lf._KW_STATE.update({"index": None, "checked_at": 0.0})
        lf._PATH_ALLOWLIST_CACHE.clear()
        for p in (mock.patch.object(gr.FunctionEngine, "_lambda", lambda s: self.client),
                  mock.patch.object(lf, "_compute_query_embedding", lambda text: [0.1] * 256),
                  mock.patch.object(lf, "COORDINATION_INTERNAL_API_KEY", "k"),
                  mock.patch.object(lf, "_neo4j_driver", None)):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        lf._KW_STATE.update(self._kw_state)
        lf._PATH_ALLOWLIST_CACHE.clear()
        for name in LAYER_MODULES + tuple(m for m in list(sys.modules) if m.startswith("iokit_graph.")):
            sys.modules.pop(name, None)
        for name, mod in self._saved_modules.items():
            if mod is not None:
                sys.modules[name] = mod
        sys.path[:] = self._saved_path

    def call(self, path, qs):
        event = {"requestContext": {"http": {"method": "GET"}}, "rawPath": path, "headers": {"X-Coordination-Internal-Key": "k"},
                 "queryStringParameters": dict(qs)}
        resp = lf.lambda_handler(event, None)
        body = json.loads(resp["body"]) if resp.get("body") else {}
        return resp["statusCode"], body

    def assert_no_general_503(self, name, path, qs):
        status, body = self.call(path, qs)
        code = (body.get("error_envelope") or {}).get("code") if isinstance(body, dict) else None
        self.assertNotEqual(code, "GRAPH_UNAVAILABLE", f"{name}: {status} {body}")
        self.assertLess(status, 500, f"{name}: {status} {body}")
        return status, body

    def run_all_cases(self):
        for name, (path, qs) in CASES.items():
            with self.subTest(search=name):
                self.assert_no_general_503(name, path, qs)
                self.assertEqual(self.client.unanswered, [], f"{name}: a statement the fake had no reply for")

    def test_every_search_answers_without_the_general_503(self):
        self.run_all_cases()

    def assert_hybrid_with_anchor(self, qs):
        status, body = self.call("/graphsearch", qs)
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("signal_availability"), {"vector": True, "graph": True, "keyword": True}, body.get("signal_availability"))
        self.assertEqual(body.get("graph_algorithm"), "cypher_fallback", body.get("graph_algorithm"))
        nodes = body.get("nodes") or []
        self.assertGreaterEqual(len(nodes), 3, nodes)
        rids = {n.get("record_id") for n in nodes}
        self.assertTrue({"ENC-TSK-V1", "ENC-TSK-009"} <= rids, rids)
        for n in nodes:
            self.assertTrue(n.get("record_id") and n.get("_labels"), n)
        edges = body.get("edges") or []
        self.assertGreaterEqual(len(edges), 1, body.get("edges"))
        for e in edges:
            self.assertTrue(e.get("start") and e.get("type") and e.get("end"), e)
        self.assertGreaterEqual(len((body.get("pathway") or {}).get("node_sequence") or []), 2, body.get("pathway"))
        self.assertEqual(self.client.unanswered, [], "a statement the fake had no reply for: the case did not run over real row shapes")
        return body

    def test_hybrid_with_anchor_answers_with_all_three_signals_nodes_edges_and_pathway(self):
        self.assert_hybrid_with_anchor(CASES["hybrid_with_anchor"][1])

    def test_hybrid_vector_source_anchor_and_titan_answer_with_all_three_signals(self):
        for name in ("hybrid_vector_source_anchor", "hybrid_vector_source_titan"):
            with self.subTest(search=name):
                self.assert_hybrid_with_anchor(CASES[name][1])

    def test_laplacian_answers_over_the_function_rows(self):
        status, body = self.call(*CASES["laplacian"])
        self.assertEqual(status, 200, body)
        self.assertEqual(self.client.unanswered, [])

    def test_hybrid_without_anchor_has_no_graph_signal_as_on_neo4j(self):
        status, body = self.call(*CASES["hybrid"])
        self.assertEqual(status, 200, body)
        self.assertTrue(body["signal_availability"]["vector"], body["signal_availability"])
        self.assertFalse(body["signal_availability"]["graph"], body["signal_availability"])
        self.assertEqual(body.get("graph_algorithm"), "unavailable")
        self.assertTrue(body.get("nodes"), body)

    def test_neighbors_path_traversal_and_keyword_each_return_nodes(self):
        for name, floor in (("neighbors", 4), ("path", 2), ("traversal", 3), ("keyword", 3)):
            with self.subTest(search=name):
                status, body = self.call(*CASES[name])
                self.assertEqual(status, 200, body)
                nodes = body.get("nodes") or []
                self.assertGreaterEqual(len(nodes), floor, body)
                self.assertTrue(all(n.get("record_id") for n in nodes), nodes)
        status, body = self.call(*CASES["neighbors"])
        self.assertGreaterEqual(len(body.get("edges") or []), 2, body.get("edges"))
        status, body = self.call(*CASES["path"])
        self.assertTrue(body.get("paths") and body["paths"][0]["relationships"], body)

    def test_graph_health_is_healthy_not_unavailable(self):
        status, body = self.call("/graphsearch/health", {})
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("status"), "healthy", body)


class StandInLayerTests(_HandlerMixin, unittest.TestCase):
    """Always runs: the layer's classes and refusal sites as a small stand-in."""

    def _attach_layer(self):
        sys.modules.update(_stand_in_layer())

    def test_the_refusal_helper_names_the_layers_class_only_while_the_layer_is_loaded(self):
        for own in ("UnsupportedOnEngine", "UnbatchableStatement", "GraphResultCapReached"):
            classes = gr.refusals(own)
            self.assertIs(classes[0], getattr(gr, own))
            self.assertEqual(len(classes), 2, own)
        for name in LAYER_MODULES:
            sys.modules.pop(name, None)
        for own in ("UnsupportedOnEngine", "UnbatchableStatement", "GraphResultCapReached"):
            self.assertEqual(gr.refusals(own), (getattr(gr, own),), own)       # layer absent: nothing changes

    def test_the_layers_class_is_not_the_repositories_class_and_both_are_caught(self):
        from iokit_graph.seam import UnsupportedOnEngine as layer_cls  # noqa: PLC0415

        self.assertIsNot(layer_cls, gr.UnsupportedOnEngine)
        try:
            raise layer_cls("no gds")
        except gr.refusals("UnsupportedOnEngine"):
            pass
        try:
            raise gr.UnsupportedOnEngine("no gds")
        except gr.refusals("UnsupportedOnEngine"):
            pass

    def test_gds_repo_returns_none_when_the_layer_refuses(self):
        driver = gr.open_repository({}).driver
        self.assertIsNone(lf._gds_repo(driver))
        self.assertEqual(lf._gds_skipped_on_engine(driver), "skipped: gds_unsupported_on_engine")

    def test_the_layers_prepare_refusal_and_truncation_are_caught_by_the_same_helpers(self):
        prepare, _wrap = gr._kit_seam()
        with self.assertRaises(gr.refusals("UnsupportedOnEngine")):
            prepare("CALL gds.graph.project('x')", {})
        from iokit_graph.truncation import ResultTruncated  # noqa: PLC0415

        with self.assertRaises(gr.refusals("GraphResultCapReached")):
            raise ResultTruncated("edges", rows=10000, cap=10000)
        from iokit_graph.repository import UnbatchableStatement  # noqa: PLC0415

        with self.assertRaises(gr.refusals("UnbatchableStatement")):
            raise UnbatchableStatement("nested subquery")

    def test_a_truncated_read_is_answered_as_a_result_limit_not_as_unavailable(self):
        from iokit_graph.truncation import ResultTruncated  # noqa: PLC0415

        def boom(driver, project_id, params):
            raise ResultTruncated("edges", rows=10000, cap=10000)

        with mock.patch.dict(lf.SEARCH_HANDLERS, {"neighbors": boom}):
            status, body = self.call(*CASES["neighbors"])
        self.assertEqual(status, 422, body)
        self.assertEqual(body["error_envelope"]["code"], "RESULT_LIMIT_REACHED", body)


class RealLayerTests(_HandlerMixin, unittest.TestCase):
    """The layer's real source (io-kit origin/main, packages/falkordb/python/src). Runs only where IOKIT_LAYER_SRC names it."""

    @classmethod
    def setUpClass(cls):
        if not (REAL_SRC and os.path.isdir(os.path.join(REAL_SRC, "iokit_graph"))):
            raise unittest.SkipTest("IOKIT_LAYER_SRC does not name io-kit's layer source (the stand-in tests above always run)")

    def _attach_layer(self):
        sys.path.insert(0, REAL_SRC)

    def test_the_real_layers_classes_are_not_the_repositories_and_are_caught(self):
        import iokit_graph.seam as seam  # noqa: PLC0415
        import iokit_graph.truncation as trunc  # noqa: PLC0415
        import iokit_graph.repository as repo  # noqa: PLC0415
        import iokit_graph.adapter  # noqa: F401,PLC0415

        self.assertIsNot(seam.UnsupportedOnEngine, gr.UnsupportedOnEngine)
        for cls, own in ((seam.UnsupportedOnEngine, "UnsupportedOnEngine"), (repo.UnbatchableStatement, "UnbatchableStatement"),
                         (trunc.ResultTruncated, "GraphResultCapReached")):
            self.assertIn(cls, gr.refusals(own))


if __name__ == "__main__":
    unittest.main()
