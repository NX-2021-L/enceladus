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


class _FakeClient:
    """The in-network graph function as the engine's invoke sees it: health, then rows by statement."""

    def __init__(self):
        self.calls = []

    def invoke(self, FunctionName, InvocationType, Payload):
        p = json.loads(Payload)
        self.calls.append(p)
        cy = p.get("cypher", "")
        rows = []
        if p.get("op") == "health":
            body = {"ok": True, "config": {"RESULTSET_SIZE": -1, "TIMEOUT_DEFAULT": 10000}, "module_version": 60003}
        else:
            if "a.embedding AS embedding" in cy:
                rows = [{"embedding": [0.1] * 256, "title": "graph engine", "intent": ""}]
            elif "db.relationshipTypes" in cy:
                rows = [{"relationshipType": t} for t in ("CHILD_OF", "RELATED_TO", "BELONGS_TO", "DEPENDS_ON")]
            elif "db.indexes()" in cy:
                rows = [{"label": lb, "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}} for lb in LABELS]
            elif "queryNodes" in cy:
                rows = [{"rid": "ENC-TSK-V1", "dist": 0.2, "labels": ["Task"]}]
            body = {"header": [], "rows": rows, "counters": {}}
        return {"Payload": io.BytesIO(json.dumps(body).encode())}


CASES = {
    "hybrid": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "graph engine"}),
    "hybrid_with_anchor": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "graph engine", "anchor_record_id": "ENC-TSK-D31"}),
    "hybrid_vector_source_anchor": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "x", "anchor_record_id": "ENC-TSK-D31",
                                                     "vector_source": "anchor"}),
    "hybrid_vector_source_titan": ("/graphsearch", {"project_id": "enceladus", "search_type": "hybrid", "query": "x", "anchor_record_id": "ENC-TSK-D31",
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
        env = {"GRAPH_ENGINE": "falkordb", "FALKORDB_FUNCTION_NAME": "fn", "GRAPH_DUAL_WRITE_GRAPH": "g", "AWS_DEFAULT_REGION": "us-west-2"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = _FakeClient()
        for p in (mock.patch.object(gr.FunctionEngine, "_lambda", lambda s: self.client),
                  mock.patch.object(lf, "_compute_query_embedding", lambda text: [0.1] * 256),
                  mock.patch.object(lf, "COORDINATION_INTERNAL_API_KEY", "k"),
                  mock.patch.object(lf, "_neo4j_driver", None)):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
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

    def test_every_search_answers_without_the_general_503(self):
        self.run_all_cases()

    def test_hybrid_skips_the_gds_arms_and_says_so_instead_of_failing(self):
        status, body = self.call(*CASES["hybrid_with_anchor"])
        self.assertEqual(status, 200, body)
        self.assertTrue(body.get("signal_availability", {}).get("vector"))
        self.assertFalse(body["signal_availability"].get("graph"))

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
