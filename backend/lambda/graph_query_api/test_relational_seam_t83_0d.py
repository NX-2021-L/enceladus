"""ENC-TSK-T83-0D: shortestPath bound in WITH for non-Neo4j engines; id(rel) edge ids."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "graph_sync"))
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Session:
    def __init__(self, sink):
        self.sink = sink

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, cypher, **kw):
        self.sink.append(cypher)
        return []


class _Repo(graph_repo.GraphRepository):
    def __init__(self, name, sink):
        self.engine_name, self.sink = name, sink

    def session(self, **kw):
        return _Session(self.sink)

    def query(self, q, parameters=None, **kw):
        if "db.relationshipTypes" in q:
            return [{"relationshipType": t} for t in ("RELATED_TO", "BELONGS_TO", "CHILD_OF",
                                                     "RECIPE_SERVES_PROJECT", "PROJECT_SERVED_BY_RECIPE")]
        if "(:Project)" in q:
            return list(self.unexpected)
        self.sink.append(q)
        return []

    unexpected = ()


class RelationalSeam(unittest.TestCase):
    def _path(self, engine):
        sink = []
        lf._query_path(_Repo(engine, sink), "enceladus", {"from_record_id": "A", "to_record_id": "B"})
        return sink[0]

    def test_neo4j_keeps_in_search_predicate(self):
        q = self._path("neo4j")
        self.assertIn("path = shortestPath(", q)

    def setUp(self):
        lf._PATH_ALLOWLIST_CACHE.clear()

    def test_other_engines_use_allowlisted_with_bound_shortest_path(self):
        q = self._path("falkordb")
        self.assertIn("WITH a, b, shortestPath((a)-[:CHILD_OF|RELATED_TO*..5]-(b)) AS path", q)
        for t in graph_repo.PROJECT_EDGE_TYPES:
            self.assertNotIn(t, q)

    def test_new_project_touching_type_fails_loudly(self):
        sink = []
        repo = _Repo("falkordb", sink)
        repo.unexpected = [{"t": "OWNED_BY"}]
        out = lf._query_path(repo, "enceladus", {"from_record_id": "A", "to_record_id": "B"})
        self.assertIn("OWNED_BY", out["error"])

    def test_project_edge_types_match_what_graph_sync_writes(self):
        import re
        src = open(os.path.join(os.path.dirname(__file__), "..", "graph_sync", "lambda_function.py")).read()
        found = set()
        for m in re.finditer(r"\[(?:\w+)?:([A-Z_|]+)[^\]]*\][^\n]*Project|Project[^\n]*\[(?:\w+)?:([A-Z_|]+)", src):
            for g in m.groups():
                if g:
                    found.update(g.split("|"))
        self.assertTrue(found <= set(graph_repo.PROJECT_EDGE_TYPES) | {"BELONGS_TO"}, found)

    def test_pathway_statement_neo4j_is_pre_seam_and_other_engines_use_triples(self):
        sink = []
        lf._reconstruct_pathway_edges(_Repo("neo4j", sink), "enceladus", "A", ["A", "B"])
        self.assertTrue(sink)
        self.assertIn("MATCH path = shortestPath(", sink[0])
        self.assertIn("elementId(rel) AS edge_id", sink[0])
        other = []
        lf._reconstruct_pathway_edges(_Repo("falkordb", other), "enceladus", "A", ["A", "B"])
        self.assertIn("WITH anchor, target,", other[0])
        self.assertNotIn("elementId", other[0])


class GdsRefusal(unittest.TestCase):
    """ENC-TSK-T83-0E: graph data science stays on Neo4j and is refused elsewhere."""

    def _repo(self):
        sink = []
        r = _Repo("falkordb", sink)
        r.supports_gds = False
        return r, sink

    def test_check_gds_available_false_without_touching_engine(self):
        r, sink = self._repo()
        lf._gds_probe_state.update({"available": None, "checked_at": 0})
        self.assertFalse(lf._check_gds_available(r))
        self.assertEqual(sink, [])

    def test_gds_ranks_degrade_to_empty(self):
        r, sink = self._repo()
        self.assertEqual(lf._hybrid_graph_ranks_gds(r, "enceladus", "A", 5), [])
        self.assertEqual(lf._hybrid_graph_ranks_gds_warm(r, "enceladus", "A", 5), [])
        self.assertEqual(sink, [])

    def test_refresh_and_status_report_unsupported(self):
        r, sink = self._repo()
        from unittest import mock
        with mock.patch.object(lf, "_GDS_HARD_DISABLED", False), \
                mock.patch.object(lf, "_standing_projection_name", return_value="sp_enceladus"):
            out = lf._refresh_standing_projection(r, "enceladus")
            status = lf._standing_projection_status(r, "enceladus")
        self.assertEqual(out["reason"], "UNSUPPORTED_ON_ENGINE")
        self.assertEqual(status["reason"], "UNSUPPORTED_ON_ENGINE")
        self.assertEqual(sink, [])

    def test_neo4j_repository_allows_gds(self):
        graph_repo.Neo4jRepository(object()).require_gds()


class VectorAndEdgeKeys(unittest.TestCase):
    """ENC-TSK-T83-0F / contract A3: vector index mapping, triple edge keys."""

    def test_vector_indexes_match_migration(self):
        import re
        mig = os.path.join(os.path.dirname(__file__), "..", "..", "..", "tools", "neo4j-migrations",
                           "001-hnsw-vector-indexes-governed-records.cypher")
        found = {}
        for m in re.finditer(r"CREATE VECTOR INDEX (\w+) IF NOT EXISTS\s+FOR \(n:(\w+)\) ON n\.(\w+)",
                             open(mig).read()):
            found[(m.group(2), m.group(3))] = m.group(1)
        self.assertEqual(found, graph_repo.VECTOR_INDEXES)

    def test_vector_search_uses_label_and_property(self):
        calls = []

        class _Drv:
            def session(self):
                return _Session(calls)

        rows = graph_repo.Neo4jRepository(_Drv()).vector_search("Task", "embedding", [0.1], 5, project_id="p")
        self.assertEqual(rows, [])
        self.assertIn("queryNodes", calls[0])
        with self.assertRaises(ValueError):
            graph_repo.Neo4jRepository(_Drv()).vector_search("Task", "nope", [0.1], 5)

    def test_edge_key_is_stable_triple(self):
        self.assertEqual(lf._edge_key("A", "RELATED_TO", "B"), "A|RELATED_TO|B")
