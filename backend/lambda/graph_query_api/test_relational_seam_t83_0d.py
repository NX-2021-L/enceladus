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
        self.sink.append(q)
        return []


class RelationalSeam(unittest.TestCase):
    def _path(self, engine):
        sink = []
        lf._query_path(_Repo(engine, sink), "enceladus", {"from_record_id": "A", "to_record_id": "B"})
        return sink[0]

    def test_neo4j_keeps_in_search_predicate(self):
        q = self._path("neo4j")
        self.assertIn("path = shortestPath(", q)

    def test_other_engines_use_bounded_match_with_predicate_in_where(self):
        q = self._path("falkordb")
        self.assertIn("(a)-[*1..5]-(b)", q)
        self.assertIn("NONE(n IN nodes(path)", q)
        self.assertIn("ORDER BY length(path) LIMIT 1", q)
        self.assertNotIn("shortestPath", q)

    def test_pathway_statement_is_engine_neutral(self):
        sink = []
        lf._reconstruct_pathway_edges(_Repo("neo4j", sink), "enceladus", "A", ["A", "B"])
        self.assertTrue(sink)
        for q in sink:
            self.assertNotIn("elementId", q)


if __name__ == "__main__":
    unittest.main()
