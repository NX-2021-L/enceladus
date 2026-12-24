"""ENC-TSK-T87-0F: the sheaf node read on FalkorDB (size() refuses a vecf32 value); the Neo4j statement is unchanged."""
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Session:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, cypher, **kw):
        self.log.append((cypher, kw))
        return []


class _Repo:
    def __init__(self, engine_name, log):
        self.engine_name, self.log = engine_name, log

    def session(self):
        return _Session(self.log)


def _run(monkeypatch, engine_name, params=None):
    log = []
    monkeypatch.setattr(lf._graph_repo, "as_repository", lambda h: _Repo(engine_name, log))
    monkeypatch.setattr(lf, "_sheaf_cohomology", type("S", (), {"compute_sheaf_h1": staticmethod(lambda *a, **k: {
        "h1_dim": 0, "h1_structural": 0, "betti_1": 0, "embedding_dim": 1, "node_count": 0, "edge_count": 0,
        "incidence_rank": 0, "inconsistency_nodes": [], "inconsistency_edges": [], "computation_ms": 0})}))
    lf._query_sheaf_cohomology(object(), "enceladus", params or {})
    return log[0]


def test_on_neo4j_the_statement_is_the_pre_seam_text_and_has_no_dimension_parameter(monkeypatch):
    for params in ({}, {"vertex_set_query": "enc-tsk-1"}):
        cypher, kw = _run(monkeypatch, "neo4j", params)
        assert "size(n.embedding)" in cypher and "$embedding_dim" not in cypher and "embedding_dim" not in kw


def test_on_falkordb_size_of_the_vector_is_not_sent_and_the_dimension_is_a_parameter(monkeypatch):
    for params in ({}, {"vertex_set_query": "enc-tsk-1"}):
        cypher, kw = _run(monkeypatch, "falkordb", params)
        assert "size(n.embedding)" not in cypher and "ELSE $embedding_dim END AS embedding_dim" in cypher
        assert kw["embedding_dim"] == graph_repo.EMBEDDING_DIMENSIONS == 256


def test_the_dimension_equals_the_one_the_pipeline_enforces():
    import embedding
    assert graph_repo.EMBEDDING_DIMENSIONS == embedding.EMBEDDING_DIMENSIONS
