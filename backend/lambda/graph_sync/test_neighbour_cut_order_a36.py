"""ENC-ISS-A36: the function engine's neighbour and vector_search statements cut at the nearest k FIRST and filter after, as Neo4j's do."""
import os
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import graph_repo  # noqa: E402


def _pos(text, needle):
    assert needle in text, needle
    return text.index(needle)


def test_the_neighbour_statement_orders_and_cuts_at_k_before_any_filter_or_the_threshold():
    q = graph_repo.NEIGHBORS_PAGE_QUERY.format(label="Task", prop="embedding")
    call, order, cut, flt = (_pos(q, "db.idx.vector.queryNodes"), _pos(q, "ORDER BY n.record_id, score ASC"), _pos(q, "[0..$k]"),
                             _pos(q, "WHERE h.p = $pid"))
    assert call < order < cut < flt
    assert q.index("$thr") > cut and q.index("h.u IS NULL") > cut and q.index("h.b <> n.record_id") > cut
    assert "m.project_id = $pid" not in q and "m.superseded_by IS NULL" not in q and "m.record_id <> n.record_id" not in q     # not before the cut
    assert "$fetch" in q[call:order]                                     # candidates for recall are asked of the index
    assert "collect({b: m.record_id" in q and "m: m" not in q            # only scalars are collected (a node or path in collect was refused by the engine)


def test_the_neo4j_statement_cuts_first_too_and_is_unchanged():
    repo = graph_repo.Neo4jRepository(mock.MagicMock())
    with mock.patch.object(repo, "query", return_value=[]) as q:
        repo.vector_neighbors("Task", "embedding", 25, 0.95, project_id="enceladus")
    text = q.call_args[0][0]
    assert text.index("queryNodes($index_name, $k, n.embedding)") < text.index("WHERE m.record_id <> n.record_id")
    assert text == ("MATCH (n:`Task`) WHERE n.project_id = $project_id AND n.superseded_by IS NULL AND n.embedding IS NOT NULL "
                    "CALL db.index.vector.queryNodes($index_name, $k, n.embedding) YIELD node AS m, score "
                    "WHERE m.record_id <> n.record_id AND m.project_id = $project_id AND m.superseded_by IS NULL AND score >= $threshold "
                    "RETURN n.record_id AS a, m.record_id AS b, score AS score, n.created_at AS a_ts, m.created_at AS b_ts")


def neighbours_model(candidates, node, k, pid, thr):
    """The contract the statement implements, for one node: candidates are (id, project, superseded, score) nearest first."""
    near = sorted(candidates, key=lambda c: -c[3])[:k]
    return [c[0] for c in near if c[1] == pid and c[2] is None and c[0] != node and c[3] >= thr]


def test_the_contract_a_nodes_own_entry_takes_one_place_and_other_projects_and_superseded_nodes_take_places_and_the_threshold_applies():
    cands = [("N", "p", None, 1.0)] + [("M%d" % i, "p", None, 0.99 - i * 0.001) for i in range(30)]
    assert len(neighbours_model(cands, "N", 25, "p", 0.95)) == 24                    # k - 1: the node itself is one of the k
    cands[3] = ("X", "other", None, 0.98)                                            # an other-project node inside the first k
    cands[5] = ("Y", "p", "Z", 0.97)                                                 # a superseded node inside the first k
    got = neighbours_model(cands, "N", 25, "p", 0.95)
    assert len(got) == 22 and "X" not in got and "Y" not in got
    low = [("N", "p", None, 1.0), ("A", "p", None, 0.96), ("B", "p", None, 0.94)]
    assert neighbours_model(low, "N", 25, "p", 0.95) == ["A"]                        # the threshold still applies


class _Engine(graph_repo.FunctionEngine):
    def __init__(self, handler, version=60003, cap=10000):
        super().__init__("fn", "g", client=object())
        self.handler, self.v, self.cap, self.calls = handler, version, cap, []

    def result_cap(self):
        return self.cap

    def module_version(self):
        return self.v

    def query(self, cypher, params=None, read_only=False):
        if "db.indexes()" in cypher:       # ENC-TSK-T87-1S: the engine reads the index list itself (kept per container); not a statement of the test
            return [{"label": "Task", "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}}]
        self.calls.append((cypher, dict(params or {})))
        return self.handler(cypher, dict(params or {}))


class _Kit:
    """What the override needs of io-kit's class: the version and index checks, the key property, flush, the engine."""
    engine_name = "falkordb"
    key_prop = "record_id"

    def __init__(self, engine):
        self.engine = engine
        self.flushed = 0

    def flush(self):
        self.flushed += 1

    def require_vector_engine(self):
        v = self.engine.module_version()
        if v is None or v < 60000:
            raise graph_repo.UnsupportedOnEngine("vector queries need 6.0")
        return v

    def _require_vector_index(self, label, prop):
        return None


def _repo(handler, **kw):
    return graph_repo._with_function_overrides(_Kit(_Engine(handler, **kw)))


def test_vector_search_cuts_at_k_before_the_filters_and_returns_what_remains_best_first():
    rows = [{"rid": "A", "dist": 0.2, "labels": ["Task"]}, {"rid": "B", "dist": 0.1, "labels": ["Task"]}]
    repo = _repo(lambda c, p: rows)
    out = repo.vector_search("Task", "embedding", [0.1, 0.2], 25, project_id="enceladus")
    stmt, params = repo.engine.calls[0]
    assert stmt.index("ORDER BY score ASC LIMIT $k") < stmt.index("WHERE node.project_id = $pid AND node.superseded_by IS NULL")
    assert params["k"] == 25 and params["fetch"] == 145 and params["pid"] == "enceladus" and repo.flushed == 1
    assert [r["rid"] for r in out] == ["B", "A"] and abs(out[0]["score"] - 0.95) < 1e-9
    assert out[0]["labels"] == ["Task"]


def test_vector_search_without_filters_asks_for_exactly_k_and_an_old_engine_is_refused():
    repo = _repo(lambda c, p: [])
    repo.vector_search("Task", "embedding", [0.1], 5, project_id=None, exclude_superseded=False)
    stmt, params = repo.engine.calls[0]
    assert params["fetch"] == 5 and "WHERE" not in stmt
    with pytest.raises(graph_repo.UnsupportedOnEngine):
        _repo(lambda c, p: [], version=40200).vector_search("Task", "embedding", [0.1], 5)
    assert repo.vector_search("Task", "embedding", [0.1], 0) == []


def test_vector_neighbors_sends_k_and_the_candidates_to_the_cut_statement():
    seen = []

    def h(cypher, params):
        seen.append(params)
        if "RETURN n.record_id AS rid" in cypher:
            return [{"rid": "A"}] if params["after"] == "" else []
        return [{"a": "A", "b": "B", "score": 0.97, "a_ts": "t", "b_ts": "t2"}]
    repo = _repo(h)
    rows = repo.vector_neighbors("Task", "embedding", 25, 0.95, project_id="enceladus")
    pair = [p for p in seen if "fetch" in p][0]
    assert pair["k"] == 25 and pair["fetch"] == 145 and pair["thr"] == 0.95
    assert [r["b"] for r in rows] == ["B"]
