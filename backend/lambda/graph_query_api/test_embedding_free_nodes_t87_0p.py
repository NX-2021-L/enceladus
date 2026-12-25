"""ENC-TSK-T87-0P: whole-node reads on the function engine leave the embedding behind (ids first, nodes in chunks), equal the Neo4j reply, and a result
that is too large is its own answer."""
import json
import os
import sys
from unittest import mock

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Node(dict):
    def __init__(self, props, labels=("Task",)):
        super().__init__(props)
        self.labels = list(labels)


EMB = [0.1] * 256
GRAPH = {  # engine id -> node
    1: _Node({"record_id": "A", "title": "a", "embedding": EMB}),
    2: _Node({"record_id": "B", "title": "b"}),                                  # no embedding
    3: _Node({"record_id": "C", "title": "c", "embedding": EMB, "status": "open"}, ("Issue",)),
    4: _Node({"record_id": "D", "title": "d", "embedding": EMB}),
    5: _Node({"record_id": "E", "title": "e"}),
}


class _Engine(graph_repo.FunctionEngine):
    def __init__(self, id_rows, cap=10000):
        super().__init__("fn", "g", client=object())
        self.id_rows, self.cap, self.calls = id_rows, cap, []

    def result_cap(self):
        return self.cap

    def query(self, cypher, params=None, read_only=False):
        params = dict(params or {})
        self.calls.append((cypher, params))
        if "WHERE id(n) IN $ids RETURN id(n) AS nid, n" in cypher:
            assert len(params["ids"]) <= lf._NODE_FETCH_CHUNK
            return [{"nid": i, "n": GRAPH[i]} for i in params["ids"] if i in GRAPH]
        assert "RETURN n" not in cypher.replace("RETURN n.", "") or "id(n) AS nid" in cypher     # the walk itself returns ids, never a node
        return self.id_rows


class _Session:
    def __init__(self, rows, seen):
        self.rows, self.seen = rows, seen

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher, **params):
        self.seen.append(cypher)
        return self.rows


class _Repo:
    engine_name = "falkordb"

    def __init__(self, engine, session=None):
        self.engine, self._session = engine, session

    def session(self):
        return self._session


def _run(fn, engine, session_rows=None, params=None):
    seen = []
    repo = _Repo(engine, _Session(session_rows or [], seen))
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=repo):
        return fn(object(), "enceladus", params or {}), seen


# ---- traversal ----------------------------------------------------------------------------------------------------------------------

def test_traversal_on_the_function_engine_returns_the_same_nodes_as_neo4j_and_no_reply_carries_more_than_a_chunk(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    params = {"record_id": "A", "depth": 2}
    neo, seen = _run(lf._query_traversal, object(), [{"n": GRAPH[i]} for i in (1, 2, 3, 4, 5)], params)
    assert seen[0].endswith("RETURN DISTINCT n") and "id(n)" not in seen[0]               # Neo4j statement unchanged
    eng = _Engine([{"nid": i} for i in (1, 2, 3, 4, 5)])
    fal, _ = _run(lf._query_traversal, eng, None, params)
    assert sorted(fal["nodes"], key=lambda n: n["record_id"]) == sorted(neo["nodes"], key=lambda n: n["record_id"])
    by = {n["record_id"]: n for n in fal["nodes"]}
    assert "embedding" not in by["A"] and "embedding" not in by["B"] and by["C"]["_labels"] == ["Issue"] and by["C"]["status"] == "open"
    fetches = [c for c in eng.calls if "id(n) IN $ids" in c[0]]
    assert [len(c[1]["ids"]) for c in fetches] == [2, 2, 1]                                  # chunks, never the whole set
    walk = eng.calls[0]
    assert "RETURN DISTINCT id(n) AS nid LIMIT $limit" in walk[0] and walk[1]["limit"] == 9999
    assert "truncated" not in fal


def test_traversal_truncated_by_the_limit_and_by_the_size_is_marked_and_says_which(monkeypatch):
    res, _ = _run(lf._query_traversal, _Engine([{"nid": i} for i in (1, 2, 3)], cap=4), None, {"record_id": "A"})
    assert res["truncated"] is True and res["limit"] == 3 and "truncated at 3" in res["summary"]
    monkeypatch.setattr(lf, "NODE_ANSWER_MAX_BYTES", 120)
    res, _ = _run(lf._query_traversal, _Engine([{"nid": i} for i in (1, 2, 3, 4, 5)]), None, {"record_id": "A"})
    assert res["truncated"] is True and res["truncated_by"] == "size" and 0 < len(res["nodes"]) < 5
    assert "narrow depth or edge type" in res["summary"]


# ---- keyword ------------------------------------------------------------------------------------------------------------------------

def test_keyword_on_the_function_engine_equals_neo4j_matches_and_neighbours_without_the_embedding(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    neo_rows = [{"n": GRAPH[1], "neighbors": [GRAPH[2], GRAPH[3], None]}, {"n": GRAPH[4], "neighbors": [GRAPH[3], GRAPH[5]]}]
    neo, seen = _run(lf._query_keyword, object(), neo_rows, {"query": "x"})
    assert "RETURN DISTINCT n, collect(DISTINCT neighbor) AS neighbors" in seen[0]          # Neo4j statement unchanged
    eng = _Engine([{"nid": 1, "nbrs": [2, 3]}, {"nid": 4, "nbrs": [3, 5]}])
    fal, _ = _run(lf._query_keyword, eng, None, {"query": "x"})
    assert fal["nodes"] == neo["nodes"] and fal["summary"] == neo["summary"]                # same nodes, same order, same _match marks
    assert [n["record_id"] for n in fal["nodes"] if n.get("_match")] == ["A", "D"]
    assert all("embedding" not in n for n in fal["nodes"])
    assert "id(n) AS nid, collect(DISTINCT id(neighbor)) AS nbrs" in eng.calls[0][0]
    assert all(len(c[1]["ids"]) <= 2 for c in eng.calls if "id(n) IN $ids" in c[0])


def test_keyword_over_its_size_budget_is_marked(monkeypatch):
    monkeypatch.setattr(lf, "NODE_ANSWER_MAX_BYTES", 100)
    res, _ = _run(lf._query_keyword, _Engine([{"nid": 1, "nbrs": [2, 3, 4, 5]}]), None, {"query": "x"})
    assert res["truncated"] is True and res["truncated_by"] == "size" and len(res["nodes"]) < 5 and "narrow the query" in res["summary"]


# ---- a result that is too large -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("exc,code", [(graph_repo.GraphReplyTooLarge("reply too large (6291999 bytes)"), "RESULT_TOO_LARGE"),
                                      (graph_repo.GraphResultCapReached("a read returned 10000 rows"), "RESULT_LIMIT_REACHED")])
def test_a_too_large_result_is_its_own_answer_not_unavailable(exc, code):
    def boom(*a):
        raise exc
    with mock.patch.object(lf, "_get_neo4j_driver", return_value=object()), mock.patch.dict(lf.SEARCH_HANDLERS, {"traversal": boom}):
        resp = lf._handle_search({"queryStringParameters": {"search_type": "traversal", "project_id": "enceladus", "record_id": "A"}})
    body = json.loads(resp["body"])
    assert resp["statusCode"] == 422 and body["success"] is False
    env = body["error_envelope"]
    assert env["code"] == code and env["retryable"] is False and env["message"] == body["error"]
    assert env["details"]["search_type"] == "traversal" and env["details"]["cause"] == type(exc).__name__
    assert "depth" in env["details"]["hint"] and "edge_type" in env["details"]["hint"] and "GRAPH_UNAVAILABLE" not in json.dumps(body)


def test_any_other_failure_is_still_unavailable_and_retryable():
    def boom(*a):
        raise RuntimeError("down")
    with mock.patch.object(lf, "_get_neo4j_driver", return_value=object()), mock.patch.dict(lf.SEARCH_HANDLERS, {"traversal": boom}):
        resp = lf._handle_search({"queryStringParameters": {"search_type": "traversal", "project_id": "enceladus", "record_id": "A"}})
    env = json.loads(resp["body"])["error_envelope"]
    assert resp["statusCode"] == 503 and env["code"] == "GRAPH_UNAVAILABLE" and env["retryable"] is True


# ---- reading stops when the answer is full or the time is up (ENC-TSK-T87-0P, second round) --------------------------------------------

def _fetch_calls(eng):
    return [c for c in eng.calls if "id(n) IN $ids" in c[0]]


def test_over_the_size_budget_no_further_chunk_is_requested(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    monkeypatch.setattr(lf, "NODE_ANSWER_MAX_BYTES", 150)           # A and B fit (about 110 bytes), C does not
    eng = _Engine([{"nid": i} for i in (1, 2, 3, 4, 5)])
    res, _ = _run(lf._query_traversal, eng, None, {"record_id": "A"})
    assert res["truncated_by"] == "size" and [n["record_id"] for n in res["nodes"]] == ["A", "B"]
    assert len(_fetch_calls(eng)) == 2                              # chunks (1, 2) and (3, 4): the third chunk (5) was never asked for
    full = _Engine([{"nid": i} for i in (1, 2, 3, 4, 5)])
    monkeypatch.setattr(lf, "NODE_ANSWER_MAX_BYTES", 10_000)
    _run(lf._query_traversal, full, None, {"record_id": "A"})
    assert len(_fetch_calls(full)) == 3                             # without a budget all three chunks are read


def test_keyword_over_the_size_budget_stops_reading_the_neighbours(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    monkeypatch.setattr(lf, "NODE_ANSWER_MAX_BYTES", 150)
    eng = _Engine([{"nid": 1, "nbrs": [2, 3, 4, 5]}])
    res, _ = _run(lf._query_keyword, eng, None, {"query": "x"})
    assert res["truncated_by"] == "size" and len(_fetch_calls(eng)) == 2     # ids 1,2 then 3,4: never 5


def test_when_the_time_is_up_the_rest_is_not_read_and_the_answer_says_time(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    monkeypatch.setattr(lf, "NODE_READ_MAX_SECONDS", -1.0)           # already over time after the first chunk
    eng = _Engine([{"nid": i} for i in (1, 2, 3, 4, 5)])
    res, _ = _run(lf._query_traversal, eng, None, {"record_id": "A"})
    assert res["truncated"] is True and res["truncated_by"] == "time" and [n["record_id"] for n in res["nodes"]] == ["A", "B"]
    assert len(_fetch_calls(eng)) == 1 and "narrow depth or edge type" in res["summary"]
    kw = _Engine([{"nid": 1, "nbrs": [2, 3, 4]}])
    res, _ = _run(lf._query_keyword, kw, None, {"query": "x"})
    assert res["truncated_by"] == "time" and len(_fetch_calls(kw)) == 1 and "narrow the query" in res["summary"]


def test_the_statements_are_the_forms_the_plane_proves_and_derive_from_the_neo4j_text():
    forms = lf._FORMS()
    eng = _Engine([{"nid": 1}])
    _run(lf._query_traversal, eng, None, {"record_id": "A", "depth": 2})
    assert eng.calls[0][0] == forms.traversal_ids_cypher(
        "MATCH path = (child)-[:CHILD_OF*1..2]->(start) WHERE start.record_id = $record_id AND start.project_id = $project_id "
        "UNWIND nodes(path) AS n RETURN DISTINCT n")
    assert _fetch_calls(eng)[0][0] == forms.NODES_BY_ENGINE_IDS_CYPHER
    kw = _Engine([{"nid": 1, "nbrs": []}])
    _, seen = _run(lf._query_keyword, object(), [], {"query": "x", "record_type": "task"})
    assert kw is not None and forms.keyword_ids_cypher(seen[0]).count("id(n) AS nid, collect(DISTINCT id(neighbor)) AS nbrs") == 1


def test_the_plane_checks_use_the_reader_statements_with_only_the_label_changed():
    import importlib.util
    path = os.path.join(HERE, "..", "..", "..", "infrastructure", "graph-plane", "graph_plane_ops.py")
    spec = importlib.util.spec_from_file_location("graph_plane_ops_for_0p", path)
    ops = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = ops
    spec.loader.exec_module(ops)
    _, seen = _run(lf._query_keyword, object(), [], {"query": "x", "record_type": "task"})
    assert seen[0].replace("(n:Task)", "(n:IdT)") == ops.ID_READ_KEYWORD
    _, tseen = _run(lf._query_traversal, object(), [], {"record_id": "A", "depth": 2, "edge_type": "RELATED_TO", "direction": "down"})
    assert tseen[0].replace("RELATED_TO", "RELATES_TO") == ops.ID_READ_TRAVERSAL


def test_a_node_deleted_since_the_walk_does_not_make_the_reader_read_every_chunk_or_say_time(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    del_graph = {k: v for k, v in GRAPH.items() if k != 1}
    monkeypatch.setattr(sys.modules[__name__], "GRAPH", del_graph)
    eng = _Engine([{"nid": i} for i in (1, 2, 3, 4, 5)])
    res, _ = _run(lf._query_traversal, eng, None, {"record_id": "A"})
    assert "truncated" not in res and [n["record_id"] for n in res["nodes"]] == ["B", "C", "D", "E"]
    assert len(_fetch_calls(eng)) == 3                                      # each chunk once, none early
    kw = _Engine([{"nid": 1, "nbrs": [2, 3, 4, 5]}])
    res, _ = _run(lf._query_keyword, kw, None, {"query": "x"})
    assert "truncated" not in res and [n["record_id"] for n in res["nodes"]] == ["B", "C", "D", "E"] and len(_fetch_calls(kw)) == 3


def test_a_missing_node_costs_no_further_chunk_at_that_spot(monkeypatch):
    monkeypatch.setattr(lf, "_NODE_FETCH_CHUNK", 2)
    monkeypatch.setattr(sys.modules[__name__], "GRAPH", {k: v for k, v in GRAPH.items() if k != 1})
    eng = _Engine([])
    lazy = lf._LazyNodes(eng, [1, 2, 3, 4, 5])
    assert lazy.get(1) is None and lazy.chunks == 1 and not lazy.timed_out      # the chunk (1, 2) was read; nothing more
    assert lazy.get(2)["record_id"] == "B" and lazy.chunks == 1
    assert lazy.get(5)["record_id"] == "E" and lazy.chunks == 3
