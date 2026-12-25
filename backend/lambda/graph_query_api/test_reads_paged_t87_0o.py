"""ENC-TSK-T87-0O: the per-node reads of graph_query_api stay below the function engine's row limit (paged or limited) and are unchanged on Neo4j."""
import os
import sys
from unittest import mock

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import dedup_convergence as dd  # noqa: E402
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Engine(graph_repo.FunctionEngine):
    """A function engine whose engine-side work is a python function; it enforces the row limit as the real one does."""

    def __init__(self, handler, cap=10000):
        super().__init__("fn", "g", client=object())
        self.handler, self.cap, self.calls = handler, cap, []

    def result_cap(self):
        return self.cap

    def query(self, cypher, params=None, read_only=False):
        self.calls.append((cypher, dict(params or {})))
        rows = self.handler(cypher, dict(params or {}))
        if self.cap and len(rows) >= self.cap:
            raise graph_repo.GraphResultCapReached("cut")
        return rows


class _Repo:
    engine_name = "falkordb"

    def __init__(self, engine, session=None):
        self.engine, self._session = engine, session

    def session(self):
        return self._session


# ---- keyword index cold load ---------------------------------------------------------------------------------------------

def _nodes(n):
    return [{"eid": 10 + 3 * i, "rid": "ENC-TSK-%d" % i, "project_id": "enceladus", "labels": ["Task"], "title": "t%d" % i,
             "intent": None, "description": "d", "updated_at": "2026-01-01"} for i in range(n)]


def _kw_handler(nodes, since_seen=None):
    def h(cypher, p):
        assert cypher.count("id(n) >= $after") == 1 and "ORDER BY eid LIMIT $page" in cypher
        if since_seen is not None:
            since_seen.append(p.get("since"))
        return [r for r in nodes if r["eid"] >= p["after"]][: p["page"]]
    return h


def test_the_keyword_load_is_read_in_pages_below_the_limit_and_every_node_once():
    nodes = _nodes(23)
    eng = _Engine(_kw_handler(nodes), cap=6)                 # page = 5
    rows = lf._kw_load_rows(_Repo(eng))
    assert [r["rid"] for r in rows] == [n["rid"] for n in nodes]
    assert [c[1]["after"] for c in eng.calls] == [0, 10 + 3 * 4 + 1, 10 + 3 * 9 + 1, 10 + 3 * 14 + 1, 10 + 3 * 19 + 1]
    assert {c[1]["page"] for c in eng.calls} == {5}


def test_the_default_page_is_500_rows_so_one_reply_stays_under_half_of_the_invoke_limit():
    eng = _Engine(_kw_handler(_nodes(3)))
    lf._kw_load_rows(_Repo(eng))
    assert eng.calls[0][1]["page"] == lf._KW_LOAD_PAGE_ROWS == 500
    # worst case per row: intent 1,000 + description 2,000 characters (graph_sync TEXT_PROJECTION_CAPS) plus a long title and the ids
    worst_row = 1000 + 2000 + 400
    assert 500 * worst_row < 6 * 1024 * 1024 / 2


def test_a_page_whose_reply_is_over_2_mb_halves_the_next_page():
    eng = _Engine(_kw_handler(_nodes(1300)), cap=10000)
    import itertools
    sizes = itertools.chain([3 * 1024 * 1024], itertools.repeat(100))

    orig = eng.query

    def q(cypher, params=None, read_only=False):
        out = orig(cypher, params, read_only)
        eng.last_response_bytes = next(sizes)
        return out
    eng.query = q
    rows = lf._kw_load_rows(_Repo(eng))
    assert len(rows) == 1300 and [c[1]["page"] for c in eng.calls] == [500] + [250] * (len(eng.calls) - 1) and len(eng.calls) == 5


def test_the_refresh_read_keeps_its_since_parameter():
    seen = []
    eng = _Engine(_kw_handler(_nodes(2), seen))
    lf._kw_load_rows(_Repo(eng), "2026-01-01")
    assert seen == ["2026-01-01"] and "n.updated_at > $since" in eng.calls[0][0]


def test_on_neo4j_the_load_statements_are_the_old_ones_byte_for_byte():
    repo = mock.MagicMock()
    repo.engine = object()
    with mock.patch.object(lf._graph_repo, "function_engine_of", return_value=None):
        lf._kw_load_rows(repo)
        lf._kw_load_rows(repo, "S")
    assert repo.query.call_args_list == [mock.call(lf._KW_LOAD_CYPHER.format(since="")),
                                         mock.call(lf._KW_LOAD_CYPHER.format(since="AND n.updated_at > $since "), since="S")]
    assert "id(n)" not in lf._KW_LOAD_CYPHER


# ---- traversal ----------------------------------------------------------------------------------------------------------------

class _Node(dict):
    labels = ["Task"]


class _TravSession:
    def __init__(self, n, seen):
        self.n, self.seen = n, seen

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher, **params):
        self.seen.append((cypher, params))
        return [{"n": _Node(record_id="ENC-TSK-%d" % i)} for i in range(min(self.n, params.get("limit", self.n)))]


def _trav(engine_or_none, n, params=None):
    seen = []
    repo = _Repo(engine_or_none, _TravSession(n, seen))
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=repo):
        return lf._query_traversal(object(), "enceladus", dict({"record_id": "ENC-TSK-1", "depth": 2}, **(params or {}))), seen


def test_traversal_on_the_function_engine_has_a_limit_one_below_the_engines_and_marks_a_reached_limit():
    res, seen = _trav(_Engine(lambda *a: [], cap=10), 50)
    assert seen[0][0].endswith("RETURN DISTINCT n LIMIT $limit") and seen[0][1]["limit"] == 9
    assert res["truncated"] is True and res["limit"] == 9 and len(res["nodes"]) == 9 and "truncated at 9" in res["summary"]
    assert res["query_cypher"].endswith("LIMIT $limit")


def test_traversal_under_the_limit_is_not_marked():
    res, _ = _trav(_Engine(lambda *a: [], cap=10), 4)
    assert "truncated" not in res and len(res["nodes"]) == 4


def test_traversal_on_neo4j_is_unchanged_the_statement_has_no_limit_and_the_reply_no_new_field():
    res, seen = _trav(object(), 50)
    assert seen[0][0].endswith("RETURN DISTINCT n") and "limit" not in seen[0][1]
    assert set(res) == {"nodes", "edges", "paths", "summary", "query_cypher"} and len(res["nodes"]) == 50


# ---- giant-component hop -------------------------------------------------------------------------------------------------------

class _Session:
    def __init__(self, graph):
        self.graph = graph

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher, **params):
        if "RETURN n.record_id AS seed" in cypher:
            return [{"seed": "N0", "d": 3}]
        assert "RETURN DISTINCT b.record_id AS nbr" in cypher and "ORDER BY" not in cypher     # the Neo4j hop statement, unchanged
        return [{"nbr": b} for a in params["frontier"] for b in self.graph.get(a, [])]


GRAPH = {"N0": ["N1", "N2", "N3", "N4", "N5"], "N1": ["N0", "N6", "N7"], "N2": ["N0", "N7", "N8"], "N5": ["N9", "N10", "N0"]}


def _hop_handler(cypher, p):
    assert "b.record_id > $after" in cypher and "ORDER BY nbr LIMIT $page" in cypher
    found = sorted({b for a in p["frontier"] for b in GRAPH.get(a, []) if b > p["after"]})
    return [{"nbr": b} for b in found][: p["page"]]


@pytest.mark.parametrize("cap", [10000, 4, 3])
def test_the_hop_read_in_pages_gives_the_same_component_as_the_single_statement(cap):
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=_Repo(object(), _Session(GRAPH))):
        neo = lf._laplacian_giant_component_sample(object(), "enceladus", 50)
    eng = _Engine(_hop_handler, cap=cap)
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=_Repo(eng, _Session(GRAPH))):
        fal = lf._laplacian_giant_component_sample(object(), "enceladus", 50)
    assert set(fal["ids"]) == set(neo["ids"]) and fal["component_size"] == neo["component_size"] == 11
    assert fal["ids"][0] == "N0"
    assert all(len(c[1]["frontier"]) > 0 and c[1]["page"] == min(lf.LAPLACIAN_HOP_PAGE, cap - 1) for c in eng.calls)


# ---- dedup node sets -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cap", [10000, 4, 3])
def test_the_dedup_node_read_in_pages_returns_every_id_once(cap):
    ids = sorted("ENC-TSK-%03d" % i for i in range(11))

    def h(cypher, p):
        assert "n.record_id > $after" in cypher and "RETURN DISTINCT n.record_id AS rid ORDER BY rid LIMIT $page" in cypher
        return [{"rid": r} for r in ids if r > p["after"]][: p["page"]]
    eng = _Engine(h, cap=cap)
    got = [r["rid"] for r in dd._node_rows_paged(eng, "Task", "enceladus")]
    assert got == ids
    assert "`Task`" in eng.calls[0][0] and eng.calls[0][1]["after"] == ""


def test_the_neo4j_dedup_node_statement_is_unchanged():
    assert dd._NODES_CYPHER.format(label="Task").endswith("RETURN n.record_id AS rid") and "ORDER BY" not in dd._NODES_CYPHER
