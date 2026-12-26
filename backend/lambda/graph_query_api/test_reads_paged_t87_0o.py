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


def test_the_first_page_is_1000_rows_and_even_the_worst_row_keeps_it_under_the_reply_rule():
    eng = _Engine(_kw_handler(_nodes(3)))
    lf._kw_load_rows(_Repo(eng))
    assert eng.calls[0][1]["page"] == lf._KW_LOAD_PAGE_ROWS == 1000
    # worst case per row: intent 1,000 + description 2,000 characters (graph_sync TEXT_PROJECTION_CAPS) plus a long title and the ids
    worst_row = 1000 + 2000 + 400
    assert 1000 * worst_row < lf._KW_LOAD_PAGE_BYTES


def _sized(eng, per_row_bytes):
    orig = eng.query

    def q(cypher, params=None, read_only=False):
        out = orig(cypher, params, read_only)
        eng.last_response_bytes = per_row_bytes * len(out)
        return out
    eng.query = q


def test_the_next_pages_are_sized_from_the_bytes_per_row_and_the_same_rows_come_back_in_far_fewer_pages():
    nodes = _nodes(7900)                                   # about the gamma graph
    eng = _Engine(_kw_handler(nodes), cap=None)
    _sized(eng, 700)                                       # 700 bytes per row: a page of 5,100 rows would fit, the maximum is 2,500
    rows = lf._kw_load_rows(_Repo(eng))
    assert [r["rid"] for r in rows] == [n["rid"] for n in nodes]
    pages = [c[1]["page"] for c in eng.calls]
    assert pages[0] == 1000 and pages[1:] == [2500] * (len(pages) - 1) and len(pages) == 4      # was 16 pages of 500
    heavy = _Engine(_kw_handler(nodes), cap=None)
    _sized(heavy, 3400)                                    # long descriptions: 4,500,000 * 0.8 / 3,400 = 1,058 rows
    rows = lf._kw_load_rows(_Repo(heavy))
    assert len(rows) == 7900 and [c[1]["page"] for c in heavy.calls][1:] == [1058] * (len(heavy.calls) - 1)
    assert all(p * 3400 <= lf._KW_LOAD_PAGE_BYTES for p in [c[1]["page"] for c in heavy.calls])


def test_a_page_the_function_refuses_as_too_large_is_read_again_at_half_the_rows():
    nodes = _nodes(300)
    eng = _Engine(_kw_handler(nodes), cap=None)
    orig = eng.query
    state = {"refused": 0}

    def q(cypher, params=None, read_only=False):
        if params["page"] > 400 and state["refused"] < 1:
            state["refused"] += 1
            eng.calls.append((cypher, dict(params)))
            raise graph_repo.GraphReplyTooLarge("too large")
        return orig(cypher, params, read_only)
    eng.query = q
    rows = lf._kw_load_rows(_Repo(eng))
    assert [r["rid"] for r in rows] == [n["rid"] for n in nodes]
    assert [c[1]["page"] for c in eng.calls][:2] == [1000, 500]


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


# ---- ENC-TSK-T87-1G: the seed of the giant-component sample names the relationship on the function engine only -----------------------

class _RecordingSession(_Session):
    seeds = []

    def run(self, cypher, **params):
        if "RETURN n.record_id AS seed" in cypher:
            _RecordingSession.seeds.append(cypher)
        return super().run(cypher, **params)


def test_the_seed_names_and_counts_the_relationship_on_the_function_engine_and_the_neo4j_text_is_unchanged():
    _RecordingSession.seeds = []
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=_Repo(object(), _RecordingSession(GRAPH))):
        lf._laplacian_giant_component_sample(object(), "enceladus", 50)
    neo4j_seed = _RecordingSession.seeds[-1]
    assert neo4j_seed == ("MATCH (n)-[]-(m) WHERE n.project_id = $project_id AND m.project_id = $project_id "
                          "AND coalesce(n.is_placeholder, false) = false AND coalesce(m.is_placeholder, false) = false "
                          "AND n.record_id IS NOT NULL RETURN n.record_id AS seed, count(m) AS d ORDER BY d DESC, seed LIMIT 1")
    eng = _Engine(_hop_handler, cap=10000)
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=_Repo(eng, _RecordingSession(GRAPH))):
        lf._laplacian_giant_component_sample(object(), "enceladus", 50)
    fal = _RecordingSession.seeds[-1]
    assert "-[r]-" in fal and "count(r) AS d" in fal and "count(m)" not in fal and "-[]-" not in fal


def test_the_reader_form_is_the_plane_form_of_read_compare_r05():
    import importlib.util
    import pathlib
    import falkordb_forms as ff
    ops_path = pathlib.Path(__file__).resolve().parents[3] / "infrastructure" / "graph-plane" / "graph_plane_ops.py"
    spec = importlib.util.spec_from_file_location("graph_plane_ops_for_1f", ops_path)
    ops = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ops)
    assert ff.LAPLACIAN_SEED_CYPHER == ops.R05_FALKORDB_FORM
