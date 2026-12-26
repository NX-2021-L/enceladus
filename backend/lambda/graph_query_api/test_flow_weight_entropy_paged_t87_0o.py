"""ENC-TSK-T87-0O: the entropy read on the function engine is paged below the engine's row limit and equals the Neo4j statement's."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "graph_sync"))
import flow_weight_entropy as fwe  # noqa: E402
import graph_repo  # noqa: E402

# one small graph: (edge id, from, to, flow_weight or None); edge 9 is a loop; 4 and 7 have the same weight; 8 has none
EDGES = [(3, "A", "B", 1.0), (4, "B", "C", 0.25), (5, "C", "A", 2.5), (7, "A", "C", 0.25), (8, "B", "D", None), (9, "D", "D", 0.75),
         (12, "E", "A", 1.0000004), (13, "A", "E", 1.0000001)]


class _Session:
    """The Neo4j side: the undirected statement returns one row per orientation (a loop once)."""

    def __init__(self, edges):
        self.edges, self.statements = edges, []

    def run(self, cypher, **params):
        self.statements.append(cypher)
        assert cypher == fwe.fetch_flow_weights_cypher() and "->" not in cypher
        rows = []
        for _, a, b, w in self.edges:
            fw = 1.0 if w is None else w
            rows += [{"fw": fw}] * (1 if a == b else 2)
        return rows


class _Engine:
    """The function side: the directed statement, paged by relationship id (>= $after, ORDER BY eid, LIMIT $page)."""

    def __init__(self, edges, cap=10000):
        self.edges, self.cap, self.calls = edges, cap, []

    def result_cap(self):
        return self.cap

    def query(self, cypher, params, read_only=False):
        assert cypher == fwe.FLOW_WEIGHTS_PAGE_CYPHER and read_only is True
        self.calls.append(dict(params))
        rows = [{"eid": e, "fw": (1.0 if w is None else w), "loop": a == b} for e, a, b, w in sorted(self.edges)
                if e >= params["after"]][: params["page"]]
        assert len(rows) < self.cap                       # the engine raises at its cap; a page must never reach it
        return rows


@pytest.mark.parametrize("cap", [10000, 4, 3, 2])
def test_the_paged_directed_read_equals_the_undirected_neo4j_statement_on_the_same_graph(cap):
    neo = fwe.compute_from_session(_Session(EDGES), "enceladus")
    eng = _Engine(EDGES, cap=cap)
    fal = fwe.compute_from_engine(eng, "enceladus")
    assert fal == neo
    assert fal["flow_weight_edge_count"] == 2 * (len(EDGES) - 1) + 1       # every relationship twice, the loop once


def test_a_directed_pattern_alone_would_change_the_count():
    directed = sum(1 for _ in EDGES)
    assert fwe.compute_from_session(_Session(EDGES), "p")["flow_weight_edge_count"] != directed


def test_every_relationship_is_read_once_across_pages_and_the_cursor_moves_past_the_last_id():
    eng = _Engine(EDGES, cap=4)                           # page = cap - 1 = 3
    fwe.compute_from_engine(eng, "enceladus")
    assert [c["after"] for c in eng.calls] == [0, 6, 10]
    assert {c["page"] for c in eng.calls} == {3} and {c["project_id"] for c in eng.calls} == {"enceladus"}


def test_the_statement_for_the_function_engine_is_directed_and_ordered_by_a_unique_id_and_neo4j_keeps_its_own_text():
    assert "(a)-[r]->(b)" in fwe.FLOW_WEIGHTS_PAGE_CYPHER and "id(r) >= $after" in fwe.FLOW_WEIGHTS_PAGE_CYPHER
    assert "ORDER BY eid LIMIT $page" in fwe.FLOW_WEIGHTS_PAGE_CYPHER
    assert fwe.fetch_flow_weights_cypher().startswith("MATCH (a)-[r]-(b) ") and fwe.fetch_flow_weights_cypher().endswith("AS fw")


def test_an_empty_graph_and_a_read_that_fails_do_not_invent_a_result():
    assert fwe.compute_from_engine(_Engine([]), "p") == {"flow_weight_entropy": 0.0, "flow_weight_edge_count": 0}

    class _Failing(_Engine):
        def query(self, *a, **k):
            raise graph_repo.GraphResultCapReached("cut")

    with pytest.raises(graph_repo.GraphResultCapReached):
        fwe.compute_from_engine(_Failing([]), "p")
