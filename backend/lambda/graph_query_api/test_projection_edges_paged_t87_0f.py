"""ENC-TSK-T87-0F: the projection edge load runs paged through the function engine, and unchanged on every other engine."""
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import inproc_ppr  # noqa: E402


class _Lambda:
    def __init__(self, n_edges, cap=-1):
        self.edges = [(i * 3 + 1, "S%d" % i, "D%d" % i, "RELATED_TO", 1.0) for i in range(n_edges)]   # engine ids are not 0..n-1
        self.cap = cap
        self.queries = []

    def invoke(self, FunctionName, InvocationType, Payload):
        p = json.loads(Payload)
        if p["op"] == "health":
            body = {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": self.cap}}
        else:
            self.queries.append(p)
            assert "id(r) >= $after" in p["cypher"] and "LIMIT $page" in p["cypher"]
            rows = [[e[0], e[1], e[2], e[3], e[4]] for e in self.edges if e[0] >= p["params"]["after"]][: p["params"]["page"]]
            body = {"header": ["eid", "src", "dst", "t", "fw"], "rows": rows}
        return {"Payload": io.BytesIO(json.dumps(body).encode())}


class _Repo:
    def __init__(self, engine):
        self.engine = engine


def _drv(lam):
    return _Repo(graph_repo.FunctionEngine("fn", "g", client=lam))


def test_every_edge_is_read_exactly_once_across_pages_and_the_cursor_advances_past_the_last_id(monkeypatch):
    monkeypatch.setattr(inproc_ppr, "EDGE_PAGE_SIZE", 4)
    lam = _Lambda(10)
    monkeypatch.setattr(graph_repo, "as_repository", lambda h: h)
    rows = inproc_ppr._load_edges(_drv(lam), "enceladus", ["RELATED_TO", "CHILD_OF"], "flow_weight")
    assert [r[0] for r in rows] == ["S%d" % i for i in range(10)] and len(set(rows)) == 10
    assert [q["params"]["after"] for q in lam.queries] == [0, 11, 23]            # last id of a page + 1; the first page starts at 0
    assert "RELATED_TO|CHILD_OF" in lam.queries[0]["cypher"] and "coalesce(r.flow_weight, 1.0)" in lam.queries[0]["cypher"]


def test_a_page_is_kept_below_the_engines_row_cap_and_an_edge_load_never_returns_a_cut_list(monkeypatch):
    lam = _Lambda(10, cap=4)
    monkeypatch.setattr(graph_repo, "as_repository", lambda h: h)
    rows = inproc_ppr._load_edges(_drv(lam), "p", ["RELATED_TO"], "flow_weight")
    assert len(rows) == 10 and {q["params"]["page"] for q in lam.queries} == {3}


def test_a_flow_property_or_edge_type_that_is_not_a_name_is_refused(monkeypatch):
    monkeypatch.setattr(graph_repo, "as_repository", lambda h: h)
    for types, prop in ((["RELATED_TO) DETACH DELETE (x"], "flow_weight"), (["RELATED_TO"], "flow_weight, 1) DELETE (r")):
        with pytest.raises(ValueError):
            inproc_ppr._load_edges(_drv(_Lambda(1)), "p", types, prop)


def test_on_any_other_engine_the_statement_is_the_pre_seam_one(monkeypatch):
    seen = []

    class _S:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, cypher, **kw):
            seen.append(cypher)
            return [{"src": "a", "dst": "b", "t": "RELATED_TO", "fw": 1.0}]

    class _R:
        engine = object()

        def session(self):
            return _S()
    monkeypatch.setattr(graph_repo, "as_repository", lambda h: _R())
    assert inproc_ppr._load_edges(object(), "p", ["RELATED_TO"], "flow_weight") == [("a", "b", "RELATED_TO", 1.0)]
    assert "id(r)" not in seen[0] and "LIMIT" not in seen[0]
