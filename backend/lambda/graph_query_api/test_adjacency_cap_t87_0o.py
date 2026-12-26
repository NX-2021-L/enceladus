"""ENC-TSK-T87-0O: adjacency page size below the function engine's row limit, said in the reply; the entropy enrichment says why it is missing."""
import os
import sys
from unittest import mock

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Single:
    def __init__(self, v):
        self.v = v

    def single(self):
        return {"c": self.v}


class _Session:
    def __init__(self, edges, seen):
        self.edges, self.seen = edges, seen

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher, **params):
        if "RETURN count(n) AS c" in cypher:
            return _Single(5)
        if "RETURN count(DISTINCT" in cypher:
            return _Single(len(self.edges))
        if "RETURN s, t" in cypher:
            self.seen.append(params["limit"])
            return [{"s": s, "t": t} for s, t in self.edges[params["offset"]:params["offset"] + params["limit"]]]
        raise AssertionError(cypher)


class _Engine(graph_repo.FunctionEngine):
    def __init__(self, cap=10000, fail=None):
        super().__init__("fn", "g", client=object())
        self.cap, self.fail = cap, fail

    def result_cap(self):
        return self.cap

    def query(self, cypher, params=None, read_only=False):
        if self.fail:
            raise self.fail
        if params["after"] > 0:
            return []
        return [{"eid": 1, "fw": 1.0, "loop": False}, {"eid": 2, "fw": 0.5, "loop": False}]


class _Repo:
    engine_name = "falkordb"

    def __init__(self, engine, edges, seen):
        self.engine = engine
        self._edges, self._seen = edges, seen

    def session(self):
        return _Session(self._edges, self._seen)


def _run(engine, params, edges=(("A", "B"), ("A", "C"))):
    seen = []
    repo = _Repo(engine, list(edges), seen)
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=repo), \
            mock.patch.object(lf, "_recent_spurious_attractor_rate", return_value=None):
        return lf._query_adjacency(object(), "enceladus", params), seen


def test_on_the_function_engine_a_page_at_the_limit_is_clamped_to_one_below_and_the_reply_says_so():
    res, seen = _run(_Engine(cap=10000), {"offset": 0, "limit": 20000})
    assert seen == [9999] and res["limit"] == 9999 and res["limit_requested"] == 20000 and res["page_clamped"] is True
    assert res["returned"] == 2 and res["has_more"] is False and res["next_offset"] is None


def test_a_page_of_exactly_the_limit_is_clamped_too_and_a_smaller_one_is_not():
    res, seen = _run(_Engine(cap=10000), {"offset": 0, "limit": 10000})
    assert seen == [9999] and res["page_clamped"] is True
    res, seen = _run(_Engine(cap=10000), {"offset": 0, "limit": 9999})
    assert seen == [9999] and "limit_requested" not in res and "page_clamped" not in res
    res, seen = _run(_Engine(cap=10000), {"offset": 0, "limit": 5000})
    assert seen == [5000] and res["limit"] == 5000 and "page_clamped" not in res


def test_a_full_clamped_page_continues_from_the_rows_really_returned():
    edges = [("A%d" % i, "B%d" % i) for i in range(6)]
    res, seen = _run(_Engine(cap=4), {"offset": 0, "limit": 20}, edges)
    assert seen == [3] and res["returned"] == 3 and res["has_more"] is True and res["next_offset"] == 3 and res["limit"] == 3


def test_on_neo4j_nothing_changes_the_limit_is_what_was_asked_and_no_field_is_added():
    seen = []

    class _Neo:
        engine_name = "neo4j"

        def session(self):
            return _Session([("A", "B")], seen)

    with mock.patch.object(lf._graph_repo, "as_repository", return_value=_Neo()), \
            mock.patch.object(lf, "_recent_spurious_attractor_rate", return_value=None):
        res = lf._query_adjacency(object(), "enceladus", {"offset": 0, "limit": 20000})
    assert seen == [20000] and res["limit"] == 20000
    assert "limit_requested" not in res and "page_clamped" not in res


def test_the_entropy_enrichment_is_paged_on_the_function_engine_and_present_when_it_works():
    res, _ = _run(_Engine(), {"offset": 0, "limit": 10})
    assert res["flow_weight_edge_count"] == 4 and 0.0 <= res["flow_weight_entropy"] <= 1.0
    assert "flow_weight_entropy_unavailable" not in res


def test_when_the_enrichment_cannot_be_computed_the_reply_names_why():
    res, _ = _run(_Engine(fail=graph_repo.GraphResultCapReached("a read returned 10000 rows")), {"offset": 0, "limit": 10})
    assert "flow_weight_entropy" not in res and "flow_weight_edge_count" not in res
    assert res["flow_weight_entropy_unavailable"].startswith("GraphResultCapReached: a read returned 10000 rows")
    assert res["returned"] == 2 and res["node_count"] == 5          # the page itself is still answered
