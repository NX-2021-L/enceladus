"""ENC-TSK-T87-0F: the function-backed engine in the seam, against a fake function (no AWS, no engine)."""
import io
import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import graph_repo  # noqa: E402


class FakeLambda:
    """boto3 lambda client stand-in: one handler(op, payload) -> body dict (or raises / returns a FunctionError reply)."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def invoke(self, FunctionName, InvocationType, Payload):
        payload = json.loads(Payload)
        self.calls.append((FunctionName, payload))
        out = self.handler(payload["op"], payload)
        if isinstance(out, tuple) and out[0] == "function_error":
            return {"FunctionError": "Unhandled", "Payload": io.BytesIO(out[1].encode())}
        return {"Payload": io.BytesIO(json.dumps(out).encode())}


def engine(handler, **kw):
    cl = FakeLambda(handler)
    return graph_repo.FunctionEngine("fn-gamma", "enceladus", client=cl, **kw), cl


NODE = {"$graph": "node", "id": 7, "labels": ["Task"], "properties": {"record_id": "ENC-TSK-1", "title": "t"}}
NODE2 = {"$graph": "node", "id": 9, "labels": ["Issue"], "properties": {"record_id": "ENC-ISS-1"}}
REL = {"$graph": "relationship", "id": 3, "type": "RELATED_TO", "properties": {"weight": 0.5}, "start": 7, "end": 9}


def test_plain_rows_and_counters_and_read_only_flag():
    def h(op, p):
        if op == "health":
            return {"ok": True}
        assert op == "query" and p["graph"] == "enceladus" and p["read_only"] is True
        return {"header": [[1, "rid"], [1, "n"]], "rows": [["A", 1], ["B", 2]],
                "counters": {"nodes_created": 2, "properties_set": 5}}
    e, cl = engine(h)
    assert e.query("MATCH (n) RETURN n", {"x": 1}, read_only=True) == [{"rid": "A", "n": 1}, {"rid": "B", "n": 2}]
    res = e.execute("MATCH (n) RETURN n", None, read_only=True)
    assert (res.counters.nodes_created, res.counters.properties_set, res.nodes_deleted) == (2, 5, 0)
    assert [c[1]["params"] for c in cl.calls if c[1]["op"] == "query"][0] == {"x": 1}


def test_graph_values_are_rebuilt_with_ids_and_a_path_is_joined_by_id():
    def h(op, p):
        return {"header": ["n", "r", "p", "v", "m"], "rows": [[
            NODE, REL, {"$graph": "path", "nodes": [NODE, NODE2], "relationships": [REL]}, [0.5, 0.25],
            {"kind": "node", "labels": ["not", "a", "node"]}]]}
    row = engine(h)[0].query("RETURN 1")[0]
    assert row["n"].labels == ["Task"] and row["n"].id == 7 and row["n"]["title"] == "t"
    assert (row["r"].type, row["r"].id, row["r"].start_node, row["r"].end_node) == ("RELATED_TO", 3, 7, 9)
    path = row["p"]
    assert [n.id for n in path.nodes] == [7, 9] and len(path) == 1
    assert path.relationships[0].start_node is path.nodes[0] and path.relationships[0].end_node is path.nodes[1]
    assert row["v"] == [0.5, 0.25]                                   # vectors stay lists of floats
    assert row["m"] == {"kind": "node", "labels": ["not", "a", "node"]}   # a map with kind=node is only a map
    assert not hasattr(row["m"], "labels")


def test_transaction_returns_one_row_list_per_statement_and_an_error_keeps_the_index():
    seen = {}

    def h(op, p):
        seen.update(p)
        return {"results": [{"header": ["a"], "rows": [[1]]}, {"header": ["b"], "rows": []}]}
    e, _ = engine(h)
    assert e.transaction([("RETURN 1 AS a", {}), ("RETURN 2 AS b", {"x": 2})]) == [[{"a": 1}], []]
    assert seen["statements"][1] == {"query": "RETURN 2 AS b", "params": {"x": 2}}
    assert e.transaction([]) == []
    bad, _ = engine(lambda op, p: {"error": "boom", "failed_index": 1})
    with pytest.raises(graph_repo.GraphFunctionError) as exc:
        bad.transaction([("A", {}), ("B", {})])
    assert "statement 1" in str(exc.value)
    short, _ = engine(lambda op, p: {"results": [{"header": [], "rows": []}]})
    with pytest.raises(graph_repo.GraphFunctionError):
        short.transaction([("A", {}), ("B", {})])


def test_module_version_config_and_ping_come_from_health():
    n = {"calls": 0}

    def h(op, p):
        assert op == "health"
        n["calls"] += 1
        return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 10000, "TIMEOUT_DEFAULT": 10000}}
    e, _ = engine(h)
    assert e.module_version() == 60003 and e.graph_config("RESULTSET_SIZE") == 10000 and e.result_cap() == 10000 and e.graph_config("NOPE") is None
    assert n["calls"] == 1                                             # read once
    e.ping()
    assert n["calls"] == 2
    unknown, _ = engine(lambda op, p: {"ok": True})
    assert unknown.module_version() is None and unknown.result_cap() == 10000       # unknown: the engine default is checked against


def test_a_too_large_reply_raises_and_is_never_cut():
    e, _ = engine(lambda op, p: {"error": "reply_too_large", "bytes": 7000000})
    with pytest.raises(graph_repo.GraphReplyTooLarge):
        e.query("MATCH (n) RETURN n")
    e2, _ = engine(lambda op, p: ("function_error", "Response payload size exceeded maximum allowed payload size (6291556 bytes)"))
    with pytest.raises(graph_repo.GraphReplyTooLarge):
        e2.query("MATCH (n) RETURN n")
    e3, _ = engine(lambda op, p: ("function_error", '{"errorMessage": "Task timed out after 30.00 seconds"}'))
    with pytest.raises(graph_repo.GraphFunctionError):
        e3.query("MATCH (n) RETURN n")


def test_the_client_never_retries_and_times_out_under_the_function_limit():
    seen = {}

    class _B:
        @staticmethod
        def client(name, config=None, **kw):
            seen["cfg"] = config
            return FakeLambda(lambda op, p: {})
    fake = types.ModuleType("boto3")
    fake.client = _B.client
    sys.modules["boto3"] = fake
    try:
        e = graph_repo.FunctionEngine("fn", "g")
        e.query("RETURN 1")
    finally:
        del sys.modules["boto3"]
    assert seen["cfg"].retries["total_max_attempts"] == 1
    assert seen["cfg"].read_timeout == graph_repo.FUNCTION_CALL_TIMEOUT_S <= 15


# ---- selection by the caller's settings, and the repository overrides ----

class FakeRepo(graph_repo.GraphRepository):
    engine_name = "falkordb"

    def __init__(self, handle, **kw):
        self.engine = handle
        self.flushed = 0

    def flush(self):
        self.flushed += 1


def _fake_layer(monkeypatch):
    seen = {}
    layer = types.ModuleType("falkordb_graph_adapter")
    layer.bind_repository = lambda handle, **kw: seen.update(bind=(handle, kw)) or FakeRepo(handle)
    layer.open_repository = lambda creds, **kw: seen.update(open=(creds, kw)) or "direct"
    monkeypatch.setitem(sys.modules, "falkordb_graph_adapter", layer)
    return seen


def test_the_function_engine_is_selected_only_by_the_falkordb_stage_and_the_function_settings(monkeypatch):
    seen = _fake_layer(monkeypatch)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.delenv("FALKORDB_FUNCTION_NAME", raising=False)
    monkeypatch.delenv("GRAPH_DUAL_WRITE_GRAPH", raising=False)
    assert graph_repo.open_repository({"FALKORDB_URL": "u"}) == "direct"          # no function setting: the layer's own way
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    seen.clear()
    with pytest.raises(graph_repo.GraphEngineUnavailable) as exc:              # a function without a graph key is a wrong setting
        graph_repo.open_repository({"FALKORDB_URL": "u"})
    assert "GRAPH_DUAL_WRITE_GRAPH" in str(exc.value) and "open" not in seen
    monkeypatch.setenv("GRAPH_DUAL_WRITE_GRAPH", "enceladus")
    repo = graph_repo.open_repository({})
    assert isinstance(seen["bind"][0], graph_repo.FunctionEngine) and seen["bind"][0].graph == "enceladus"
    assert isinstance(repo, graph_repo._FunctionRepositoryMixin) and isinstance(repo, FakeRepo)
    # bind_repository over the engine handle gets the same overrides; over any other handle it does not
    assert isinstance(graph_repo.bind_repository(seen["bind"][0]), graph_repo._FunctionRepositoryMixin)
    assert not isinstance(graph_repo.bind_repository("H"), graph_repo._FunctionRepositoryMixin)


@pytest.mark.parametrize("stage", ["neo4j", "dual-write"])
def test_the_stages_neo4j_and_dual_write_never_reach_the_function_engine(monkeypatch, stage):
    seen = _fake_layer(monkeypatch)
    monkeypatch.setenv("GRAPH_ENGINE", stage)
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    monkeypatch.setenv("GRAPH_DUAL_WRITE_GRAPH", "enceladus")
    fake_neo = types.ModuleType("neo4j")
    fake_neo.GraphDatabase = types.SimpleNamespace(driver=lambda *a, **k: object())
    monkeypatch.setitem(sys.modules, "neo4j", fake_neo)
    repo = graph_repo.open_repository({"NEO4J_URI": "x", "NEO4J_PASSWORD": "p"})
    assert "bind" not in seen and "open" not in seen
    assert isinstance(repo, graph_repo.Neo4jRepository)


def _neighbors_handler(pages, health=None, rows_by_after=None):
    """Fake function for vector_neighbors: the cursor statement lists the page ids, the page statement lists the pairs."""
    log = []

    def h(op, p):
        if op == "health":
            return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 10000, "TIMEOUT_DEFAULT": 10000}} if health is None else health
        q = p["cypher"]
        params = p["params"]
        log.append((q, params))
        after = params["after"]
        if "RETURN n.record_id AS rid" in q:
            ids = [i for i in pages if i > after][: params["page"]]
            return {"header": ["rid"], "rows": [[i] for i in ids]}
        assert "LIMIT" not in q and "<= $last" in q and "page" not in params   # the border, not a limit
        ids = [i for i in pages if after < i <= params["last"]]
        rows = [[i, "B" + i, 0.9, "t", "t2"] for i in ids if (rows_by_after is None or i in rows_by_after)]
        return {"header": ["a", "b", "score", "a_ts", "b_ts"], "rows": rows}
    return h, log


def _repo(handler):
    e, cl = engine(handler)
    return FakeRepo(e), cl


def test_vector_neighbors_runs_one_statement_per_page_and_no_embedding_leaves_the_engine():
    ids = ["T%03d" % i for i in range(450)]
    h, log = _neighbors_handler(ids)
    repo, cl = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    out = repo.vector_neighbors("Task", "embedding", 25, 0.8, project_id="enceladus")
    assert len(out) == 450 and out[0]["a"] == "T000" and out[0]["b"] == "BT000" and out[0]["score"] == 0.9
    page_calls = [(q, p) for q, p in log if "queryNodes" in q]
    assert len(page_calls) == 3                                        # 450 nodes, 200 per page
    q, p = page_calls[0]
    assert "db.idx.vector.queryNodes('Task', 'embedding', $fetch, n.embedding)" in q
    assert "RETURN n.embedding" not in q and "AS embedding" not in q
    assert (p["k"], p["fetch"], p["thr"]) == (25, 145, 0.8) and p["last"] == "T199"
    assert [p["after"] for _, p in page_calls] == ["", "T199", "T399"]   # the cursor is the last id of the page
    assert repo.flushed == 1


def test_a_page_is_kept_under_the_engines_result_cap():
    h, log = _neighbors_handler(["T%03d" % i for i in range(30)], health={"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 100}})
    repo, _ = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    repo.vector_neighbors("Task", "embedding", 25, 0.8, project_id="p")
    assert {p["page"] for q, p in log if "RETURN n.record_id AS rid" in q} == {3}      # (100 - 1) // k 25: a page stays below the cap


def test_a_page_without_pairs_still_advances_the_cursor():
    ids = ["T%03d" % i for i in range(250)]
    h, log = _neighbors_handler(ids, rows_by_after=set())             # nothing passes the threshold
    repo, _ = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    assert repo.vector_neighbors("Task", "embedding", 5, 0.99, project_id="p") == []
    assert len([1 for q, p in log if "queryNodes" in q]) == 2


def test_vector_neighbors_refuses_an_old_or_unknown_engine_and_a_bad_name():
    for health in ({"module_version": 40200}, {}):
        h, _ = _neighbors_handler(["A"], health=health)
        repo, _ = _repo(h)
        repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
        with pytest.raises(graph_repo.UnsupportedOnEngine):
            repo.vector_neighbors("Task", "embedding", 5, 0.5, project_id="p")
    h, _ = _neighbors_handler(["A"])
    repo, _ = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    with pytest.raises(ValueError):
        repo.vector_neighbors("Task`) DETACH DELETE (n", "embedding", 5, 0.5, project_id="p")
    assert repo.vector_neighbors("Task", "embedding", 0, 0.5, project_id="p") == []


def test_a_budget_that_runs_out_raises_and_never_returns_a_partial_result():
    import time
    h, _ = _neighbors_handler(["T%03d" % i for i in range(450)])
    repo, _ = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    with pytest.raises(graph_repo.GraphPageBudgetExceeded):
        repo.vector_neighbors("Task", "embedding", 25, 0.8, project_id="p", deadline=time.perf_counter() - 1)


def test_health_and_verify_connectivity_go_to_op_health():
    calls = []

    def h(op, p):
        calls.append(op)
        if len(calls) == 3:
            return ("function_error", "down")
        return {"ok": True}
    repo, _ = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    repo.verify_connectivity()
    assert repo.health()["healthy"] is True
    bad = repo.health()
    assert bad["healthy"] is False and "down" in bad["error"] and calls == ["health", "health", "health"]


def test_paged_rows_walks_pages_by_cursor_and_stops_on_a_short_page():
    data = ["E%03d" % i for i in range(7)]

    def h(op, p):
        if op == "health":
            return {"ok": True}
        ids = [i for i in data if i > p["params"]["after"]][:3]
        return {"header": ["eid"], "rows": [[i] for i in ids]}
    e, cl = engine(h)
    pages = list(graph_repo.paged_rows(e, "Q", {}, cursor_param="after", cursor_column="eid", page_size=3, start=""))
    assert [len(x) for x in pages] == [3, 3, 1] and len([c for c in cl.calls if c[1]["op"] == "query"]) == 3
    import time
    with pytest.raises(graph_repo.GraphPageBudgetExceeded):
        list(graph_repo.paged_rows(e, "Q", {}, cursor_param="after", cursor_column="eid", page_size=3,
                                   start="", deadline=time.perf_counter() - 1))


def test_a_read_that_reaches_the_result_cap_raises_instead_of_returning_a_cut_list():
    def h(op, p):
        if op == "health":
            return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 3}}
        return {"header": ["a"], "rows": [[1], [2], [3]]}
    e, _ = engine(h)
    with pytest.raises(graph_repo.GraphResultCapReached):
        e.query("MATCH (n) RETURN n.a AS a")
    ok, _ = engine(lambda op, p: {"header": ["a"], "rows": [[1], [2]]} if op == "query" else {"ok": True, "config": {"RESULTSET_SIZE": 3}})
    assert len(ok.query("RETURN 1")) == 2
    unlimited, _ = engine(lambda op, p: {"header": ["a"], "rows": [[i] for i in range(50)]} if op == "query" else {"ok": True, "config": {"RESULTSET_SIZE": -1}})
    assert len(unlimited.query("RETURN 1")) == 50 and unlimited.result_cap() is None       # -1 = unlimited


def test_the_result_cap_and_page_size_settings(monkeypatch):
    e, _ = engine(lambda op, p: {"ok": True})
    assert e.result_cap() == 10000                                  # unknown: the engine default
    monkeypatch.setenv("GRAPH_FUNCTION_RESULT_CAP", "500")
    assert e.result_cap() == 500
    h, log = _neighbors_handler(["T%03d" % i for i in range(30)], health={"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": -1}})
    repo, _ = _repo(h)
    repo.__class__ = type("R", (graph_repo._FunctionRepositoryMixin, FakeRepo), {})
    monkeypatch.setenv("GRAPH_FUNCTION_PAGE_SIZE", "7")
    repo.vector_neighbors("Task", "embedding", 5, 0.5, project_id="p")
    assert {p["page"] for q, p in log if "RETURN n.record_id AS rid" in q} == {7}


def test_a_failed_transaction_statement_raises_with_its_index():
    e, _ = engine(lambda op, p: {"results": [{"header": [], "rows": []}, {"error": "bad statement"}], "failed_index": 1})
    with pytest.raises(graph_repo.GraphFunctionError) as exc:
        e.transaction([("A", {}), ("B", {})])
    assert "statement 1" in str(exc.value)


def test_a_function_name_without_a_graph_key_raises(monkeypatch):
    monkeypatch.delenv("FALKORDB_GRAPH", raising=False)
    monkeypatch.delenv("GRAPH_DUAL_WRITE_GRAPH", raising=False)
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    with pytest.raises(graph_repo.GraphEngineUnavailable) as exc:
        graph_repo.function_engine_from_env({})
    assert "GRAPH_DUAL_WRITE_GRAPH" in str(exc.value)


def test_a_graph_key_without_a_function_name_goes_the_direct_way_only_with_the_url(monkeypatch):
    monkeypatch.delenv("FALKORDB_FUNCTION_NAME", raising=False)
    monkeypatch.delenv("FALKORDB_URL", raising=False)
    monkeypatch.setenv("GRAPH_DUAL_WRITE_GRAPH", "enceladus")
    with pytest.raises(graph_repo.GraphEngineUnavailable):
        graph_repo.function_engine_from_env({})                                  # graph key alone: neither way is usable
    assert graph_repo.function_engine_from_env({"FALKORDB_URL": "redis://h"}) is None   # the kit's direct connection
    monkeypatch.setenv("FALKORDB_URL", "redis://h")
    assert graph_repo.function_engine_from_env({}) is None
    monkeypatch.delenv("FALKORDB_URL")
    monkeypatch.delenv("GRAPH_DUAL_WRITE_GRAPH")
    assert graph_repo.function_engine_from_env({}) is None                       # neither set: not a function setup


def test_a_transaction_reply_with_a_failed_index_or_a_failed_entry_raises_never_looks_successful():
    e, _ = engine(lambda op, p: {"failed_index": 0, "results": [{"header": [], "rows": []}]})
    with pytest.raises(graph_repo.GraphFunctionError):
        e.transaction([("A", {})])
    e2, _ = engine(lambda op, p: {"results": [{"error": "constraint"}]})
    with pytest.raises(graph_repo.GraphFunctionError):
        e2.transaction([("A", {})])


def test_paged_rows_refuses_a_missing_start_and_a_page_cut_by_the_cap_raises():
    e, _ = engine(lambda op, p: {"ok": True})
    with pytest.raises(ValueError):
        list(graph_repo.paged_rows(e, "Q", {}, cursor_param="after", cursor_column="eid", page_size=3, start=None))

    def h(op, p):
        if op == "health":
            return {"ok": True, "config": {"RESULTSET_SIZE": 3}}
        return {"header": ["eid"], "rows": [["a"], ["b"], ["c"]]}       # a page of 3 under cap 3: cut, not the last page
    capped, _ = engine(h)
    with pytest.raises(graph_repo.GraphResultCapReached):
        list(graph_repo.paged_rows(capped, "Q", {}, cursor_param="after", cursor_column="eid", page_size=10, start=""))


def test_the_default_call_timeout_is_under_the_engines_statement_limit_plus_margin():
    assert graph_repo.FUNCTION_CALL_TIMEOUT_S == 15.0


SAMPLES = os.path.join(os.path.dirname(__file__), "..", "..", "..", "infrastructure", "graph-plane", "graph-function-samples.json")


def test_the_shared_sample_file_round_trips_through_the_engine():
    """One sample file, used by both sides (the function's tests and this one): a difference shows in a test, not on gamma."""
    by_name = {c["name"]: c for c in json.load(open(SAMPLES))["cases"]}

    def run(name):
        c = by_name[name]
        e, cl = engine(lambda op, p: c["reply"] if op == c["request"]["op"] else
                       {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": -1}})
        return c, e, cl

    c, e, cl = run("query_rows_and_counters")
    res = e.execute(c["request"]["cypher"], c["request"]["params"], read_only=True)
    sent = [x[1] for x in cl.calls if x[1]["op"] == "query"][0]
    assert sent == c["request"]                                                    # the engine sends exactly the sample request
    assert res.rows == c["expect_rows"] and res.counters.nodes_created == c["expect_counters"]["nodes_created"]

    c, e, _ = run("query_graph_values")
    row = e.query(c["request"]["cypher"], c["request"]["params"], read_only=True)[0]
    assert row["n"].labels == ["Task"] and row["n"].id == 7 and row["r"].start_node == 7 and [n.id for n in row["p"].nodes] == [7, 9]
    assert row["plain"] == {"kind": "node"} and row["v"] == [0.5, 0.25]

    c, e, cl = run("transaction_ok")
    out = e.transaction([(x["query"], x["params"]) for x in c["request"]["statements"]])
    assert out == c["expect_results"]
    assert [x[1] for x in cl.calls if x[1]["op"] == "transaction"][0] == c["request"]

    for name in ("transaction_entry_error_later_statements_still_ran",):   # the function never sends a top-level error for a failed statement
        c, e, _ = run(name)
        with pytest.raises(graph_repo.GraphFunctionError):
            e.transaction([(x["query"], x["params"]) for x in c["request"]["statements"]])

    c, e, _ = run("reply_too_large")
    with pytest.raises(graph_repo.GraphReplyTooLarge):
        e.query(c["request"]["cypher"])

    c, e, _ = run("health")
    assert e.module_version() == 60003 and e.graph_config("RESULTSET_SIZE") == 10000 and e.graph_config("TIMEOUT_DEFAULT") == 10000


def test_a_top_level_error_body_still_raises_with_the_index_although_the_function_does_not_send_one():
    """The function reports a failed statement as an entry; a top-level error body (with or without failed_index) is not in the shared
    sample file any more, but the engine keeps refusing it: a failed write must never look successful."""
    e, _ = engine(lambda op, p: {"error": "constraint", "failed_index": 0, "results": []})
    with pytest.raises(graph_repo.GraphFunctionError) as exc:
        e.transaction([("A", {})])
    assert "statement 0" in str(exc.value)
    e2, _ = engine(lambda op, p: {"error": "engine unreachable"})
    with pytest.raises(graph_repo.GraphFunctionError):
        e2.transaction([("A", {})])
    e3, _ = engine(lambda op, p: {"error": "engine unreachable"})
    with pytest.raises(graph_repo.GraphFunctionError):
        e3.query("RETURN 1")


def test_an_embedding_assignment_is_sent_as_vecf32_and_every_other_statement_unchanged():
    """graph_sync at the stage falkordb writes SET n.embedding = $embedding; a plain list is an ordinary array no vector index sees."""
    sent = []

    def h(op, p):
        sent.append(p)
        return {"header": [], "rows": [], "counters": {}} if op == "query" else {"results": [{"header": [], "rows": [], "counters": {}}] * len(p["statements"])}
    e, _ = engine(h)
    e.execute("MATCH (n:Task {record_id: $rid}) SET n.embedding = $embedding, n.embedding_text_hash = $hash", {"rid": "x"})
    e.transaction([("MATCH (n:Task {record_id: $r}) SET n.embedding = $v RETURN count(n) AS updated", {}), ("MATCH (n) RETURN n.embedding AS e", {})])
    q1 = [x for x in sent if x["op"] == "query"][0]["cypher"]
    assert "n.embedding = vecf32($embedding)" in q1 and "n.embedding_text_hash = $hash" in q1
    t = [x for x in sent if x["op"] == "transaction"][0]["statements"]
    assert "n.embedding = vecf32($v)" in t[0]["query"] and t[1]["query"] == "MATCH (n) RETURN n.embedding AS e"
