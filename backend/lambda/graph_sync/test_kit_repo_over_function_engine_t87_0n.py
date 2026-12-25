"""ENC-TSK-T87-0N (ENC-ISS-A35): io-kit's FalkorDBRepository over the function-backed engine.

The stand-in ``KitRepo`` copies the behaviour of the kit's real class that hid the fault in test_function_engine_t87_0f.py
(whose FakeRepo subclasses graph_repo.GraphRepository): it has NO common base class with graph_repo.GraphRepository, its
``query`` takes no ``read_only`` argument (it would land in the statement's parameters), its ``query`` / ``query_one`` / ``read``
run ``result_rows(engine.execute(...))``, which reads ``.header`` and list rows of the QueryResult, and its
``session().run(...).consume()`` is None. The last test runs the same checks against the kit's own package when it is importable
(``PYTHONPATH=<io-kit>/packages/falkordb/python/src``); in CI it is skipped.
"""
import io
import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import graph_repo  # noqa: E402


class FakeLambda:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def invoke(self, FunctionName, InvocationType, Payload):
        payload = json.loads(Payload)
        self.calls.append(payload)
        return {"Payload": io.BytesIO(json.dumps(self.handler(payload["op"], payload)).encode())}

    def queries(self):
        return [c for c in self.calls if c["op"] == "query"]


def _handler(rows=None, counters=None, cap=10000):
    def h(op, p):
        if op == "health":
            return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": cap}}
        return {"header": [[1, "n"], [1, "m"]], "rows": rows if rows is not None else [[1, "a"], [2, "b"]],
                "counters": counters or {}}
    return h


def _engine(handler):
    cl = FakeLambda(handler)
    return graph_repo.FunctionEngine("fn-gamma", "enceladus", client=cl), cl


# ---- the stand-in: the kit's FalkorDBRepository as it behaves, no GraphRepository base ----------------------------------

class KitRec(dict):
    def data(self):
        return dict(self)


def _result_rows(qr):  # iokit_graph.adapter.result_rows
    header = [h[1] if isinstance(h, (list, tuple)) else h for h in (qr.header or [])]
    return [dict(zip(header, row)) for row in (qr.result_set or [])]


class KitResult:
    def __init__(self, rows):
        self.rows = rows

    def single(self, *a, **k):
        return self.rows[0] if self.rows else None

    def data(self):
        return [r.data() for r in self.rows]

    def consume(self):
        return None

    def __iter__(self):
        return iter(self.rows)


class KitSession:
    def __init__(self, engine):
        self._engine = engine

    def run(self, query, parameters=None, **kwargs):
        params = dict(parameters or {})
        params.update(kwargs)
        return KitResult([KitRec(r) for r in self._engine.query(query, params, read_only=False)])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None


class KitRepo:  # NOT a subclass of graph_repo.GraphRepository
    engine_name = "falkordb"

    def __init__(self, engine, session_wrapper=None):
        self.engine = engine
        self._wrap = session_wrapper or (lambda s: s)
        self.flushed = 0

    def flush(self):
        self.flushed += 1

    def _run(self, query, parameters, kwargs, *, read_only):
        params = dict(parameters or {})
        params.update(kwargs)
        self.flush()
        return self.engine.execute(query, params, read_only=read_only)

    def query(self, query, parameters=None, **kwargs):   # no read_only argument: it would become a statement parameter
        return [KitRec(r) for r in _result_rows(self._run(query, parameters, kwargs, read_only=False))]

    def query_one(self, query, parameters=None, **kwargs):
        rows = self.query(query, parameters, **kwargs)
        return rows[0] if rows else None

    def read(self, query, parameters=None, **kwargs):
        return [KitRec(r).data() for r in _result_rows(self._run(query, parameters, kwargs, read_only=True))]

    def session(self, **kwargs):
        self.flush()
        return self._wrap(KitSession(self.engine))


def test_the_stand_in_has_no_common_base_with_graph_repository():
    assert not issubclass(KitRepo, graph_repo.GraphRepository)


# ---- A: as_repository does not wrap a kit repository again ---------------------------------------------------------------

def test_as_repository_returns_the_kit_repository_itself_with_the_function_overrides():
    e, cl = _engine(_handler())
    repo = KitRepo(e)
    out = graph_repo.as_repository(repo)
    assert out is repo and isinstance(repo, graph_repo._FunctionRepositoryMixin)
    assert repo.engine is e                      # the engine is still the FunctionEngine, not a second repository
    assert graph_repo.as_repository(repo) is repo and type(repo).__mro__.count(graph_repo._FunctionRepositoryMixin) == 1
    rows = list(out.session().run("MATCH (n) RETURN n.a AS n, n.b AS m", a=1))
    assert [dict(r) for r in rows] == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    sent = cl.queries()[-1]
    assert sent["params"] == {"a": 1} and sent["read_only"] is False   # read_only is a call option, never a parameter


def test_a_kit_repository_over_another_engine_is_returned_unchanged():
    repo = KitRepo(object())
    assert graph_repo.as_repository(repo) is repo and not isinstance(repo, graph_repo._FunctionRepositoryMixin)


def test_a_mock_or_driver_is_still_bound_and_a_graph_repository_still_passes_through(monkeypatch):
    from unittest import mock

    seen = []
    monkeypatch.setattr(graph_repo, "bind_repository", lambda h, **kw: seen.append(h) or "bound")
    drv = mock.MagicMock()                          # attributes appear on an instance of a mock, not on its class
    assert graph_repo.as_repository(drv) == "bound" and seen == [drv]
    plain = object()
    assert graph_repo.as_repository(plain) == "bound"
    gr = graph_repo.Neo4jRepository(mock.MagicMock())
    assert graph_repo.as_repository(gr) is gr


# ---- B: query, query_one and read work, flush first, same type as session().run ------------------------------------------

def test_query_query_one_and_read_work_over_the_function_engine_and_flush_first():
    e, cl = _engine(_handler())
    repo = graph_repo.as_repository(KitRepo(e))
    base = repo.flushed
    assert [dict(r) for r in repo.query("RETURN 1", x=2)] == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    assert dict(repo.query_one("RETURN 1", {"x": 2})) == {"n": 1, "m": "a"}
    assert repo.read("RETURN 1", x=2) == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    assert repo.flushed == base + 3
    ro = [c["read_only"] for c in cl.queries()]
    assert ro == [False, False, True]
    assert all(c["params"] == {"x": 2} for c in cl.queries())


def test_query_one_of_no_rows_is_none():
    e, _ = _engine(_handler(rows=[]))
    assert graph_repo.as_repository(KitRepo(e)).query_one("RETURN 1") is None


def test_query_and_session_run_return_the_same_record_type_and_both_refuse_what_the_kit_refuses(monkeypatch):
    class Rec(dict):
        def data(self):
            return {"via": "kit", **self}

    def prepare(q, p):
        if "gds." in q:
            raise RuntimeError("gds refused")
        return q, p

    seam = types.ModuleType("iokit_graph.seam")
    seam.prepare, seam.wrap_rows = prepare, lambda rows: [Rec(r) for r in rows]
    pkg = types.ModuleType("iokit_graph")
    pkg.seam = seam
    monkeypatch.setitem(sys.modules, "iokit_graph", pkg)
    monkeypatch.setitem(sys.modules, "iokit_graph.seam", seam)
    e, cl = _engine(_handler())
    repo = graph_repo.as_repository(KitRepo(e))
    a, b = repo.query("RETURN 1")[0], next(iter(repo.session().run("RETURN 1")))
    assert type(a) is type(b) is Rec
    assert repo.read("RETURN 1")[0]["via"] == "kit"
    n = len(cl.queries())
    for call in (lambda: repo.query("CALL gds.list()"), lambda: repo.session().run("CALL gds.list()")):
        with pytest.raises(RuntimeError, match="gds refused"):
            call()
    assert len(cl.queries()) == n               # refused before any call to the function


# ---- C: the row-limit check on every read path; real write counters -------------------------------------------------------

@pytest.mark.parametrize("how", ["query", "query_one", "read", "run", "execute_read", "execute_write"])
def test_a_result_that_reaches_the_cap_raises_on_every_read_path(how):
    e, _ = _engine(_handler(rows=[[i, "x"] for i in range(5)], cap=5))
    repo = graph_repo.as_repository(KitRepo(e))
    calls = {
        "query": lambda: repo.query("RETURN 1"),
        "query_one": lambda: repo.query_one("RETURN 1"),
        "read": lambda: repo.read("RETURN 1"),
        "run": lambda: repo.session().run("RETURN 1"),
        "execute_read": lambda: repo.session().execute_read(lambda tx: tx.run("RETURN 1")),
        "execute_write": lambda: repo.session().execute_write(lambda tx: tx.run("RETURN 1")),
    }
    with pytest.raises(graph_repo.GraphResultCapReached):
        calls[how]()


def test_a_result_under_the_cap_passes():
    e, _ = _engine(_handler(rows=[[1, "x"]] * 4, cap=5))
    assert len(graph_repo.as_repository(KitRepo(e)).query("RETURN 1")) == 4


def test_consume_gives_the_real_write_counters_on_run_and_in_a_write_transaction():
    counters = {"properties_set": 4, "relationships_created": 1}
    e, cl = _engine(_handler(rows=[], counters=counters))
    repo = graph_repo.as_repository(KitRepo(e))
    s = repo.session().run("MATCH ()-[r]->() SET r.w = 1", a=1).consume()
    assert (s.counters.properties_set, s.counters.relationships_created, s.counters.nodes_created) == (4, 1, 0)
    with repo.session() as session:
        s2 = session.execute_write(lambda tx: tx.run("MATCH ()-[r]->() SET r.w = $a", a=2).consume())
    assert s2.counters.properties_set == 4
    assert cl.queries()[-1]["params"] == {"a": 2}
    # the flow-weight refresh reads it as getattr(getattr(summary, "counters", None), "properties_set", 0)
    assert int(getattr(getattr(s, "counters", None), "properties_set", 0) or 0) == 4


def test_single_data_and_iteration_of_a_run_result():
    e, _ = _engine(_handler())
    r = graph_repo.as_repository(KitRepo(e)).session().run("RETURN 1")
    assert dict(r.single()) == {"n": 1, "m": "a"} and r.data() == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    assert len(list(r)) == 2


def test_the_session_wrapper_of_the_repository_still_applies():
    seen = []

    def wrap(s):
        seen.append(s)
        return s

    e, _ = _engine(_handler())
    repo = graph_repo.as_repository(KitRepo(e, session_wrapper=wrap))
    repo.session()
    assert len(seen) == 1 and isinstance(seen[0], graph_repo._FunctionSession)


# ---- the QueryResult shape of the engine's execute ---------------------------------------------------------------------

def test_execute_has_the_header_and_list_rows_a_kit_reader_needs_and_keeps_rows_as_dicts():
    e, _ = _engine(_handler())
    qr = e.execute("RETURN 1")
    assert qr.header == ["n", "m"] and qr.result_set == [[1, "a"], [2, "b"]] and qr.rows == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    assert _result_rows(qr) == qr.rows


def test_execute_of_an_empty_result_keeps_its_header():
    e, _ = _engine(_handler(rows=[]))
    qr = e.execute("MATCH (n) WHERE false RETURN n.a AS n, n.b AS m")
    assert qr.header == ["n", "m"] and qr.result_set == [] and _result_rows(qr) == []


def test_execute_with_object_rows_and_no_header_takes_the_header_from_the_first_row():
    def h(op, p):
        return {"rows": [{"a": 1, "b": 2}]}
    e, _ = _engine(h)
    qr = e.execute("RETURN 1")
    assert qr.header == ["a", "b"] and qr.result_set == [[1, 2]]


def test_the_kit_write_counters_still_read_through_getattr():
    e, _ = _engine(_handler(rows=[], counters={"properties_set": 3}))
    qr = e.execute("MATCH (n) SET n.a = 1")
    assert getattr(qr, "properties_set") == 3 and getattr(qr, "nodes_created") == 0


# ---- the kit's own package, when importable (local run; skipped in CI) ---------------------------------------------------

def test_against_the_real_kit_package_over_every_kind_of_call():
    seam = pytest.importorskip("iokit_graph.seam")
    kit = pytest.importorskip("iokit_graph")
    assert not issubclass(kit.FalkorDBRepository, graph_repo.GraphRepository)
    for mod in ("iokit_graph", "iokit_graph.seam"):
        assert mod in sys.modules
    e, cl = _engine(_handler(counters={"properties_set": 4}))
    repo = graph_repo.as_repository(kit.FalkorDBRepository(e, batching=False))
    assert repo.engine is e
    got = repo.query("RETURN 1", a=1)
    assert [type(r) for r in got] == [seam.Record, seam.Record] and dict(got[0]) == {"n": 1, "m": "a"}
    assert type(repo.query_one("RETURN 1")) is seam.Record
    assert repo.read("RETURN 1") == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    assert repo.write("MATCH (n) SET n.a = 1") == {"properties_set": 4}
    run = repo.session().run("RETURN 1", a=1)
    assert [type(r) for r in run] == [seam.Record, seam.Record] and type(run.single()) is seam.Record
    assert run.data() == [{"n": 1, "m": "a"}, {"n": 2, "m": "b"}]
    assert run.consume().counters.properties_set == 4
    assert all("read_only" not in c["params"] for c in cl.queries())


# ---- ENC-TSK-T87-0O: a missing layer is logged once; a broken layer is not hidden --------------------------------------------------

def test_a_missing_layer_logs_once_and_passes_statements_through(monkeypatch, caplog):
    import builtins
    real = builtins.__import__

    def no_layer(name, *a, **k):
        if name.startswith("iokit_graph"):
            raise ImportError(name)
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_layer)
    monkeypatch.setattr(graph_repo, "_KIT_SEAM_MISSING_LOGGED", False)
    with caplog.at_level("INFO"):
        prepare, wrap = graph_repo._kit_seam()
        graph_repo._kit_seam()
    assert prepare("CALL gds.list()", {}) == ("CALL gds.list()", {}) and wrap([{"a": 1}]) == [{"a": 1}]
    assert len([r for r in caplog.records if "iokit_graph.seam is not importable" in r.getMessage()]) == 1


def test_an_error_inside_the_layers_import_is_raised_not_hidden(monkeypatch):
    import builtins
    real = builtins.__import__

    def broken(name, *a, **k):
        if name.startswith("iokit_graph"):
            raise RuntimeError("layer broken")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", broken)
    with pytest.raises(RuntimeError, match="layer broken"):
        graph_repo._kit_seam()
