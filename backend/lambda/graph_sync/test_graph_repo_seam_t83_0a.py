"""ENC-TSK-T83-0A: read surface, adapter factory and health on the graph repository."""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import graph_repo  # noqa: E402


class _Tx:
    def __init__(self, rows):
        self.rows = rows
        self.seen = None

    def run(self, query, **params):
        self.seen = (query, params)
        return [dict(r) for r in self.rows]


class _Session:
    def __init__(self, tx):
        self.tx = tx

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute_read(self, fn):
        return fn(self.tx)


class _Driver:
    def __init__(self, rows=(), ok=True):
        self.tx = _Tx(rows)
        self.ok = ok
        self.closed = False

    def session(self, **kw):
        return _Session(self.tx)

    def verify_connectivity(self):
        if not self.ok:
            raise RuntimeError("down")

    def close(self):
        self.closed = True


def test_read_returns_plain_dicts_and_passes_params():
    d = _Driver([{"n": 1}])
    repo = graph_repo.Neo4jRepository(d)
    assert repo.read("RETURN $x AS n", {"x": 1}, y=2) == [{"n": 1}]
    assert d.tx.seen == ("RETURN $x AS n", {"x": 1, "y": 2})
    assert repo.engine == "neo4j" and repo.driver is d


def test_health_reports_and_never_raises():
    assert graph_repo.Neo4jRepository(_Driver(ok=True)).health()["healthy"] is True
    h = graph_repo.Neo4jRepository(_Driver(ok=False)).health()
    assert h["healthy"] is False and h["error"] == "down"


def test_factory_neo4j_passes_driver_options(monkeypatch):
    captured = {}
    fake = types.ModuleType("neo4j")
    fake.GraphDatabase = types.SimpleNamespace(
        driver=lambda uri, auth=None, **kw: captured.update(uri=uri, auth=auth, kw=kw) or _Driver())
    monkeypatch.setitem(sys.modules, "neo4j", fake)
    monkeypatch.delenv("GRAPH_ENGINE", raising=False)
    repo = graph_repo.open_repository({"NEO4J_URI": "u", "NEO4J_PASSWORD": "p"},
                                      driver_options={"keep_alive": True})
    assert isinstance(repo, graph_repo.Neo4jRepository)
    assert captured == {"uri": "u", "auth": ("neo4j", "p"), "kw": {"keep_alive": True}}


def test_falkordb_slot_refused_until_layer_attached(monkeypatch):
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    with pytest.raises(graph_repo.GraphEngineUnavailable):
        graph_repo.open_repository({})
    with pytest.raises(graph_repo.GraphEngineUnavailable):
        graph_repo.open_repository({}, engine="mystery")


def test_query_and_query_one_use_autocommit_run(monkeypatch):
    class _R(list):
        def single(self):
            return self[0] if self else None

    class _S:
        def __init__(self, rows):
            self.rows, self.seen = rows, None

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, q, **p):
            self.seen = (q, p)
            return _R(self.rows)

    class _D:
        def __init__(self, rows):
            self.s = _S(rows)

        def session(self):
            return self.s

    monkeypatch.delenv("GRAPH_ENGINE", raising=False)
    d = _D([{"a": 1}, {"a": 2}])
    repo = graph_repo.as_repository(d)
    assert repo.query("Q", {"x": 1}, y=2) == [{"a": 1}, {"a": 2}]
    assert d.s.seen == ("Q", {"x": 1, "y": 2})
    assert repo.query_one("Q") == {"a": 1}
    assert graph_repo.as_repository(repo) is repo and repo.scores_on_neo4j_scale is True

def test_bind_repository_carries_invocation_options(monkeypatch):
    monkeypatch.delenv("GRAPH_ENGINE", raising=False)
    d = _Driver()
    repo = graph_repo.bind_repository(d, batching=False, state_property_hash="h")
    assert isinstance(repo, graph_repo.Neo4jRepository) and repo.driver is d and repo.batching is False
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    with pytest.raises(graph_repo.GraphEngineUnavailable):
        graph_repo.bind_repository(d)


def test_contract_attributes_and_gds_refusal(monkeypatch):
    repo = graph_repo.Neo4jRepository(_Driver())
    assert repo.engine_name == "neo4j" and repo.supports_gds is True
    repo.require_gds()

    class _NoGds(graph_repo.GraphRepository):
        engine_name = "falkordb"

    with pytest.raises(graph_repo.UnsupportedOnEngine):
        _NoGds().require_gds()


def test_write_returns_counters():
    class _Counters:
        nodes_created = 2
        properties_set = 5

    class _Summary:
        counters = _Counters()

    class _Res:
        def consume(self):
            return _Summary()

    class _S:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, q, **p):
            return _Res()

    class _D:
        def session(self, **kw):
            return _S()

    out = graph_repo.Neo4jRepository(_D()).write("CREATE (n)")
    assert out == {"nodes_created": 2, "nodes_deleted": 0, "relationships_created": 0,
                   "relationships_deleted": 0, "properties_set": 5}


def test_falkordb_binding_delegates_to_layer(monkeypatch):
    seen = {}
    layer = types.ModuleType("falkordb_graph_adapter")
    layer.open_repository = lambda creds, **kw: seen.update(open=(creds, kw)) or "opened"
    layer.bind_repository = lambda handle, **kw: seen.update(bind=(handle, kw)) or "bound"
    monkeypatch.setitem(sys.modules, "falkordb_graph_adapter", layer)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    assert graph_repo.open_repository({"FALKORDB_URL": "u"}, timeout_ms=5) == "opened"
    assert seen["open"][1]["engine"] is None and seen["open"][1]["timeout_ms"] == 5
    assert graph_repo.bind_repository("H", batching=False) == "bound"
    assert seen["bind"] == ("H", {"engine": None, "batching": False})
    assert graph_repo.as_repository("H") == "bound"


def test_no_graph_driver_is_opened_outside_the_repository():
    """ENC-TSK-T83-0G/0H: GraphDatabase.driver( appears only in graph_repo.py."""
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    offenders = []
    for base in ("backend/lambda", "tools"):
        for dirpath, dirs, files in os.walk(os.path.join(root, base)):
            dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__")]
            for f in files:
                if not f.endswith(".py") or f.startswith("test_"):
                    continue
                p = os.path.join(dirpath, f)
                if os.path.basename(p) == "graph_repo.py":
                    continue
                if "GraphDatabase.driver(" in open(p, errors="ignore").read():
                    offenders.append(os.path.relpath(p, root))
    assert offenders == []
