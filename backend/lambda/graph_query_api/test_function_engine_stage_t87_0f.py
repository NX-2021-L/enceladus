"""ENC-TSK-T87-0F: graph_query_api opens the function engine only for the stage falkordb with the function named."""
import os
import sys
import types

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


def _reset(monkeypatch):
    monkeypatch.setattr(lf, "_neo4j_driver", None)


def test_stage_falkordb_with_the_function_opens_the_engine_without_a_neo4j_secret(monkeypatch):
    _reset(monkeypatch)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    monkeypatch.setenv("GRAPH_DUAL_WRITE_GRAPH", "enceladus")
    opened = {}
    engine = graph_repo.FunctionEngine("fn-gamma", "enceladus", client=object())
    monkeypatch.setattr(lf._graph_repo, "open_repository", lambda creds, **kw: opened.update(creds=creds, kw=kw) or types.SimpleNamespace(driver=engine))
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: (_ for _ in ()).throw(AssertionError("the Neo4j secret must not be read")))
    assert lf._get_neo4j_driver() is engine and opened["creds"] == {}
    assert lf._get_neo4j_driver() is engine                                      # cached


def test_the_stages_neo4j_and_dual_write_keep_the_neo4j_open_unchanged(monkeypatch):
    for stage in ("neo4j", "dual-write", ""):
        _reset(monkeypatch)
        monkeypatch.setenv("GRAPH_ENGINE", stage)
        monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")                   # set for dual-write today: must not matter
        assert lf._function_engine_stage() is False
        seen = {}
        monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: {"NEO4J_URI": "bolt://x", "NEO4J_PASSWORD": "p"})
        monkeypatch.setattr(lf._graph_repo, "require_driver", lambda engine=None: None)
        monkeypatch.setattr(lf._graph_repo, "open_repository",
                            lambda creds, **kw: seen.update(creds=creds, kw=kw) or types.SimpleNamespace(driver="DRV"))
        assert lf._get_neo4j_driver() == "DRV"
        assert seen["creds"]["NEO4J_URI"] == "bolt://x" and seen["kw"]["driver_options"]["keep_alive"] is True


def test_the_function_engine_serves_the_liveness_check_of_the_callers(monkeypatch):
    calls = []
    engine = graph_repo.FunctionEngine("fn", "g", client=types.SimpleNamespace(
        invoke=lambda **kw: calls.append(kw) or {"Payload": types.SimpleNamespace(read=lambda: b'{"ok": true}')}))
    engine.verify_connectivity()
    assert len(calls) == 1


def test_the_stage_check_comes_before_the_package_check(monkeypatch):
    """Package missing + stage falkordb with the function = the engine opens; package missing + stage neo4j = None as today."""
    engine = graph_repo.FunctionEngine("fn-gamma", "enceladus", client=object())
    monkeypatch.setattr(lf._graph_repo, "require_driver", lambda engine=None: (_ for _ in ()).throw(ImportError("no neo4j")))
    monkeypatch.setattr(lf._graph_repo, "open_repository", lambda creds, **kw: types.SimpleNamespace(driver=engine))
    _reset(monkeypatch)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    assert lf._get_neo4j_driver() is engine
    for stage in ("neo4j", "dual-write"):
        _reset(monkeypatch)
        monkeypatch.setenv("GRAPH_ENGINE", stage)
        assert lf._get_neo4j_driver() is None
