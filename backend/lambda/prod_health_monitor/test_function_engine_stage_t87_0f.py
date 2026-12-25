"""ENC-TSK-T87-0F: prod_health_monitor checks FalkorDB through the function only for the stage falkordb with the function named."""
import os
import sys
import types

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as mod  # noqa: E402


class _Repo:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def verify_connectivity(self):
        self.calls.append("verify")
        if self.fail:
            raise ConnectionError("down")

    def close(self):
        self.calls.append("close")


def test_the_function_stage_checks_the_health_op_without_a_secret(monkeypatch):
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    repo = _Repo()
    seen = {}
    monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds) or repo)
    monkeypatch.setattr(mod, "_get_secrets", lambda: (_ for _ in ()).throw(AssertionError("no secret in the function stage")))
    assert mod.check_neo4j("") == {"service": "neo4j", "healthy": True}        # the service name stays "neo4j"
    assert seen["creds"] == {} and repo.calls == ["verify", "close"]
    bad = _Repo(fail=True)
    monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: bad)
    out = mod.check_neo4j("")
    assert out["healthy"] is False and "down" in out["error"] and bad.calls == ["verify", "close"]


def test_every_other_stage_is_unchanged(monkeypatch):
    for stage in ("neo4j", "dual-write", ""):
        monkeypatch.setenv("GRAPH_ENGINE", stage)
        monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")                # set for dual-write today
        assert mod.check_neo4j("") == {"service": "neo4j", "healthy": False, "error": "NEO4J_SECRET_NAME not configured"}
        repo = _Repo()
        seen = {}
        monkeypatch.setattr(mod, "_get_secrets", lambda: types.SimpleNamespace(
            get_secret_value=lambda SecretId: {"SecretString": '{"NEO4J_URI": "bolt://x"}'}))
        monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds, kw=kw) or repo)
        assert mod.check_neo4j("sec") == {"service": "neo4j", "healthy": True}
        assert seen["creds"] == {"NEO4J_URI": "bolt://x"} and seen["kw"]["driver_options"] == {"connection_acquisition_timeout": 10}
