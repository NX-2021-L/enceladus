"""ENC-TSK-T87-0F: titan_embedding_backfill (never invoked at the read stage) opens the function engine only for the stage
falkordb with the function named; every other stage is unchanged."""
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as mod  # noqa: E402


def test_the_function_stage_opens_without_a_secret(monkeypatch):
    monkeypatch.setattr(mod, "_neo4j_driver", None)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    seen = {}
    monkeypatch.setattr(mod, "_get_neo4j_credentials", lambda: (_ for _ in ()).throw(AssertionError("no secret")))
    monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds) or "REPO")
    assert mod._get_neo4j_driver() == "REPO" and seen["creds"] == {}


def test_every_other_stage_is_unchanged(monkeypatch):
    for stage in ("neo4j", "dual-write", ""):
        monkeypatch.setattr(mod, "_neo4j_driver", None)
        monkeypatch.setenv("GRAPH_ENGINE", stage)
        monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
        seen = {}
        monkeypatch.setattr(mod, "_get_neo4j_credentials", lambda: {"NEO4J_URI": "bolt://x"})
        monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds) or "REPO")
        assert mod._get_neo4j_driver() == "REPO" and seen["creds"] == {"NEO4J_URI": "bolt://x"}
