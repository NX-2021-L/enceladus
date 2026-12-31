"""ENC-TSK-V41-0E: at stage falkordb graph_sync starts without reading the Neo4j secret; every other stage still reads it."""
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
import lambda_function as lf  # noqa: E402

CREDS = {"NEO4J_URI": "neo4j+s://example.invalid", "NEO4J_PASSWORD": "x"}


def _wire(monkeypatch, stage, function):
    monkeypatch.setattr(lf, "_neo4j_driver", None)
    monkeypatch.setenv("GRAPH_ENGINE", stage)
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", function)
    seen = {"secret": 0}
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: seen.update(secret=seen["secret"] + 1) or CREDS)
    monkeypatch.setattr(lf._graph_repo, "require_driver", lambda: None)
    monkeypatch.setattr(lf._graph_repo, "open_repository",
                        lambda creds, **kw: seen.update(creds=creds) or types.SimpleNamespace(driver="DRIVER"))
    return seen


def test_the_function_stage_reads_no_secret_and_needs_no_neo4j_package(monkeypatch):
    seen = _wire(monkeypatch, "falkordb", "fn-gamma")
    monkeypatch.setattr(lf._graph_repo, "require_driver", lambda: (_ for _ in ()).throw(ImportError("no neo4j")))
    assert lf._get_neo4j_driver() == "DRIVER"
    assert seen == {"secret": 0, "creds": {}}


@pytest.mark.parametrize("stage,function", [("neo4j", "fn-gamma"), ("dual-write", "fn-gamma"), ("", "fn-gamma"), ("falkordb", "")])
def test_every_other_setting_still_reads_the_secret(monkeypatch, stage, function):
    seen = _wire(monkeypatch, stage, function)
    assert lf._get_neo4j_driver() == "DRIVER"
    assert seen["secret"] == 1 and seen["creds"]["NEO4J_URI"] == CREDS["NEO4J_URI"]
