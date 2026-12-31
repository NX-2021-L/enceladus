"""ENC-TSK-V41-0E: after the flip the stage is falkordb, and a run that reads Neo4j (the second nightly, the way back) must still read Neo4j."""
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402

CREDS = {"NEO4J_URI": "neo4j+s://example.invalid", "NEO4J_PASSWORD": "x"}


@pytest.mark.parametrize("stage", ["falkordb", "dual-write", "neo4j", ""])
def test_the_neo4j_driver_is_neo4j_at_every_stage(monkeypatch, stage):
    monkeypatch.setenv("GRAPH_ENGINE", stage)
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    seen = {}
    monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds, **kw) or "REPO")
    assert lf._open_driver(CREDS) == "REPO"
    assert seen == {"creds": CREDS, "engine": "neo4j"}
