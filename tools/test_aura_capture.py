"""Offline tests for tools/aura_capture.py: a fake run function, no database."""
import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import aura_capture as ac  # noqa: E402


def fake_run(cypher, params):
    if "n.title AS title" in cypher:
        if params["rid"] == "ENC-TSK-404":
            return []
        return [{"title": "fix (the) feed", "embedding": [0.1, 0.2]}]
    if "vector.queryNodes" in cypher:
        if params["index"] == "governed_task_embedding":
            return [{"rid": "ENC-TSK-001", "score": 0.9}, {"rid": "ENC-TSK-002", "score": 0.5}]
        if params["index"] == "governed_issue_embedding":
            return [{"rid": "ENC-TSK-002", "score": 0.95}]
        return []
    if "fulltext.queryNodes" in cypher:
        return [{"rid": "ENC-TSK-003", "score": 2.0}]
    if "shortestPath" in cypher:
        if params["target"] == "ENC-TSK-002":
            return [{"nodes": ["ENC-TSK-009", "ENC-TSK-002"], "types": ["RELATED_TO"]}]
        return []
    return [{"id": "ENC-TSK-004", "type": "RELATED_TO", "outgoing": True}]


def test_capture_orders_dedupes_and_counts():
    out = ac.capture(fake_run, {"drawn": "test", "ids": ["ENC-TSK-009", "ENC-TSK-404"]}, "exp-1", "fake")
    first = out["anchors"][0]
    assert [(r["id"], r["score"]) for r in first["vector"]["results"]] == [("ENC-TSK-002", 0.95), ("ENC-TSK-001", 0.9)]
    assert first["keyword"]["results"][0]["id"] == "ENC-TSK-003"
    assert first["neighbours"]["results"][0]["id"] == "ENC-TSK-004"
    assert out["found"] == 1 and out["anchor_path_shares"] == {"complete": 1, "failed": 0, "empty": 0}
    assert out["export_id"] == "exp-1"


def test_a_failing_query_is_recorded_not_raised():
    def run(cypher, params):
        if "shortestPath" in cypher:
            raise RuntimeError("boom")
        return fake_run(cypher, params)

    out = ac.capture(run, {"ids": ["ENC-TSK-009"]}, "e", "fake")
    assert out["anchor_path_shares"]["failed"] == 1


def test_rescore_needs_no_database():
    ref = ac.capture(fake_run, {"ids": ["ENC-TSK-009"]}, "e", "fake")
    assert ac.rescore(ref, ref)["vector"] == {"anchors": 1, "mean_overlap": 1.0}
    other = ac.capture(fake_run, {"ids": ["ENC-TSK-009"]}, "e", "fake")
    other["anchors"][0]["vector"]["results"].pop()
    assert ac.rescore(ref, other)["vector"]["mean_overlap"] == 0.5


def test_lucene_query_escapes():
    plain = "fix OR \\(the\\) OR a\\/b"
    assert ac.lucene_query("Fix (the) a/b x fix") == f"title:({plain})^3 OR intent:({plain})^2 OR description:({plain})^1"


class _Refused(Exception):
    code = "Neo.ClientError.Statement.AccessMode"


class StubDriver:
    """Answers the capture queries and, like a server, refuses a write in a READ session."""

    def __init__(self, accepts_writes=False):
        self.accepts_writes, self.modes, self.statements = accepts_writes, [], []

    def session(self, **kwargs):
        driver = self

        class Session:
            def __enter__(self):
                driver.modes.append(kwargs.get("default_access_mode"))
                return self

            def __exit__(self, *exc):
                return False

            def run(self, cypher, **params):
                driver.statements.append(cypher)
                if cypher == ac.WRITE_PROBE:
                    if kwargs.get("default_access_mode") == "READ" and not driver.accepts_writes:
                        raise _Refused()
                    return []
                return fake_run(cypher, params)

        return Session()


def test_every_session_is_read_and_no_statement_writes():
    driver = StubDriver()
    ac.capture(ac._driver_run(driver), {"ids": ["ENC-TSK-009"]}, "e", "stub")
    assert driver.statements and set(driver.modes) == {"READ"}
    for statement in driver.statements:
        ac.assert_read_only(statement)


@pytest.mark.parametrize("statement", [
    "CREATE (n) RETURN n", "MATCH (n) SET n.x = 1", "MATCH (n) detach delete n",
    "MERGE (n:Task {record_id: 'x'})", "CALL db.createLabel('x')", "CALL { MATCH (n) RETURN n }",
    ac.WRITE_PROBE,
])
def test_a_write_statement_is_refused_before_it_is_sent(statement):
    driver = StubDriver()
    with pytest.raises(ValueError):
        ac._driver_run(driver)(statement, {})
    assert driver.statements == []


def test_the_probe_passes_only_when_the_server_refuses():
    assert "AccessMode" in ac.require_server_refuses_writes(StubDriver())
    with pytest.raises(SystemExit):
        ac.require_server_refuses_writes(StubDriver(accepts_writes=True))


def test_stored_anchor_set_is_forty_ids_with_known_projects():
    with open(os.path.join(os.path.dirname(__file__), "aura_capture_anchors.json")) as fh:
        anchors = json.load(fh)
    assert len(set(anchors["ids"])) == 40 and all(ac.project_of(i) for i in anchors["ids"])


def test_capture_command_runs_through_the_graph_adapter(tmp_path, monkeypatch):
    stub = StubDriver()
    stub.verify_connectivity = stub.close = lambda: None
    neo4j = types.ModuleType("neo4j")
    neo4j.GraphDatabase = types.SimpleNamespace(driver=lambda *a, **k: stub)
    monkeypatch.setitem(sys.modules, "neo4j", neo4j)
    for key in ("NEO4J_URI", "NEO4J_PASSWORD"):
        monkeypatch.setenv(key, "stub")
    anchors, out = tmp_path / "a.json", tmp_path / "out.json"
    anchors.write_text(json.dumps({"ids": ["ENC-TSK-009"]}))
    assert ac.main(["capture", "--anchors", str(anchors), "--export-id", "e",
                    "--engine", "stub", "--out", str(out)]) == 0
    assert "AccessMode" in json.loads(out.read_text())["write_refused_with"]
    assert set(stub.modes) == {"READ"}
