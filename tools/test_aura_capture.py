"""Offline tests for tools/aura_capture.py: a fake run function, no database."""
import os
import sys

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
    assert ac.lucene_query("Fix (the) a/b") == "fix OR \\(the\\) OR a\\/b"
