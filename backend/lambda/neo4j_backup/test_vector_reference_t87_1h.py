"""ENC-TSK-T87-1H: vector-reference.json of the gamma Neo4j export (Neo4j's own vector index top 25 for a fixed sample). Fakes only."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import lambda_function as lf  # noqa: E402
from test_gamma_extras_t87_1d import _manifest, _wire  # noqa: E402

REAL_VECTOR_REFERENCE = lf._vector_reference
IDS = ["ENC-TSK-%03d" % i for i in range(400)]


class VecSession:
    def __init__(self, clock=None, step=0.0, fail_for=None, no_index=False):
        self.statements, self.clock, self.step, self.fail_for, self.no_index = [], clock, step, fail_for, no_index

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    @staticmethod
    def candidates(rid):
        """The index's nearest nodes over all projects: the node itself, 40 of another project and 40 superseded ones among the first 80, then 100 live ones."""
        out = [{"rid": rid, "score": 1.0, "project_id": "enceladus", "sup": None, "updated_at": None}]
        out += [{"rid": "OTHER-%d" % i, "score": 0.999 - i * 1e-4, "project_id": "other", "sup": None, "updated_at": None} for i in range(40)]
        out += [{"rid": "SUP-%d" % i, "score": 0.990 - i * 1e-4, "project_id": "enceladus", "sup": "X", "updated_at": None} for i in range(40)]
        out += [{"rid": "LIVE-%03d" % i, "score": 0.980 - i * 1e-4, "project_id": "enceladus", "sup": None, "updated_at": "2026-12-25T00:00:00Z" if i == 0 else None} for i in range(100)]
        return out

    def run(self, text, **params):
        q = getattr(text, "text", text)
        self.statements.append((q, params, getattr(text, "timeout", None)))
        if self.clock is not None:
            self.clock[0] += self.step
        if q == lf.VECTOR_REF_INDEX_STATEMENT:
            return [] if self.no_index else [{"name": "governed_task_embedding", "options": {"indexConfig": {"vector.dimensions": 256, "vector.similarity_function": "cosine"}}}]
        if q == lf.VECTOR_REF_IDS_STATEMENT:
            assert params["pid"] == "enceladus"
            return [{"rid": r} for r in IDS] + [{"rid": IDS[0]}]                 # a duplicate id is read once
        if q == lf.VECTOR_REF_QUERY_STATEMENT:
            if self.fail_for and params["rid"] == self.fail_for:
                raise RuntimeError("index not online")
            assert params["index"] == "governed_task_embedding" and params["asked"] == 145 and params["k"] == 25 and params["pid"] == "enceladus"
            # the engine: the nearest `asked` candidates over ALL nodes (the node itself first), THEN the filters, ORDER BY score DESC, LIMIT k
            cands = sorted(self.candidates(params["rid"]), key=lambda c: -c["score"])[:params["asked"]]
            kept = [c for c in cands if c["rid"] != params["rid"] and c["project_id"] == params["pid"] and not c["sup"]]
            return [{"rid": c["rid"], "score": c["score"], "updated_at": c["updated_at"]} for c in kept][:params["k"]]
        raise AssertionError(q)


class VecDriver:
    def __init__(self, s):
        self.s = s

    def session(self, **kw):
        return self.s


def test_the_sample_is_the_first_150_ids_by_sha1_and_the_ids_are_stored_in_the_file():
    s = VecSession()
    doc = lf._vector_reference(VecDriver(s), "neo4j", "20261226T043847Z")
    expected = sorted(set(IDS), key=lambda r: hashlib.sha1(r.encode()).hexdigest())[:150]
    assert doc["queried_ids"] == expected and list(doc["nodes"]) == expected and len(expected) == 150
    assert doc["pool"] == 150 and doc["k"] == 25 and doc["label"] == "Task" and doc["project_id"] == "enceladus"
    assert doc["index"] == "governed_task_embedding" and doc["index_options"]["indexConfig"]["vector.dimensions"] == 256
    assert set(doc) == {"export_run_ts", "as_of", "label", "project_id", "index", "index_options", "asked", "kept", "k", "pool", "sample_rule", "queried_ids", "nodes"}
    one = doc["nodes"][expected[0]]
    assert len(one["results"]) == 25 and one["results"][0] == {"record_id": "LIVE-000", "score": 0.98, "updated_at": "2026-12-25T00:00:00Z"}
    assert sum(1 for q, _, _ in s.statements if q == lf.VECTOR_REF_QUERY_STATEMENT) == 150


def test_no_vector_is_ever_read_or_written():
    for text in (lf.VECTOR_REF_IDS_STATEMENT, lf.VECTOR_REF_INDEX_STATEMENT, lf.VECTOR_REF_QUERY_STATEMENT):
        assert "RETURN" in text and "n.embedding AS" not in text and "m.embedding" not in text
    doc = lf._vector_reference(VecDriver(VecSession()), None, "x")
    assert "embedding" not in json.dumps(doc["nodes"]) and all(set(r) == {"record_id", "score", "updated_at"} for n in doc["nodes"].values() for r in n["results"])


def test_the_query_statement_is_the_neo4j_readers_with_its_filters_and_the_index_name_comes_from_the_engine():
    q = lf.VECTOR_REF_QUERY_STATEMENT
    assert "db.index.vector.queryNodes($index, $asked, n.embedding)" in q and "ORDER BY score DESC LIMIT $k" in q and "m.record_id <> n.record_id" in q and "m.superseded_by IS NULL" in q and "m.project_id = $pid" in q
    assert "superseded_by IS NULL" in lf.VECTOR_REF_IDS_STATEMENT and "project_id = $pid" in lf.VECTOR_REF_IDS_STATEMENT
    with pytest.raises(RuntimeError):
        lf._vector_reference(VecDriver(VecSession(no_index=True)), None, "x")


def test_every_call_has_a_transaction_timeout_and_no_retry():
    s = VecSession()
    lf._vector_reference(VecDriver(s), None, "x")
    assert not hasattr(s, "execute_read")
    try:
        import neo4j  # noqa: F401
        assert all(t == lf.VECTOR_REF_CALL_TIMEOUT_S for _, _, t in s.statements)
    except ImportError:
        pass


def test_the_total_budget_ends_the_reading_and_marks_the_rest_not_read_time(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(lf, "_now", lambda: clock[0])
    s = VecSession(clock=clock, step=10.0)                                  # every call takes 10 s of the fake clock: 60 s budget ends after a few nodes
    doc = lf._vector_reference(VecDriver(s), None, "x")
    late = [r for r, n in doc["nodes"].items() if n.get("error") == "not read: time"]
    done = [r for r, n in doc["nodes"].items() if n["results"]]
    assert len(doc["nodes"]) == 150 and 1 <= len(done) <= 6 and len(late) == 150 - len(done)
    assert sum(1 for q, _, _ in s.statements if q == lf.VECTOR_REF_QUERY_STATEMENT) == len(done)


def test_a_failing_node_is_recorded_in_its_own_entry_only():
    pool = lf._vector_ref_pool(IDS)
    doc = lf._vector_reference(VecDriver(VecSession(fail_for=pool[3])), None, "x")
    assert doc["nodes"][pool[3]]["error"].startswith("RuntimeError") and doc["nodes"][pool[3]]["results"] == []
    assert doc["nodes"][pool[4]]["results"]


def test_on_gamma_the_file_is_written_and_listed_in_the_manifest_and_a_failure_never_stops_the_export(monkeypatch):
    s3, calls = _wire(monkeypatch, "gamma")
    monkeypatch.setattr(lf, "_vector_reference", lambda d, db, ts, now=None: (calls.append("vector"), {"queried_ids": [], "nodes": {}})[1])
    assert lf.lambda_handler({}, None)["ok"] is True
    manifest, key = _manifest(s3)
    ref = manifest["files"]["vector_reference"]
    body = s3.objects[("bk", key.rsplit("/", 1)[0] + "/vector-reference.json")]
    assert "vector" in calls and ref["sha256"] == hashlib.sha256(body).hexdigest() and ref["bytes"] == len(body)

    s3, calls = _wire(monkeypatch, "gamma")
    def boom(*a, **k):
        raise RuntimeError("index offline")
    monkeypatch.setattr(lf, "_vector_reference", boom)
    assert lf.lambda_handler({}, None)["ok"] is True
    manifest, _ = _manifest(s3)
    assert "vector_reference" not in manifest["files"]


def test_on_any_other_environment_nothing_is_asked_and_nothing_is_written(monkeypatch):
    s3, calls = _wire(monkeypatch, "prod")
    monkeypatch.setattr(lf, "_vector_reference", lambda *a, **k: calls.append("vector"))
    assert lf.lambda_handler({}, None)["ok"] is True
    manifest, _ = _manifest(s3)
    assert "vector" not in calls and set(manifest["files"]) == {"nodes", "relationships", "schema"}
    assert not [k for _, k in s3.objects if "vector-reference" in k]


def test_other_project_and_superseded_nodes_inside_the_nearest_26_still_leave_25_rows_and_the_node_itself_never_appears():
    # in the fake the nearest 26 hold the node itself and 25 other-project nodes: asking 26 and filtering afterwards would return nothing at all
    cands = VecSession.candidates("ENC-TSK-001")
    nearest_26 = sorted(cands, key=lambda c: -c["score"])[:26]
    assert sum(1 for c in nearest_26 if c["project_id"] != "enceladus" or c["sup"]) >= 25
    doc = lf._vector_reference(VecDriver(VecSession()), None, "x")
    for rid, node in doc["nodes"].items():
        got = [r["record_id"] for r in node["results"]]
        assert len(got) == 25 and rid not in got
        assert not any(g.startswith(("OTHER-", "SUP-")) for g in got)
        scores = [r["score"] for r in node["results"]]
        assert scores == sorted(scores, reverse=True)
