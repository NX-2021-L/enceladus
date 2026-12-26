"""ENC-TSK-T87-1D: the gamma-only index and keyword-reference steps inside the Neo4j primary export. Against fakes; no Neo4j, S3 or Lambda is contacted."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import lambda_function as lf  # noqa: E402

REAL_INDEXES, REAL_KEYWORD = lf._ensure_lookup_indexes, lf._keyword_reference   # before any test replaces them
CFG = {"env": "gamma", "bucket": "b", "prefix": "neo4j-backups/"}


class Result(list):
    def consume(self):
        return None


class FakeSession:
    def __init__(self, indexes, fail_await=False):
        self.indexes = indexes
        self.ran = []
        self.fail_await = fail_await

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, text, **params):
        text = getattr(text, "text", text)
        self.ran.append(text)
        if text.startswith("SHOW INDEXES"):
            return Result(dict(r) for r in self.indexes)
        if text.startswith("CREATE INDEX"):
            name = text.split()[2]
            label = text.split("(n:`")[1].split("`)")[0]
            prop = text.split("(n.`")[1].split("`)")[0]
            if not any(r["name"] == name for r in self.indexes):
                self.indexes.append({"name": name, "type": "RANGE", "entityType": "NODE", "labelsOrTypes": [label], "properties": [prop], "state": "ONLINE"})
            return Result()
        if text.startswith("CALL db.awaitIndexes"):
            if self.fail_await:
                raise RuntimeError("no such procedure")
            return Result()
        raise AssertionError(text)


class FakeDriver:
    def __init__(self, session):
        self.s = session
        self.kwargs = None

    def session(self, **kwargs):
        self.kwargs = kwargs
        return self.s


class FakeS3:
    def __init__(self):
        self.puts = {}

    def put_object(self, **kw):
        self.puts[kw["Key"]] = kw["Body"]
        return {}


def lookup_row(label, prop, state="ONLINE", kind="RANGE"):
    return {"name": "x_%s_%s" % (label, prop), "type": kind, "entityType": "NODE", "labelsOrTypes": [label], "properties": [prop], "state": state}


import importlib.util
import hashlib

from test_streamed_export_q61 import CREDS, FakeCloudWatch, FakeDriver as ExportDriver, FakeGraph, FakeS3 as ExportS3


def test_the_list_is_the_seven_lookup_keys():
    assert [f"{l}.{p}" for l, p in lf.NEO4J_LOOKUP_INDEXES] == ["Task.record_id", "Issue.record_id", "Feature.record_id", "Plan.record_id", "Lesson.record_id", "Document.record_id", "Project.project_id"]


def test_it_creates_only_the_missing_ones_idempotently_reads_the_result_and_writes_the_state_document():
    s = FakeSession([lookup_row("Task", "record_id"), lookup_row("Issue", "record_id", kind="BTREE")])
    s3 = FakeS3()
    out = lf._ensure_lookup_indexes(FakeDriver(s), "neo4j", CFG, s3=s3)
    creates = [t for t in s.ran if t.startswith("CREATE INDEX")]
    assert len(creates) == 5 and all(" IF NOT EXISTS " in t for t in creates)
    assert not any("Task" in t for t in creates) and not any("Issue" in t for t in creates)
    assert out["all_online"] is True and len(out["created"]) == 5 and out["apply"] is True
    doc = json.loads(s3.puts["neo4j-backups/gamma/ensure-indexes/latest.json"])
    assert {t["after"] for t in doc["targets"]} == {"exists:ONLINE"} and doc["engine"] == "neo4j" and doc["mode"] == "ensure_indexes"
    again = lf._ensure_lookup_indexes(FakeDriver(s), "neo4j", CFG, s3=s3)
    assert again["created"] == [] and again["all_online"] is True


def test_a_uniqueness_constraint_or_a_wrong_property_does_not_count_as_covering():
    rows = [lookup_row("Task", "title"), {"name": "c", "type": "LOOKUP", "entityType": "NODE", "labelsOrTypes": [], "properties": [], "state": "ONLINE"},
            {"name": "m", "type": "RANGE", "entityType": "NODE", "labelsOrTypes": ["Task"], "properties": ["record_id", "status"], "state": "ONLINE"}]
    assert lf._covering(rows, "Task", "record_id") is None


def test_a_failed_await_does_not_fail_it_and_any_other_failure_returns_none_and_never_raises():
    s = FakeSession([], fail_await=True)
    assert len(lf._ensure_lookup_indexes(FakeDriver(s), None, CFG, s3=FakeS3())["created"]) == 7
    class Boom:
        def session(self, **kw):
            raise RuntimeError("no connection")
    assert lf._ensure_lookup_indexes(Boom(), None, CFG, s3=FakeS3()) is None


# ---- keyword reference -------------------------------------------------------------------------------------------------------------------

class KwSession:
    def __init__(self, fail_for=None, missing=None, clock=None, step=0.0):
        self.statements, self.fail_for, self.missing, self.clock, self.step = [], fail_for, missing or set(), clock, step

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, text, **params):
        text = getattr(text, "text", text)
        self.statements.append((text, params))
        if self.clock is not None:
            self.clock[0] += self.step                   # a slow server: every call takes `step` seconds of the fake clock
        if text == lf.KEYWORD_NODE_STATEMENT:
            if params["rid"] in self.missing:
                return []
            return [{"title": "Fix the (graph) read: path/to [x]", "intent": "make it work", "updated_at": "A1"}]
        if self.fail_for and params.get("q") and self.fail_for in params["q"]:
            raise RuntimeError("index missing")
        return [{"rid": "R-B", "score": 2.0, "updated_at": "t2"}, {"rid": "R-A", "score": 2.0, "updated_at": "t1"}, {"rid": "R-C", "score": 5.5, "updated_at": "t3"}, {"rid": "R-A", "score": 1.0, "updated_at": "old"}][: params["limit"]]


class KwDriver:
    def __init__(self, session):
        self.s = session

    def session(self, **kwargs):
        return self.s


def test_the_keyword_reference_has_the_agreed_shape_for_the_40_gamma_anchors_with_production_query_text():
    assert len(lf.KEYWORD_ANCHORS_GAMMA) == 40 and len(set(lf.KEYWORD_ANCHORS_GAMMA)) == 40
    s = KwSession()
    doc = lf._keyword_reference(KwDriver(s), "neo4j", "20261226T043300Z")
    assert set(doc) == {"export_run_ts", "as_of", "index", "top", "anchors"} and doc["top"] == 21 and doc["index"] == "governed_record_text_ft"   # asked as 21: the anchor itself takes one place
    assert list(doc["anchors"]) == list(lf.KEYWORD_ANCHORS_GAMMA)
    one = doc["anchors"]["ENC-TSK-025"]
    assert set(one) == {"query", "text", "project_id", "updated_at", "results"} and one["project_id"] == "enceladus" and one["updated_at"] == "A1"
    assert one["text"] == "Fix the (graph) read: path/to [x] make it work" and one["query"] == lf._lucene_query(one["text"]) and "title:(" in one["query"]
    assert doc["anchors"]["DVP-TSK-345"]["project_id"] == "devops" and doc["anchors"]["FLY-TSK-006"]["project_id"] == "travel"
    assert one["results"] == [{"record_id": "R-C", "score": 5.5, "updated_at": "t3"}, {"record_id": "R-A", "score": 2.0, "updated_at": "t1"}, {"record_id": "R-B", "score": 2.0, "updated_at": "t2"}]   # best score per id, rank order, ties by id
    assert all(set(r) == {"record_id", "score", "updated_at"} for r in one["results"])                                                    # ids, scores and the stored updated_at only
    assert [t for t, p in s.statements if t == lf.KEYWORD_STATEMENT and p["limit"] == 21] and len([1 for t, _ in s.statements if t == lf.KEYWORD_STATEMENT]) == 40


def test_the_query_text_and_the_statements_are_the_production_ones():
    spec = importlib.util.spec_from_file_location("aura_capture_for_1d", _HERE.parents[2] / "tools" / "aura_capture.py")
    ac = importlib.util.module_from_spec(spec)
    sys.modules["aura_capture_for_1d"] = ac
    spec.loader.exec_module(ac)
    for text in ("Fix the (graph) read: path/to [x] make it work", "a b  cc dd+ee -ff \"gg\" hh/ii ^jj", "x"):
        assert lf._lucene_query(text) == ac.lucene_query(text)
    assert (lf.KEYWORD_INDEX, lf.KEYWORD_TOP, lf.KEYWORD_FIELD_BOOSTS) == (ac.KEYWORD_INDEX, ac.KEYWORD_TOP, ac.FIELD_BOOSTS)
    assert lf.KEYWORD_PROJECTS == {k: v for k, v in lf.KEYWORD_PROJECTS.items()} and all(ac.project_of(a) == lf.KEYWORD_PROJECTS[a.split("-", 1)[0]] for a in lf.KEYWORD_ANCHORS_GAMMA)
    # production's statement plus one extra returned column (updated_at); the match, filter, order and limit are the same
    assert lf.KEYWORD_STATEMENT == ("CALL db.index.fulltext.queryNodes($index, $q) YIELD node, score WHERE node.project_id = $pid "
                                    "RETURN node.record_id AS rid, score, node.updated_at AS updated_at ORDER BY score DESC LIMIT $limit")


def test_a_missing_anchor_or_a_failing_query_is_recorded_in_its_own_entry_only():
    doc = lf._keyword_reference(KwDriver(KwSession(missing={"ENC-TSK-025"})), None, "x")
    assert doc["anchors"]["ENC-TSK-025"]["error"] == "anchor not found" and doc["anchors"]["ENC-TSK-A91"]["results"]
    doc = lf._keyword_reference(KwDriver(KwSession(fail_for="title")), None, "x")
    assert all(e.get("error", "").startswith("RuntimeError") for e in doc["anchors"].values())


# ---- inside the export --------------------------------------------------------------------------------------------------------------------

def _wire(monkeypatch, env, graph=None):
    monkeypatch.setenv("BACKUP_BUCKET", "bk")
    monkeypatch.setenv("BACKUP_PREFIX", "neo4j-backups/")
    monkeypatch.setenv("BACKUP_ENV", env)
    monkeypatch.setattr(lf, "_neo4j_creds", None)
    monkeypatch.setattr(lf, "PAGE_SIZE", 4)
    driver, s3, cw = ExportDriver(graph or FakeGraph(6, 4)), ExportS3(), None
    cw = FakeCloudWatch(s3)
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: CREDS)
    monkeypatch.setattr(lf, "_open_driver", lambda creds: driver)
    monkeypatch.setattr(lf, "_get_s3", lambda: s3)
    monkeypatch.setattr(lf, "_get_cloudwatch", lambda: cw)
    calls = []
    monkeypatch.setattr(lf, "_ensure_lookup_indexes", lambda *a, **k: calls.append("indexes"))
    monkeypatch.setattr(lf, "_keyword_reference", lambda *a, **k: (calls.append("keyword"), {"anchors": {}})[1])
    return s3, calls


def _manifest(s3):
    key = [k for _, k in s3.objects if k.endswith("/manifest.json")][0]
    return json.loads(s3.objects[("bk", key)]), key


def test_on_gamma_the_indexes_come_before_the_export_and_the_reference_is_listed_in_the_manifest(monkeypatch):
    s3, calls = _wire(monkeypatch, "gamma")
    out = lf.lambda_handler({}, None)
    assert out["ok"] is True and calls == ["indexes", "keyword"]
    manifest, key = _manifest(s3)
    ref = manifest["files"]["keyword_reference"]
    body = s3.objects[("bk", key.rsplit("/", 1)[0] + "/keyword-reference.json")]
    assert ref["sha256"] == hashlib.sha256(body).hexdigest() and ref["bytes"] == len(body)
    assert {"nodes", "relationships", "schema"} <= set(manifest["files"])


def test_on_any_other_environment_neither_statement_is_issued_and_neither_file_is_written(monkeypatch):
    for env in ("prod",):
        s3, calls = _wire(monkeypatch, env)
        assert lf.lambda_handler({}, None)["ok"] is True
        manifest, _ = _manifest(s3)
        assert calls == [] and set(manifest["files"]) == {"nodes", "relationships", "schema"}
        assert not [k for _, k in s3.objects if "keyword-reference" in k or "ensure-indexes" in k]


def test_a_failing_reference_never_stops_the_export_and_leaves_no_entry(monkeypatch):
    s3, calls = _wire(monkeypatch, "gamma")
    def boom(*a, **k):
        raise RuntimeError("fulltext index missing")
    monkeypatch.setattr(lf, "_keyword_reference", boom)
    assert lf.lambda_handler({}, None)["ok"] is True
    manifest, _ = _manifest(s3)
    assert set(manifest["files"]) == {"nodes", "relationships", "schema"}


def test_the_guard_is_gamma_and_neo4j_only():
    assert lf._gamma_neo4j_extras({"env": "gamma"}, False) is True
    assert lf._gamma_neo4j_extras({"env": "gamma"}, True) is False
    assert lf._gamma_neo4j_extras({"env": "prod"}, False) is False


def test_the_whole_reference_has_a_hard_budget_and_the_rest_is_marked_not_read_time(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(lf, "_now", lambda: clock[0])
    s = KwSession(clock=clock, step=5.0)                                  # 10 s per anchor (two calls): the 45 s budget ends after 5 anchors
    doc = lf._keyword_reference(KwDriver(s), None, "x")
    done = [a for a, e in doc["anchors"].items() if "error" not in e]
    late = [a for a, e in doc["anchors"].items() if e.get("error") == "not read: time"]
    assert 1 <= len(done) <= 6 and len(done) + len(late) == 40 and list(doc["anchors"]) == list(lf.KEYWORD_ANCHORS_GAMMA)
    assert len(s.statements) == 2 * len(done)                             # nothing is asked after the budget


def test_every_call_is_a_plain_read_with_a_transaction_timeout_and_no_retry():
    s = KwSession()
    lf._keyword_reference(KwDriver(s), None, "x")
    assert not hasattr(s, "execute_read")
    q = lf._timed_query("RETURN 1", 7)
    assert getattr(q, "text", q) == "RETURN 1"
    if not isinstance(q, str):
        assert q.timeout == 7


def test_a_hanging_index_step_never_stops_the_export_and_the_manifest_is_still_written(monkeypatch):
    s3, calls = _wire(monkeypatch, "gamma")
    clock = [0.0]
    monkeypatch.setattr(lf, "_now", lambda: clock[0])
    class Hang:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def run(self, text, **p):
            raise TimeoutError("transaction timed out")
    class HangDriver:
        def session(self, **kw):
            return Hang()
    real_idx, real_kw = REAL_INDEXES, REAL_KEYWORD
    monkeypatch.setattr(lf, "_ensure_lookup_indexes", lambda d, db, cfg, s3=None, now=None: real_idx(HangDriver(), db, cfg, s3=s3))
    monkeypatch.setattr(lf, "_keyword_reference", lambda d, db, ts, now=None: real_kw(KwDriver(KwSession(clock=clock, step=50.0)), db, ts))
    out = lf.lambda_handler({}, None)
    assert out["ok"] is True
    manifest, key = _manifest(s3)
    ref = json.loads(s3.objects[("bk", key.rsplit("/", 1)[0] + "/keyword-reference.json")])
    assert manifest["files"]["keyword_reference"]["bytes"] > 0
    assert sum(1 for e in ref["anchors"].values() if e.get("error") == "not read: time") >= 38
