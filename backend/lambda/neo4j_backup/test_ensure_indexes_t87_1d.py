"""ENC-TSK-T87-1D: the gamma-only ensure_indexes mode of the backup function. Against fakes; no Neo4j, S3 or Lambda is contacted."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import lambda_function as lf  # noqa: E402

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


def test_the_list_is_the_seven_lookup_keys():
    assert [f"{l}.{p}" for l, p in lf.NEO4J_LOOKUP_INDEXES] == ["Task.record_id", "Issue.record_id", "Feature.record_id", "Plan.record_id", "Lesson.record_id", "Document.record_id", "Project.project_id"]


def test_without_apply_it_only_reads_and_creates_nothing():
    s = FakeSession([lookup_row("Task", "record_id")])
    out = lf._ensure_indexes(FakeDriver(s), None, CFG, False, s3=FakeS3())
    assert not [t for t in s.ran if t.startswith("CREATE")]
    assert out["created"] == [] and out["all_online"] is False and len(out["missing_before"]) == 6


def test_apply_creates_only_the_missing_ones_idempotently_and_reads_the_result():
    s = FakeSession([lookup_row("Task", "record_id"), lookup_row("Issue", "record_id", kind="BTREE")])
    s3 = FakeS3()
    out = lf._ensure_indexes(FakeDriver(s), "neo4j", CFG, True, s3=s3)
    creates = [t for t in s.ran if t.startswith("CREATE INDEX")]
    assert len(creates) == 5 and all(" IF NOT EXISTS " in t for t in creates)
    assert not any("Task" in t for t in creates) and not any("Issue" in t for t in creates)
    assert out["all_online"] is True and len(out["created"]) == 5
    doc = json.loads(s3.puts["neo4j-backups/gamma/ensure-indexes/latest.json"])
    assert doc["apply"] is True and {t["after"] for t in doc["targets"]} == {"exists:ONLINE"}
    again = lf._ensure_indexes(FakeDriver(s), "neo4j", CFG, True, s3=s3)
    assert again["created"] == [] and again["all_online"] is True


def test_a_uniqueness_constraint_or_a_wrong_property_does_not_count_as_covering():
    rows = [lookup_row("Task", "title"), {"name": "c", "type": "LOOKUP", "entityType": "NODE", "labelsOrTypes": [], "properties": [], "state": "ONLINE"},
            {"name": "m", "type": "RANGE", "entityType": "NODE", "labelsOrTypes": ["Task"], "properties": ["record_id", "status"], "state": "ONLINE"}]
    assert lf._covering(rows, "Task", "record_id") is None


def test_a_failed_await_does_not_fail_the_run_the_states_are_the_evidence():
    s = FakeSession([], fail_await=True)
    out = lf._ensure_indexes(FakeDriver(s), None, CFG, True, s3=FakeS3())
    assert len(out["created"]) == 7 and out["all_online"] is True


def test_the_event_must_be_exactly_mode_and_a_boolean_apply_and_only_on_gamma():
    assert lf._ensure_indexes_check({"mode": "ensure_indexes"}, CFG) is False
    assert lf._ensure_indexes_check({"mode": "ensure_indexes", "apply": True}, CFG) is True
    for bad in ({"mode": "ensure_indexes", "apply": "yes"}, {"mode": "ensure_indexes", "labels": ["X"]}, {"mode": "ensure_indexes", "source_engine": "falkordb"}):
        with pytest.raises(lf.EnsureIndexesRefused):
            lf._ensure_indexes_check(bad, CFG)
    with pytest.raises(lf.EnsureIndexesRefused):
        lf._ensure_indexes_check({"mode": "ensure_indexes"}, dict(CFG, env="production"))


def test_the_handler_runs_the_mode_on_neo4j_even_at_stage_falkordb_and_refuses_before_connecting_elsewhere(monkeypatch):
    s = FakeSession([])
    driver = FakeDriver(s)
    opened = []
    monkeypatch.setattr(lf, "_config", lambda: dict(CFG))
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: {"NEO4J_DATABASE": "neo4j"})
    monkeypatch.setattr(lf, "_open_driver", lambda creds: (opened.append("neo4j"), type("D", (), {"verify_connectivity": lambda self: None, "session": driver.session, "close": lambda self: None})())[1])
    monkeypatch.setattr(lf, "_open_falkordb_reader", lambda: opened.append("falkordb"))
    monkeypatch.setattr(lf, "_get_s3", lambda: FakeS3())
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    out = lf.lambda_handler({"mode": "ensure_indexes", "apply": False}, None)
    assert opened == ["neo4j"] and out["mode"] == "ensure_indexes" and out["apply"] is False
    monkeypatch.setattr(lf, "_config", lambda: dict(CFG, env="production"))
    with pytest.raises(lf.BackupError):
        lf.lambda_handler({"mode": "ensure_indexes"}, None)
    assert opened == ["neo4j"]


def test_the_template_carries_the_event_as_a_third_target_of_the_gamma_second_rule_with_apply_false():
    text = (_HERE.parents[2] / "infrastructure" / "cloudformation" / "02-compute.yaml").read_text()
    rule = text[text.index("  Neo4jBackupSecondSchedule:"):text.index("  Neo4jBackupSecondPermission:")]
    assert "Condition: FalkorDBStageOn" in rule
    assert rule.count("Id: neo4j-") == 3 and "Id: neo4j-ensure-indexes" in rule
    assert """Input: '{"mode": "ensure_indexes", "apply": false}'""" in rule
    assert "apply\": true" not in rule
