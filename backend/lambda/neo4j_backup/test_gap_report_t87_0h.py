"""ENC-TSK-T87-0H criterion 4: the morning-after gap report."""
from __future__ import annotations

import ast
import datetime as dt
import importlib.util
import json
import logging
import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.append(str(_HERE.parent / "graph_sync"))

import gap_report as gr  # noqa: E402
import lambda_function as lf  # noqa: E402
from test_streamed_export_q61 import CREDS, FakeCloudWatch, FakeDriver, FakeGraph, FakeS3  # noqa: E402

START = dt.datetime(2026, 12, 25, 9, 0, 0, tzinfo=dt.timezone.utc)
BEFORE, AFTER = "2026-12-25T08:59:00Z", "2026-12-25T09:00:30Z"


def N(key, labels=("Task",), **props):
    p = {"record_id": key, **props}
    return {"labels": list(labels), "key_prop": "record_id", "key": key, "properties": p}


def R(a, b, typ="RELATED_TO", **props):
    return {"type": typ, "start_key": a, "end_key": b, "start_labels": ["Task"], "end_labels": ["Task"], "properties": props}


def run(ex_nodes, fk_nodes, ex_rels=(), fk_rels=()):
    c, f = gr.Collector(), gr.Collector()
    for n in ex_nodes:
        c.add_node(n)
    for r in ex_rels:
        c.add_rel(r)
    for n in fk_nodes:
        f.add_node(n)
    for r in fk_rels:
        f.add_rel(r)
    return gr.compare(c, f, START)


# ---- the rule is the plane's rule ----

def test_the_digest_rule_is_the_plane_rule():
    spec = importlib.util.spec_from_file_location("plane_ops", _HERE.parent.parent.parent / "infrastructure" / "graph-plane" / "graph_plane_ops.py")
    plane = importlib.util.module_from_spec(spec)
    sys.modules["plane_ops"] = plane
    spec.loader.exec_module(plane)
    assert plane.VECTOR_MIN_DIM == gr.VECTOR_MIN_DIM
    assert tuple(plane.COMPARE_LEFT_OUT_PROPERTIES) == gr.LEFT_OUT_PROPERTIES
    vec = [0.1 * i for i in range(40)]
    for props in ({}, {"a": 1}, {"a": 1.0, "b": None}, {"a": 0.1 + 0.2}, {"emb": vec}, {"embedding": "x", "t": [1, 2.5, "s"]},
                  {"flow_weight": 3.0, "w": 2}, {"m": {"x": 1, "y": None}}, {"f": float("nan")}):
        assert gr.property_digest(props) == plane.property_digest(props), props


def test_null_equals_absent_numbers_unify_and_flow_properties_are_left_out():
    assert gr.property_digest({"a": 1, "b": None}) == gr.property_digest({"a": 1.0})
    assert gr.property_digest({"a": 1, "flow_weight": 0.3}) == gr.property_digest({"a": 1, "flow_weight": 0.9})
    assert gr.property_digest({"a": 1}) != gr.property_digest({"a": 2})


# ---- the classes ----

def test_missing_and_different_are_listed_by_id_with_totals():
    r = run([N("A", t="x"), N("B", t="x"), N("C", t="x")], [N("A", t="x"), N("B", t="CHANGED")],
            [R("A", "B"), R("B", "C", w=1), R("A", "C")], [R("A", "B"), R("B", "C", w=2)])
    assert r["totals"] == {"nodes_missing": 1, "nodes_different": 1, "relationships_missing": 1, "relationships_different": 1}
    assert r["ids"]["nodes_missing"] == ["Task:C"]
    assert r["ids"]["nodes_different"] == ["Task:B"]
    assert r["ids"]["relationships_missing"] == ["RELATED_TO|Task:A->Task:C"]
    assert r["ids"]["relationships_different"] == ["RELATED_TO|Task:B->Task:C"]
    assert r["also_counted"]["equal"] == 1 and r["also_counted"]["rels_equal"] == 1
    text = json.dumps(r)
    assert "CHANGED" not in text and '"t"' not in text and "digest" not in text   # ids and counts only, no property contents


def test_a_record_changed_after_the_export_started_is_left_out_and_counted():
    ex = [N("A", t="x", updated_at=BEFORE), N("B", t="x", updated_at=BEFORE)]
    fk = [N("A", t="x", updated_at=BEFORE), N("B", t="NEW", updated_at=AFTER)]
    r = run(ex, fk)
    assert r["totals"]["nodes_different"] == 0
    assert r["also_counted"]["changed_after_export_started"] == 1
    # a relationship with an end node that changed after the start, or created after it, is left out too
    r2 = run(ex + [N("C")], fk + [N("C")], [R("A", "B", w=1), R("A", "C", w=1), R("A", "C", typ="OTHER", w=1)],
             [R("A", "B", w=2), R("A", "C", w=2, created_at=AFTER), R("A", "C", typ="OTHER", w=2)])
    assert r2["totals"]["relationships_different"] == 1                      # only OTHER: an old edge between two unchanged nodes
    assert r2["also_counted"]["rels_changed_after_export_started"] == 2


def test_extras_are_counted_never_listed_and_neo4j_only_nodes_are_by_design():
    r = run([N("A"), N("G", labels=("GdsProjectionMeta",))], [N("A"), N("X")])
    assert r["totals"] == {"nodes_missing": 0, "nodes_different": 0, "relationships_missing": 0, "relationships_different": 0}
    assert r["also_counted"]["extra_on_falkordb"] == 1 and r["also_counted"]["neo4j_only_by_design"] == 1


def test_at_most_200_ids_per_class_with_the_true_total():
    r = run([N("K%04d" % i) for i in range(250)], [])
    assert r["totals"]["nodes_missing"] == 250 and len(r["ids"]["nodes_missing"]) == 200


def test_a_record_without_a_stable_key_is_counted_not_guessed():
    r = run([{"labels": ["Task"], "key": None, "properties": {}}], [])
    assert r["without_stable_key"]["export"]["nodes"] == 1


# ---- inside the nightly: never fails it, only where it should run ----

class GapReader:
    """The graph function's FalkorDB as the export pages it: integer ids, keyset pages by $min_id."""
    engine_name = "falkordb"
    _fn, _graph = "enceladus-graph-gamma-fn", "enceladus"
    last_response_bytes = 0

    def __init__(self, graph, drop_node=None, change_node=None, boom=None):
        ids = {n["eid"]: i + 1 for i, n in enumerate(graph.nodes)}
        self.boom = boom
        self.nodes = [{"eid": ids[n["eid"]], "labels": n["labels"], "props": dict(n["props"])} for n in graph.nodes if n["props"].get("record_id") != drop_node]
        for n in self.nodes:
            if n["props"].get("record_id") == change_node:
                n["props"]["title"] = "CHANGED"
        keep = {n["eid"] for n in self.nodes}
        self.rels = [dict(r, eid=i + 1, start_eid=ids[r["start_eid"]], end_eid=ids[r["end_eid"]]) for i, r in enumerate(graph.rels)
                     if ids[r["start_eid"]] in keep and ids[r["end_eid"]] in keep]
        self.closed = False

    def read(self, cypher, params=None, **kw):
        if self.boom:
            raise self.boom
        rows = self.nodes if cypher.startswith("MATCH (n) WHERE id(n)") else self.rels
        return [dict(r) for r in rows if r["eid"] >= params["min_id"]][:params["page"]]

    def close(self):
        self.closed = True


class FakeTables:
    """The two tables as scan pages them; ``denied`` answers as IAM does before the grant."""

    def __init__(self, rows=None, denied=False):
        self.rows, self.denied, self.scanned = rows or {}, denied, []

    def scan(self, **kw):
        if self.denied:
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "Scan")
        self.scanned.append(kw["TableName"])
        rows = self.rows.get(kw["TableName"], [])
        at = kw.get("ExclusiveStartKey", {}).get("n", 0)
        page = {"Items": [{k: {"S": v} for k, v in row.items()} for row in rows[at:at + 2]]}
        if at + 2 < len(rows):
            page["LastEvaluatedKey"] = {"n": at + 2}
        return page


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setenv("BACKUP_BUCKET", "bk")
    monkeypatch.setenv("BACKUP_PREFIX", "neo4j-backups/")
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    monkeypatch.setenv("GRAPH_ENGINE", "dual-write")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "enceladus-graph-gamma-fn")
    monkeypatch.setenv("GRAPH_DUAL_WRITE_GRAPH", "enceladus")
    monkeypatch.setattr(lf, "_neo4j_creds", None)
    monkeypatch.setattr(lf, "PAGE_SIZE", 4)
    monkeypatch.setattr(lf, "FALKORDB_NODE_PAGE", 4)
    monkeypatch.setattr(lf, "FALKORDB_REL_PAGE", 4)
    s3 = FakeS3()
    graph = FakeGraph(8, 6)
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: CREDS)
    monkeypatch.setattr(lf, "_open_driver", lambda creds: FakeDriver(graph))
    monkeypatch.setattr(lf, "_get_s3", lambda: s3)
    monkeypatch.setattr(lf, "_dynamodb", lambda: FakeTables())
    monkeypatch.setattr(lf, "_get_cloudwatch", lambda: FakeCloudWatch(s3))

    def use(reader):
        monkeypatch.setattr(lf, "_open_gap_reader", lambda budget: reader)
        return s3
    return graph, use


def _doc(s3):
    return json.loads(s3.objects[[k for k in s3.objects if k[1].endswith("gap-report.json")][0]])


def test_the_nightly_writes_the_report_and_one_log_line(wired, caplog):
    graph, use = wired
    s3 = use(GapReader(graph, drop_node="ENC-TSK-0001", change_node="ENC-TSK-0002"))
    with caplog.at_level(logging.INFO):
        out = lf.lambda_handler({}, None)
    assert out["ok"] and out["gap_report"]["status"] == "differences"
    d = _doc(s3)
    assert d["key"].startswith("neo4j-backups/gamma/") and d["key"].endswith("/gap-report.json")
    assert d["ids"]["nodes_missing"] == ["Task:ENC-TSK-0001"]
    assert d["ids"]["nodes_different"] == ["Task:ENC-TSK-0002"]
    assert d["totals"]["relationships_missing"] >= 1       # the dropped node's edges
    assert len([r for r in caplog.records if r.getMessage().startswith("[GAP-REPORT]")]) == 1
    assert ("bk", "neo4j-backups/gamma/latest.json") in s3.objects


def test_a_failed_comparison_never_fails_the_export(wired):
    graph, use = wired
    s3 = use(GapReader(graph, boom=RuntimeError("graph function error: Timeout")))
    out = lf.lambda_handler({}, None)
    assert out["ok"] and out["gap_report"]["status"] == "failed"
    assert "Timeout" in _doc(s3)["error"]
    assert ("bk", "neo4j-backups/gamma/latest.json") in s3.objects


def test_the_export_is_still_ok_when_the_document_itself_cannot_be_written(wired, monkeypatch):
    graph, use = wired
    s3 = use(GapReader(graph))
    real = lf._put_json
    monkeypatch.setattr(lf, "_put_json", lambda s3_, b, k, d: (_ for _ in ()).throw(RuntimeError("s3 down")) if k.endswith("gap-report.json") else real(s3_, b, k, d))
    out = lf.lambda_handler({}, None)
    assert out["ok"] and out["gap_report"]["status"] == "failed"


def test_with_too_little_time_left_it_is_skipped_and_says_so(wired):
    graph, use = wired
    s3 = use(GapReader(graph))

    class Ctx:
        @staticmethod
        def get_remaining_time_in_millis():
            return 100_000
    out = lf.lambda_handler({}, Ctx())
    assert out["ok"] and out["gap_report"]["status"] == "skipped"
    assert "no time left" in _doc(s3)["reason"]


@pytest.mark.parametrize("env", [{"GRAPH_ENGINE": "neo4j"}, {"BACKUP_ENV": "prod"}, {"FALKORDB_FUNCTION_NAME": ""}, {"GRAPH_DUAL_WRITE_GRAPH": ""}])
def test_it_runs_nowhere_else(wired, monkeypatch, env):
    graph, use = wired
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    s3 = use(GapReader(graph))
    out = lf.lambda_handler({}, None)
    assert out["ok"] and "gap_report" not in out
    assert not [k for k in s3.objects if k[1].endswith("gap-report.json")]


def test_the_second_nightly_and_the_falkordb_export_write_no_report(wired):
    graph, use = wired
    s3 = use(GapReader(graph))
    out = lf.lambda_handler({"source_engine": "neo4j"}, None)
    assert out["ok"] and "gap_report" not in out


def test_the_second_side_keeps_no_full_record(wired):
    graph, use = wired
    use(GapReader(graph))
    seen = {}
    real = gr.Collector.add_node

    def spy(self, rec):
        seen.setdefault("n", 0)
        seen["n"] += 1
        real(self, rec)
    gr.Collector.add_node = spy
    try:
        out = lf.lambda_handler({}, None)
    finally:
        gr.Collector.add_node = real
    assert out["ok"] and seen["n"] >= 2 * 8 - 2   # both sides streamed through a collector
    c = gr.Collector()
    c.add_node(N("A", t="x" * 1000))
    assert "xxxx" not in repr(dict(c.nodes))       # id, digest, time property and label set only


def _export_files(s3):
    return {k[1].rsplit("/", 1)[1]: v for k, v in s3.objects.items() if k[1].endswith((".ndjson.gz", "schema.json"))}


@pytest.mark.parametrize("method", ["add_node", "add_rel"])
def test_an_error_while_collecting_never_touches_the_export(wired, monkeypatch, caplog, method):
    graph, use = wired
    s3 = use(GapReader(graph, boom=AssertionError("FalkorDB must not be read after a failed collection")))
    monkeypatch.setattr(lf, "_gap_report_wanted", lambda fk, cfg: False)
    assert lf.lambda_handler({}, None)["ok"]
    plain = _export_files(s3)
    s3.objects.clear()
    monkeypatch.setattr(lf, "_gap_report_wanted", lambda fk, cfg: not fk)

    real = getattr(lf.gap_report.Collector, method)
    calls = []

    def failing(self, rec):
        calls.append(1)
        if len(calls) == 3:  # a middle record
            raise TypeError("secret record content")
        real(self, rec)
    monkeypatch.setattr(lf.gap_report.Collector, method, failing)

    with caplog.at_level(logging.INFO):
        out = lf.lambda_handler({}, None)

    assert out["ok"] and out["gap_report"]["status"] == "failed"
    assert len(calls) == 3  # collecting stopped at the first error
    assert len(plain) >= 2 and _export_files(s3) == plain
    d = _doc(s3)
    assert d["status"] == "failed" and d["error"] == "TypeError" and "secret record content" not in json.dumps(d)
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[GAP-REPORT]")]
    assert len(lines) == 1 and "status=failed" in lines[0] and "secret" not in lines[0]
    assert ("bk", "neo4j-backups/gamma/latest.json") in s3.objects


# ---- ENC-TSK-T87-0L: the log line prints 0, never None, for changed_after_export -----------------------------------------------------

def test_the_log_line_prints_zero_not_none_when_no_record_changed_after_the_export():
    doc = {"status": "ok", "totals": {"nodes_missing": 0, "nodes_different": 0, "relationships_missing": 0, "relationships_different": 0},
           "also_counted": {"nodes_equal": 5}, "key": "k"}
    line = gr.log_line(doc)
    assert "changed_after_export=0 " in line and "None" not in line


def test_the_log_line_prints_the_counted_value_when_there_is_one_and_unknown_when_no_comparison_ran():
    doc = {"status": "ok", "totals": {}, "also_counted": {"changed_after_export_started": 3}, "key": "k"}
    assert "changed_after_export=3 " in gr.log_line(doc)
    failed = {"status": "failed", "totals": {}, "key": "k"}
    assert "changed_after_export=unknown " in gr.log_line(failed) and "None" not in gr.log_line(failed).split("changed_after_export=")[1].split(" ")[0]


# ---- ENC-TSK-V40-0C: ok only with nothing unexplained, and FalkorDB against the tracker ----

def test_ok_only_when_nothing_is_left_unexplained():
    assert run([N("A")], [N("A")], [R("A", "A")], [R("A", "A", flow_cycle="c1", flow_weight=0.4)])["status"] == "ok"
    extra = run([N("A")], [N("A"), N("X")])
    assert extra["status"] == "differences" and extra["unexplained"] == {"extra_on_falkordb": 1}
    assert run([N("A", t=1)], [N("A", t=2)])["status"] == "differences"
    keyless = run([{"labels": ["Task"], "key": None, "properties": {}}], [])
    assert keyless["status"] == "differences"


def _facts(nodes, rels=()):
    f = gr.Collector(facts=True)
    for n in nodes:
        f.add_node(n)
    for r in rels:
        f.add_rel(r)
    return f


def test_the_tracker_check_lists_what_the_graph_does_not_hold_as_the_tables_say():
    tracker = [{"record_id": "task#A", "record_type": "task", "title": "one", "status": "open"},
               {"record_id": "task#B", "record_type": "task", "title": "two", "status": "open"},
               {"record_id": "task#C", "record_type": "task", "title": "three", "status": "open"},
               {"record_id": "task#P", "record_type": "task"},
               {"record_id": "task#NEW", "record_type": "task", "updated_at": AFTER},
               {"record_id": "counter#task", "record_type": "task"},
               {"record_id": "rel#1", "record_type": "relationship", "relationship_type": "relates-to", "source_id": "A", "target_id": "B"},
               {"record_id": "rel#2", "record_type": "relationship", "relationship_type": "blocks", "source_id": "A", "target_id": "B",
                "status": "archived"}]
    documents = [{"document_id": "DOC-1", "title": "d"}]
    fk = _facts([N("A", title="one", status="open"), N("B", title="two", status="closed"), N("P", is_placeholder=True),
                 N("DOC-1", labels=("Document",), title="d"), N("GONE"), N("G1", labels=("Generation",)), N("S", labels=("AgentSession",))],
                [R("A", "GONE", source_id="A"), R("A", "B")])   # the second edge is field-derived: not compared
    r = gr.tracker_compare(tracker, documents, fk, START)
    assert r["status"] == "differences"
    assert r["ids"] == {"node_missing": ["Task:C"], "node_placeholder": ["Task:P"], "node_different": ["Task:B (status)"],
                        "node_extra": ["Task:GONE"], "relationship_missing": ["RELATED_TO|A|B"],
                        "relationship_extra": ["RELATED_TO|A|GONE"]}
    assert r["changed_after_export_started"] == 1 and "one" not in json.dumps(r)
    assert gr.tracker_compare(tracker[:1], [], _facts([N("A", title="one", status="open")]), START)["status"] == "ok"


def test_the_copied_maps_are_graph_syncs():
    tree = ast.parse((_HERE.parent / "graph_sync" / "lambda_function.py").read_text())
    maps = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
            if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in ("RECORD_TYPE_TO_LABEL", "RELATIONSHIP_TYPE_TO_EDGE_LABEL")}
    assert gr.TRACKER_LABELS == maps["RECORD_TYPE_TO_LABEL"]
    assert gr.EDGE_TYPES == maps["RELATIONSHIP_TYPE_TO_EDGE_LABEL"]


def _check_doc(s3):
    return json.loads(s3.objects[[k for k in s3.objects if k[1].endswith("tracker-check.json")][0]])


def test_the_nightly_checks_the_gamma_tables_and_writes_its_own_document(wired, monkeypatch, caplog):
    graph, use = wired
    s3 = use(GapReader(graph))
    tables = FakeTables({"devops-project-tracker-gamma": [{"record_id": "task#ENC-TSK-NOPE", "record_type": "task"}] * 3})
    monkeypatch.setattr(lf, "_dynamodb", lambda: tables)
    with caplog.at_level(logging.INFO):
        out = lf.lambda_handler({}, None)
    assert out["gap_report"]["tracker_check"]["status"] == "differences"
    assert set(tables.scanned) == {"devops-project-tracker-gamma", "documents-gamma"}
    assert _check_doc(s3)["ids"]["node_missing"] == ["Task:ENC-TSK-NOPE"]
    assert len([r for r in caplog.records if r.getMessage().startswith("[TRACKER-CHECK]")]) == 1


def test_without_the_grant_it_says_not_permitted_and_the_rest_is_unchanged(wired, monkeypatch):
    graph, use = wired
    s3 = use(GapReader(graph))
    monkeypatch.setattr(lf, "_dynamodb", lambda: FakeTables(denied=True))
    out = lf.lambda_handler({}, None)
    assert out["ok"] and out["gap_report"]["status"] == "differences"   # the export itself is unaffected
    assert out["gap_report"]["tracker_check"]["status"] == "not_permitted" and _check_doc(s3)["status"] == "not_permitted"


def test_an_unread_graph_skips_the_tracker_check(wired):
    graph, use = wired
    s3 = use(GapReader(graph, boom=RuntimeError("graph function error: Timeout")))
    out = lf.lambda_handler({}, None)
    assert out["ok"] and out["gap_report"]["tracker_check"]["status"] == "skipped" and _check_doc(s3)["status"] == "skipped"
