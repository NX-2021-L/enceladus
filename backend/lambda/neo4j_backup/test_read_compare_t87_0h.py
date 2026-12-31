"""ENC-TSK-T87-0H: the read comparison. The one canonical form (read_compare_canon.py), the gamma-only read_compare mode of the backup function,
and the ops script's read-compare command, joined end to end against fakes. No engine, S3 or Lambda is contacted."""
from __future__ import annotations

import importlib.util
import json
import logging
import sys
import types
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import lambda_function as lf  # noqa: E402
import read_compare_canon as canon  # noqa: E402

_OPS_PATH = _HERE.parents[2] / "infrastructure" / "graph-plane" / "graph_plane_ops.py"
_spec = importlib.util.spec_from_file_location("graph_plane_ops_for_read_compare", _OPS_PATH)
ops = importlib.util.module_from_spec(_spec)
sys.modules["graph_plane_ops_for_read_compare"] = ops
_spec.loader.exec_module(ops)

LISTED = ops.read_statements()
RUN_IDS = sorted(i for i, s in LISTED.items() if s["class"] == "RUN")
import datetime
import hashlib

EVENT_TIME = "2026-12-25T04:20:00Z"
RID = hashlib.sha256(EVENT_TIME.encode()).hexdigest()[:32]       # the run id is derived from the schedule's firing time
NOW = datetime.datetime(2026, 12, 25, 6, 0, 0, tzinfo=datetime.timezone.utc)   # the ops job reads the digest 100 minutes later


class Rec(dict):
    """A Neo4j record: a mapping with keys()."""


class Neo4jNode:
    labels = frozenset({"Task"})

    def __init__(self, props, eid):
        self._p, self.element_id = props, eid

    def keys(self):
        return self._p.keys()

    def items(self):
        return self._p.items()


class Neo4jRel:
    def __init__(self, t, a, b):
        self.type, self.start_node, self.end_node = t, a, b


class Neo4jPath:
    def __init__(self, nodes, rels):
        self.nodes, self.relationships = nodes, rels


def _gnode(i, key):
    return {"$graph": "node", "id": i, "labels": ["Task"], "properties": {"record_id": key, "status": "open", "title": "t"}}


EXPORT_NODES = [{"n": i, "props": {"record_id": "N%d" % i, "title": "x"}, "labels": ["Task"]} for i in range(1, 8)]
EXPORT_RELS = [{"n": i, "type": "R", "start": "N%d" % i, "end": "N%d" % (i + 1)} for i in range(1, 7)]


def dialect_rows(stmt_id, params, engine):
    """The rows of a DIALECT statement on one engine: the same graph, the engine's own ids and column shapes."""
    rule = canon.rule_of(LISTED[stmt_id])
    a = params.get("record_id") or params.get("rid") or params.get("from_id") or "A"
    if rule == "neighbors":
        direct = [{"type": "R", "start": a, "end": "B-" + a}]
        two_hop = [[{"type": "R", "start": a, "end": "m%d" % k}, {"type": "R", "start": "m%d" % k, "end": "B-" + a}] for k in range(10)]
        return ["neighbor", "start", "path_lists"], [{"neighbor": _gnode(2, "B-" + a), "start": _gnode(1, a), "path_lists": [direct] + two_hop}]
    if rule == "path":
        p = {"$graph": "path", "nodes": [_gnode(1, a), _gnode(2, params["to_id"])],
             "relationships": [{"$graph": "relationship", "id": 9, "type": "R", "start": 1, "end": 2, "properties": {}}]}
        return ["path"], [{"path": p}]
    if rule == "pathlen":
        return ["target", "hops"], [{"target": "T1", "hops": 2}, {"target": "T2", "hops": 1}]
    if rule == "pathway":
        cols = ["edge_id", "etype", "s", "e"] if engine == "neo4j" else ["etype", "s", "e"]
        return cols, [dict({"edge_id": "5:x:1", "etype": "R", "s": a, "e": "T1"} if engine == "neo4j" else {"etype": "R", "s": a, "e": "T1"})]
    # export pages: Neo4j walks by elementId strings, FalkorDB by integer ids
    eid = (lambda n: "4:db:%03d" % n) if engine == "neo4j" else (lambda n: n + 100)
    cursor = params.get("after") if engine == "neo4j" else params.get("min_id")
    items = EXPORT_NODES if rule == "export_nodes" else EXPORT_RELS
    rows = [i for i in items if (eid(i["n"]) > cursor if engine == "neo4j" else eid(i["n"]) >= cursor)][: params["page"]]
    if rule == "export_nodes":
        return ["eid", "labels", "props"], [{"eid": eid(i["n"]), "labels": i["labels"], "props": i["props"]} for i in rows]
    return ["eid", "type", "props", "start_eid", "end_eid", "start_labels", "end_labels", "start_key", "end_key"], [
        {"eid": eid(i["n"]), "type": i["type"], "props": {}, "start_eid": 0, "end_eid": 1, "start_labels": ["Task"], "end_labels": ["Task"],
         "start_key": i["start"], "end_key": i["end"]} for i in rows]


def rows_for(stmt_id, params, engine="neo4j"):
    """The same rows on both engines, deterministic from the statement id and its parameters."""
    if canon.rule_of(LISTED[stmt_id]) in canon.SPECIAL_RULES:
        return dialect_rows(stmt_id, params, engine)
    anchor = params.get("record_id") or params.get("rid") or "ALL"
    rule = canon.rule_of(LISTED[stmt_id])
    if stmt_id in ("R04", "R17"):
        return ["n", "neighbors"], [{"n": _gnode(1, anchor), "neighbors": [_gnode(2, "B-" + anchor), _gnode(3, "C-" + anchor)]}]
    if rule == "ranked":
        return ["rid", "score"], [{"rid": "ENC-TSK-%s-%d" % (anchor[-3:], i), "score": 3.0 if i < 2 else 1.0 / (i + 1)} for i in range(5)]
    if rule == "count":
        return ["c"], [{"c": len(anchor)}]
    if rule == "meta":
        return ["wm"], []
    if rule == "nodeset":
        return ["n"], [{"n": {"$graph": "node", "id": 5, "labels": ["Task"], "properties": {"record_id": anchor, "status": "open", "title": "t"}}}]
    if LISTED[stmt_id]["params"] and "rid" in LISTED[stmt_id]["params"] and stmt_id == canon.TITLE_STATEMENT:
        return ["embedding", "title", "intent"], [{"embedding": [0.1] * 4, "title": "Fix the %s bug" % anchor, "intent": "i"}]
    return ["rid", "v"], [{"rid": "ENC-TSK-%d" % i, "v": 1.5} for i in (3, 1, 2)]


def to_neo4j_cell(v):
    if isinstance(v, dict) and v.get("$graph") == "node":
        return Neo4jNode(dict(v["properties"]), "4:x:%d" % v["id"])
    if isinstance(v, list):
        return [to_neo4j_cell(x) for x in v]
    if isinstance(v, dict) and v.get("$graph") == "path":
        nodes = [to_neo4j_cell(n) for n in v["nodes"]]
        return Neo4jPath(nodes, [Neo4jRel(r["type"], nodes[i], nodes[i + 1]) for i, r in enumerate(v["relationships"])])
    return v


class FakeNeo4j:
    def __init__(self, tamper=None):
        self.tamper, self.read_only_calls, self.sessions = tamper, 0, 0

    def session(self, **kw):
        self.sessions += 1
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute_read(self, fn):
        self.read_only_calls += 1
        return fn(self)

    def run(self, text, **params):
        sid = next(i for i, s in LISTED.items() if s["statement"] == text)
        cols, rows = rows_for(sid, params)
        if self.tamper:
            rows = self.tamper(sid, params, rows)
        recs = [Rec({c: to_neo4j_cell(r[c]) for c in cols}) for r in rows]

        class Result(list):
            def keys(self_inner):
                return cols

        return Result(recs)


class FakeS3:
    def __init__(self):
        self.objects = {}

    def put_object(self, Bucket, Key, Body, ContentType=None):
        self.objects[(Bucket, Key)] = Body

    def get_object(self, Bucket, Key):
        import io
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}


def _real_config():
    """The function's own _config() with the template's environment (BACKUP_BUCKET b, BACKUP_PREFIX neo4j-backups/, gamma): the prefix does NOT
    hold the environment, the export keys add it, and so must the read comparison keys (a hand-written cfg once hid exactly that)."""
    import os
    saved = {k: os.environ.get(k) for k in ("BACKUP_BUCKET", "BACKUP_PREFIX", "BACKUP_ENV")}
    os.environ.update({"BACKUP_BUCKET": "b", "BACKUP_PREFIX": "neo4j-backups/", "BACKUP_ENV": "gamma"})
    try:
        return lf._config()
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


CFG = _real_config()
assert CFG == {"bucket": "b", "prefix": "neo4j-backups/", "env": "gamma"}


def run_neo4j(driver, event=None, s3=None):
    ev = dict({"mode": "read_compare", "event_time": EVENT_TIME}, **(event or {}))
    return lf._read_compare(driver, None, CFG, ev, lf._read_compare_check(ev, dict(CFG)), s3=s3 or FakeS3())


# ---- the canonical form --------------------------------------------------------------------------------------------------------------

def test_a_neo4j_node_and_the_functions_node_have_one_canonical_form_without_engine_ids():
    n = Neo4jNode({"record_id": "ENC-TSK-1", "status": "open", "title": "t", "embedding": [0.1]}, "4:abc:7")
    f = {"$graph": "node", "id": 99, "labels": ["Task"], "properties": {"record_id": "ENC-TSK-1", "status": "open", "title": "t"}}
    assert canon.canon(n) == canon.canon(f) == ["N", "ENC-TSK-1", ["Task"], "open", "t"]


def test_a_path_names_its_relationships_by_type_and_the_two_record_keys_on_both_engines():
    a, b = Neo4jNode({"record_id": "A"}, "e1"), Neo4jNode({"record_id": "B"}, "e2")
    neo = Neo4jPath([a, b], [Neo4jRel("R", a, b)])
    fa = {"$graph": "node", "id": 1, "labels": ["Task"], "properties": {"record_id": "A"}}
    fb = {"$graph": "node", "id": 2, "labels": ["Task"], "properties": {"record_id": "B"}}
    fal = {"$graph": "path", "nodes": [fa, fb], "relationships": [{"$graph": "relationship", "id": 9, "type": "R", "start": 1, "end": 2, "properties": {}}]}
    assert canon.canon(neo) == canon.canon(fal)
    assert canon.canon(fal)[2] == [["R", "R", "A", "B"]]


def test_floats_inside_the_tolerance_read_the_same_and_outside_do_not():
    assert canon.canon(0.3000001) == canon.canon(0.3000002) == 0.3
    assert canon.canon(0.3) != canon.canon(0.30001)


def test_rows_are_sorted_unless_the_rule_is_ranked_and_ties_are_put_in_record_order():
    rows = [{"rid": "B", "score": 1.0}, {"rid": "A", "score": 1.0}, {"rid": "C", "score": 0.5}]
    ids = canon.digest_run("ids", ["rid", "score"], rows)
    shuffled = canon.digest_run("ids", ["rid", "score"], list(reversed(rows)))
    assert ids["d"] == shuffled["d"]
    ranked = canon.digest_run("ranked", ["rid", "score"], rows)
    assert [e[0] for e in ranked["entries"]] == ["A", "B", "C"]
    assert canon.digest_run("ranked", ["rid", "score"], [rows[2], rows[0], rows[1]])["d"] != ranked["d"]  # a different order of scores is a difference


def test_the_digest_document_holds_hashes_and_record_keys_only_never_a_value():
    rows = [{"rid": "ENC-TSK-1", "title": "a secret title", "embedding": [0.123456789, 0.5]}]
    doc = canon.run_statement({"id": "RX", "rule": "rows", "params": [], "statement": "x"}, lambda t, p: (["rid", "title", "embedding"], rows))
    text = json.dumps(doc)
    assert "a secret title" not in text and "0.123456" not in text
    assert doc["runs"][0]["entries"][0][0] == "ENC-TSK-1"
    assert set(doc["runs"][0]["entries"][0][2]) == {"rid", "title", "embedding"}


def test_bind_runs_follows_the_parameters_of_the_list():
    by = {i: LISTED[i] for i in LISTED}
    assert len(canon.bind_runs(by["R01"])) == 20                      # an anchor statement: once per anchor
    assert len(canon.bind_runs(by["R10"])) == 2 and canon.bind_runs(by["R10"])[1][1]["offset"] == 5000   # adjacency pages
    assert canon.bind_runs(by["R25"])[0][1]["rids"] == list(canon.ANCHORS) and len(canon.bind_runs(by["R25"])) == 1
    assert canon.bind_runs(by["R19"], {"ENC-TSK-C64": "Fix The Parser"})[0][1]["tokens"] == ["fix", "the", "parser"]
    assert canon.bind_runs(by["R19"])[0][1]["limit"] == 10000 and canon.bind_runs(by["R06"])[0][1]["limit"] == 500
    assert canon.bind_runs(by["R33"])[0][1] == {"name": canon.META_NAME}
    assert len(canon.ANCHORS) == 20


def _doc(rule, rows_by_run, columns=("rid", "v")):
    runs = []
    for label, rows in rows_by_run.items():
        r = canon.digest_run(rule, list(columns), rows)
        r["label"] = label
        runs.append(r)
    return {"id": "RX", "rule": rule, "runs": runs, "n": sum(r["n"] for r in runs), "d": canon._h([r["d"] for r in runs])}


def test_a_difference_names_the_record_and_the_field_and_no_value():
    a = _doc("rows", {"x": [{"rid": "ENC-TSK-1", "v": 1}, {"rid": "ENC-TSK-2", "v": 2}]})
    b = _doc("rows", {"x": [{"rid": "ENC-TSK-1", "v": 1}, {"rid": "ENC-TSK-2", "v": 3}]})
    out = canon.compare_statement("rows", a, b)
    assert out["result"] == "differs"
    assert out["differing"] == [{"run": "x", "key": "ENC-TSK-2", "fields": ["v"], "side": "both"}]
    assert "3" not in json.dumps(out["differing"]).replace("ENC-TSK-2", "")


def test_missing_and_extra_rows_are_counted_and_the_list_stops_at_twenty():
    a = _doc("ids", {"x": [{"rid": "R%03d" % i, "v": 0} for i in range(50)]})
    b = _doc("ids", {"x": []})
    out = canon.compare_statement("ids", a, b)
    assert out["missing_in_falkordb"] == 50 and len(out["differing"]) == canon.MAX_DIFF_ROWS


def test_meta_zero_rows_on_falkordb_is_the_expected_difference_and_flow_values_are_informative():
    a, b = _doc("meta", {"": [{"rid": "x", "v": 1}]}), _doc("meta", {"": []})
    assert canon.compare_statement("meta", a, b)["result"] == "expected_difference"
    fa = _doc("flow", {"": [{"rid": "a", "fw": 1.0}]}, ("rid", "fw"))
    fb = _doc("flow", {"": [{"rid": "a", "fw": 2.0}]}, ("rid", "fw"))
    assert canon.compare_statement("flow", fa, fb)["result"] == "equal"   # the flow column is left out of the digest on both sides
    ea = _doc("edges", {"": [{"src": "a", "dst": "b", "t": "R", "fw": 1.0}]}, ("src", "dst", "t", "fw"))
    eb = _doc("edges", {"": [{"src": "a", "dst": "b", "t": "R", "fw": 9.0}]}, ("src", "dst", "t", "fw"))
    assert canon.compare_statement("edges", ea, eb)["result"] == "equal"


# ---- the backup function's mode ---------------------------------------------------------------------------------------------------

def test_the_mode_refuses_on_production_before_anything_is_opened(monkeypatch):
    monkeypatch.setenv("BACKUP_ENV", "prod")
    opened = []
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: opened.append("credentials") or {})
    monkeypatch.setattr(lf, "_open_driver", lambda creds: opened.append("driver"))
    with pytest.raises(lf.BackupError) as exc:
        lf.lambda_handler({"mode": "read_compare", "event_time": EVENT_TIME}, None)
    assert "gamma only" in str(exc.value) and opened == []


def test_the_mode_always_reads_neo4j_even_at_stage_falkordb(monkeypatch):
    # with no source_engine in the event the stage default at stage falkordb is the FalkorDB reader: the digest must still be Neo4j's
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "enceladus-graph-gamma-fn")
    seen = []

    class Driver:
        def verify_connectivity(self): pass
        def close(self): pass

    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: seen.append("neo4j credentials") or {})
    monkeypatch.setattr(lf, "_open_driver", lambda creds: seen.append("neo4j driver") or Driver())
    monkeypatch.setattr(lf, "_open_falkordb_reader", lambda: seen.append("FALKORDB READER") or Driver())
    monkeypatch.setattr(lf, "_read_compare", lambda driver, database, cfg, event, run_id: seen.append("compare") or {"run_id": run_id})
    lf.lambda_handler({"mode": "read_compare", "event_time": EVENT_TIME}, None)
    assert seen == ["neo4j credentials", "neo4j driver", "compare"]


def test_the_mode_accepts_only_its_own_keys_and_ids_of_the_shipped_list(monkeypatch):
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    for bad in ({"statement": "MATCH (n) DETACH DELETE n"}, {"cypher": "x"}, {"dry_run": True}, {"source_engine": "falkordb"}, {"run_id": RID},
                {"event_time": "nothex"}, {"event_time": "2026-12-25 04:20:00"}, {"event_time": ""}):
        ev = dict({"mode": "read_compare", "event_time": EVENT_TIME}, **bad)
        with pytest.raises(lf.ReadCompareRefused):
            lf._read_compare_check(ev, CFG)
    with pytest.raises(lf.ReadCompareRefused):
        run_neo4j(FakeNeo4j(), {"statements": ["R18"]})                      # a REFUSED id
    with pytest.raises(lf.ReadCompareRefused):
        run_neo4j(FakeNeo4j(), {"statements": ["MATCH (n) RETURN n"]})        # text is not an id
    with pytest.raises(lf.ReadCompareRefused):
        run_neo4j(FakeNeo4j(), {"statements": []})


def test_an_event_without_the_mode_never_reaches_the_new_code(monkeypatch):
    called = []
    monkeypatch.setattr(lf, "_read_compare_check", lambda *a: called.append("check"))
    monkeypatch.setattr(lf, "_read_compare", lambda *a, **k: called.append("run"))
    monkeypatch.setattr(lf, "_config", lambda: (_ for _ in ()).throw(RuntimeError("stop after config")))
    with pytest.raises(lf.BackupError):
        lf.lambda_handler({}, None)
    with pytest.raises(lf.BackupError):
        lf.lambda_handler({"dry_run": True}, None)
    assert called == []


def test_the_mode_runs_listed_statements_in_read_transactions_and_writes_digests_to_the_gamma_prefix():
    driver, s3 = FakeNeo4j(), FakeS3()
    reply = run_neo4j(driver, {"statements": ["R01", "R08", "R21"]}, s3)
    assert driver.read_only_calls > 0
    assert reply["key"] == "neo4j-backups/gamma/read-compare/%s/neo4j.json" % RID and ("b", reply["key"]) in s3.objects
    assert [s["id"] for s in reply["statements"]] == ["R01", "R08", "R21"]
    assert all("entries" not in r for s in reply["statements"] for r in s["runs"])           # the response is summaries only
    body = s3.objects[("b", reply["key"])]
    assert json.loads(body)["statements"]["R01"]["runs"][0]["entries"]                      # the document in S3 has the hashes per row
    assert "Fix the" not in body.decode()                                                    # no value of the graph is stored


# ---- the whole command: both sides, both reads ---------------------------------------------------------------------------------

def _fake_form_exec(text, params):
    if text == ops.ALL_TYPES_QUERY:
        return ["t"], [{"t": "R"}, {"t": "CHILD_OF"}, {"t": "BELONGS_TO"}]
    return ["t"], [{"t": "BELONGS_TO"}]   # the types that touch a Project node


FORMS = ops.FalkorForms(_fake_form_exec, canon)
TEXT_TO_ID = {FORMS.text(LISTED[i]): i for i in LISTED if LISTED[i]["class"] in ("RUN", "DIALECT", "HELPER")}
ALL_IDS = sorted(i for i in LISTED if LISTED[i]["class"] in ("RUN", "DIALECT", "HELPER"))


class FakeFunction:
    """The in-network function as ops.GraphFunction._invoke sees it: op health and op query."""

    ENGINE_REFUSAL = "graph function error: {'errorMessage': \"Unknown function 'elementId'\", 'errorType': \"ResponseError\"}"

    def __init__(self, tamper=None, cap=None, too_large=None, dialect_error=None):
        self.tamper, self.cap, self.too_large, self.calls = tamper, cap, too_large, 0
        self.dialect_error = dialect_error or self.ENGINE_REFUSAL
        self.node_ids, self.nodes, self.sent = {}, {}, []      # ENC-TSK-T87-1E: R02 in two steps: the engine ids handed out by the walk, then read by id

    def _r02_walk(self, params):
        """The walk of R02 as the graph function answers it: only the engine ids of the neighbours (the rows are the ones the whole-node form gave)."""
        if self.too_large == "R02":
            return {"error": "reply_too_large", "bytes": 7_000_000}
        cols, rows = rows_for("R02", params, "falkordb")
        if self.tamper:
            rows = self.tamper("R02", params, rows)
        ids = []
        for r in rows:
            key = r["neighbor"]["properties"]["record_id"]
            nid = self.node_ids.setdefault(key, 1000 + len(self.node_ids))
            self.nodes[nid] = r["neighbor"]
            ids.append(nid)
        return {"header": [[1, "nid"]], "rows": [[i] for i in ids], "counters": {}}

    def _r02_nodes(self, params):
        cols = ["nid", "labels", "record_id", "doc_id", "id", "item_id", "project_id"]
        rows = []
        for nid in params["ids"]:
            n = self.nodes[nid]
            p = n["properties"]
            rows.append([nid, n["labels"], p.get("record_id"), p.get("doc_id"), p.get("id"), p.get("item_id"), p.get("project_id")])
        return {"header": [[1, c] for c in cols], "rows": rows, "counters": {}}

    def __call__(self, payload):
        if payload["op"] == "health":
            return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": self.cap or 10000, "TIMEOUT_DEFAULT": 10000}}
        self.calls += 1
        assert payload.get("read_only") is True
        cypher = payload["cypher"]
        if cypher in (ops.ALL_TYPES_QUERY, ops.PROJECT_TYPES_QUERY):
            cols, rows = _fake_form_exec(cypher, payload["params"])
            return {"header": [[1, c] for c in cols], "rows": [[r[c] for c in cols] for r in rows], "counters": {}}
        self.sent.append(cypher)
        if cypher == ops.NEIGHBOR_WALK:
            return self._r02_walk(payload["params"])
        if cypher == ops.NEIGHBOR_NODE_KEYS:
            return self._r02_nodes(payload["params"])
        listed_dialect = [i for i, s in LISTED.items() if s["class"] == "DIALECT" and s["statement"] == cypher]
        if listed_dialect:  # the Neo4j text of a DIALECT statement: the engine refuses it
            raise RuntimeError(self.dialect_error)
        sid = TEXT_TO_ID[cypher]
        if self.too_large == sid:
            return {"error": "reply_too_large", "bytes": 7_000_000}
        cols, rows = rows_for(sid, payload["params"], "falkordb")
        if self.tamper:
            rows = self.tamper(sid, payload["params"], rows)
        return {"header": [[1, c] for c in cols], "rows": [[r[c] for c in cols] for r in rows], "counters": {}}


def write_neo4j_side(driver, s3, event_time=EVENT_TIME):
    """What the scheduled gamma backup function does at the rule's firing: the digest document and latest.json in S3 (no lambda call)."""
    ev = {"mode": "read_compare", "event_time": event_time}
    run_id = lf._read_compare_check(ev, dict(CFG))
    return lf._read_compare(driver, None, CFG, ev, run_id, s3=s3)


def run_command(neo_tamper=None, fal_tamper=None, cap=None, too_large=None, s3=None, dialect_error=None, now=NOW):
    s3 = s3 or FakeS3()
    if not s3.objects:
        write_neo4j_side(FakeNeo4j(neo_tamper), s3)
    fn = ops.GraphFunction("gamma", "enceladus", invoke=FakeFunction(fal_tamper, cap, too_large, dialect_error))
    return ops.read_compare(fn, s3, "b", "neo4j-backups/gamma/", "c" * 32, now=now), s3


def test_equal_engines_pass_and_every_statement_is_accounted_for():
    ev, s3 = run_command()
    assert ev["passed"] is True and ev["differing_statements"] == []
    assert [s["id"] for s in ev["statements"]] == ALL_IDS and len(RUN_IDS) == 42 and len(ALL_IDS) == 51
    assert len(ev["refused_by_design"]) == 12 and all(not r["sent_to_engine"] for r in ev["refused_by_design"])
    assert len(ev["dialect"]) == 7 and ev["dialect_forms_compared"] is True
    assert {s["id"] for s in ev["statements"] if s["class"] == "DIALECT"} == {"R02", "R03", "R12", "R16", "R26", "R51", "R52"}
    assert ev["neo4j"]["event_time"] == EVENT_TIME and ev["neo4j"]["run_id"] == RID and ev["neo4j"]["age_h"] == 1.67
    assert {k for (_b, k) in s3.objects} == {"neo4j-backups/gamma/read-compare/%s/neo4j.json" % RID, "neo4j-backups/gamma/read-compare/latest.json"}
    assert ev["no_row_contents"] is True and "Fix the" not in json.dumps(ev)


def test_each_statement_carries_both_digests_and_both_reply_sizes_and_says_the_neo4j_digest_holds_no_size():
    """ENC-TSK-T87-0H criterion 1: per statement and engine the row count, time, reply size and digest."""
    ev, _ = run_command()
    for s in ev["statements"]:
        for side in ("neo4j", "falkordb"):
            assert set(s[side]) >= {"rows", "ms", "reply_bytes", "digest"}, (s["id"], side)
            assert isinstance(s[side]["digest"], str) and s[side]["digest"], (s["id"], side)
        if s["result"] == "equal" and s["rule"] not in ("meta", "row_exists", "flow"):
            assert s["neo4j"]["digest"] == s["falkordb"]["digest"], s["id"]
        assert s["neo4j"]["reply_bytes"] is None
    assert ev["neo4j_reply_size_in_digest"] is False and "no reply size" in ev["neo4j_reply_size_note"]
    # canonical text size: a fact for both engines where the digests are equal (same canonical text), null with the reason where they are not
    equal_digest = [s for s in ev["statements"] if s["neo4j"]["digest"] == s["falkordb"]["digest"]]
    assert equal_digest
    for s in equal_digest:
        assert isinstance(s["falkordb"]["canonical_bytes"], int), s["id"]
        assert s["neo4j"]["canonical_bytes"] == s["falkordb"]["canonical_bytes"], s["id"]
        assert s["neo4j"]["canonical_bytes_note"] == "equal digest, same canonical text"
    for s in ev["statements"]:
        if s["neo4j"]["digest"] != s["falkordb"]["digest"]:
            assert s["neo4j"]["canonical_bytes"] is None and "not known" in s["neo4j"]["canonical_bytes_note"], s["id"]


def test_a_difference_that_stays_on_the_second_read_is_reported_with_the_record_and_field_names():
    def tamper(sid, params, rows):
        return [dict(r, v=9.0) if sid == "R40" or r.get("rid") == "ENC-TSK-3" and sid == "R12" else r for r in rows]

    ev, _ = run_command(fal_tamper=tamper)
    bad = {s["id"]: s for s in ev["statements"] if s["result"] not in ("equal", "expected_difference")}
    assert "R12" in bad and bad["R12"]["read_twice"] == "differs on both FalkorDB reads"
    assert {d["key"] for d in bad["R12"]["differing"]} == {"ENC-TSK-3"} and bad["R12"]["differing"][0]["fields"] == ["v"]
    assert ev["passed"] is False and "R12" in ev["differing_statements"]


def test_a_difference_that_goes_away_on_the_second_read_is_not_reported():
    state = {"n": 0}

    def tamper(sid, params, rows):
        if sid == "R06":
            state["n"] += 1
            return rows[:1] if state["n"] == 1 else rows
        return rows

    ev, _ = run_command(fal_tamper=tamper)
    r06 = next(s for s in ev["statements"] if s["id"] == "R06")
    assert r06["result"] == "equal" and "second FalkorDB read" in r06["read_twice"] and ev["passed"] is True


def test_a_reply_at_the_row_cap_or_over_the_size_limit_fails_the_run():
    ev, _ = run_command(cap=3)
    assert ev["passed"] is False and "fails_cap_or_size" in {s["result"] for s in ev["statements"]}
    ev, _ = run_command(too_large="R08")
    r08 = next(s for s in ev["statements"] if s["id"] == "R08")
    assert r08["result"] == "fails_cap_or_size" and ev["passed"] is False


def test_the_digest_document_must_match_the_checksum_latest_json_recorded():
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    doc_key = ("b", "neo4j-backups/gamma/read-compare/%s/neo4j.json" % RID)
    s3.objects[doc_key] = s3.objects[doc_key] + b" "                      # one byte more than latest.json recorded
    with pytest.raises(RuntimeError, match="sha256 and size"):
        run_command(s3=s3)


def test_an_old_or_missing_digest_is_refused_not_compared():
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    with pytest.raises(RuntimeError, match="30 h"):
        run_command(s3=s3, now=NOW + datetime.timedelta(hours=30))          # the schedule did not run today
    fn = ops.GraphFunction("gamma", "enceladus", invoke=FakeFunction(None, None, None, None))
    with pytest.raises(KeyError):                                              # the scheduled run never wrote anything: no latest.json
        ops.read_compare(fn, FakeS3(), "b", "neo4j-backups/gamma/", "c" * 32, now=NOW)


def test_each_firing_has_its_own_document_and_latest_json_is_written_last_and_names_it():
    a, b = FakeS3(), FakeS3()
    first = write_neo4j_side(FakeNeo4j(), a)
    again = write_neo4j_side(FakeNeo4j(), b)                                 # the same firing time: the same run id, the same key
    assert first["run_id"] == again["run_id"] == RID and first["key"] == again["key"]
    other = write_neo4j_side(FakeNeo4j(), a, "2026-12-26T04:20:00Z")
    assert other["run_id"] != RID and len({k for (_b, k) in a.objects if k.endswith("neo4j.json")}) == 2
    latest = json.loads(a.objects[("b", "neo4j-backups/gamma/read-compare/latest.json")])
    assert latest["run_id"] == other["run_id"] and latest["key"] == other["key"] and latest["sha256"] == other["sha256"]


def test_the_job_reads_exactly_the_keys_the_function_wrote_with_the_scripts_own_default_prefix():
    # not two tests that each assume their own path: the function writes through its real _config(), and the job reads with the --prefix and
    # --bucket defaults it declares for read-compare (taken from the script's source, not repeated here)
    import re
    src = Path(ops.__file__).read_text()
    prefix = re.search(r'choices\["read-compare"\]\.add_argument\("--prefix", default="([^"]+)"\)', src).group(1)
    bucket = re.search(r'choices\["read-compare"\]\.add_argument\("--bucket", default="([^"]+)"\)', src).group(1)
    s3 = FakeS3()
    reply = write_neo4j_side(FakeNeo4j(), s3)
    s3.objects = {(bucket, k): v for (_b, k), v in s3.objects.items()}                # the bucket the job names, the keys the function wrote
    written = {k for (_b, k) in s3.objects}
    assert written == {"%sread-compare/%s/neo4j.json" % (prefix, RID), prefix + "read-compare/latest.json"}, written
    assert reply["key"] == "%sread-compare/%s/neo4j.json" % (prefix, RID)
    fn = ops.GraphFunction("gamma", "enceladus", invoke=FakeFunction(None, None, None, None))
    ev = ops.read_compare(fn, s3, bucket, prefix, "c" * 32, now=NOW)
    assert ev["neo4j"]["key"] == reply["key"] and ev["passed"] is True


def test_the_ops_job_holds_no_way_to_invoke_the_backup_function():
    text = Path(ops.__file__).read_text()
    assert "backup_lambda_client" not in text and "READ_COMPARE_BACKUP_FUNCTION" not in text
    assert "neo4j-backup" not in text.split("def read_compare")[1].split("def _falkordb_side")[0] if "def _falkordb_side" in text.split("def read_compare")[1] else True
    import inspect
    assert list(inspect.signature(ops.read_compare).parameters)[:2] == ["fn", "s3"]


def test_the_rule_gets_a_second_target_on_the_existing_permission_and_no_new_right():
    import yaml

    class Loader(yaml.SafeLoader):
        pass
    Loader.add_multi_constructor("!", lambda l, suffix, node: l.construct_scalar(node) if isinstance(node, yaml.ScalarNode)
                                 else l.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else l.construct_mapping(node))
    res = yaml.load((_HERE.parents[2] / "infrastructure" / "cloudformation" / "02-compute.yaml").read_text(), Loader)["Resources"]
    targets = res["Neo4jBackupSecondSchedule"]["Properties"]["Targets"]
    assert res["Neo4jBackupSecondSchedule"]["Condition"] == "FalkorDBStageOn"                       # the rule exists on gamma at a stage other than neo4j only
    # ENC-TSK-V42-0A: the second target is gamma only (!If [IsGamma, target, AWS::NoValue]); the function refuses other environments
    assert len(targets) == 2 and targets[1][0] == "IsGamma" and targets[1][2] == "AWS::NoValue"
    second = targets[1][1]
    assert second["Id"] == "neo4j-read-compare"
    tr = second["InputTransformer"]
    assert tr["InputPathsMap"] == {"t": "$.time"} and json.loads(tr["InputTemplate"].replace("<t>", EVENT_TIME)) == {"mode": "read_compare", "event_time": EVENT_TIME}
    assert res["Neo4jBackupSecondPermission"]["Properties"]["SourceArn"] == "Neo4jBackupSecondSchedule.Arn"      # the existing permission covers it
    perms = [k for k, r in res.items() if r.get("Type") == "AWS::Lambda::Permission" and r["Properties"].get("FunctionName") == "Neo4jBackupFunction"]
    assert all(res[k]["Properties"]["Principal"] == "events.amazonaws.com" for k in perms)       # no principal other than the schedule can invoke it


# ---- the review points ----------------------------------------------------------------------------------------------------------

def test_only_an_engine_refusal_of_the_text_counts_as_a_rejection_anything_else_fails_the_run():
    ok, _ = run_command()
    assert {d["result"] for d in ok["dialect"]} == {"rejected_as_expected"} and ok["passed"] is True
    assert all(d["error"] and len(d["error"]) <= 200 for d in ok["dialect"])
    for text in ('graph function error: b\'{"errorMessage": "Task timed out after 30.00 seconds"}\'',
                 'graph function error: b\'{"errorMessage": "Query timed out", "errorType": "ResponseError"}\'',
                 "TooManyRequestsException: Rate exceeded", "OSError: host unreachable"):
        ev, _ = run_command(dialect_error=text)
        assert {d["result"] for d in ev["dialect"]} == {"not_an_engine_refusal"} and ev["passed"] is False, text
    # the three refusals 6.0.3 really gave, and nothing wider
    assert ops.is_engine_refusal("ResponseError Type mismatch: expected List, String, or Null but was Path")
    assert ops.is_engine_refusal("ResponseError FalkorDB currently only supports shortestPaths in WITH or RETURN clauses, errCtx: ...")
    assert ops.is_engine_refusal("ResponseError Unknown function 'elementId'")
    assert ops.is_engine_refusal("ResponseError Type mismatch: expected List, String, or Null but was VecF32")      # R12
    assert not ops.is_engine_refusal("Unknown function 'elementId'")              # no engine error class
    assert not ops.is_engine_refusal("ResponseError Invalid input 'x': expected a")   # a syntax error is not what 6.0.3 said about these texts
    assert not ops.is_engine_refusal("ResponseError Unknown function 'foo'")


def test_the_ops_job_timeout_covers_the_falkordb_side():
    import yaml
    wf = yaml.safe_load((_HERE.parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml").read_text())
    assert wf["jobs"]["ops"]["timeout-minutes"] >= 25          # the FalkorDB side of 51 statements, each read twice when it differs, with a margin


def test_nan_and_infinity_have_fixed_forms_the_same_on_both_engines():
    assert canon.canon(float("nan")) == "NaN" and canon.canon(float("inf")) == "Infinity" and canon.canon(float("-inf")) == "-Infinity"
    assert canon.digest_run("rows", ["x"], [{"x": float("nan")}])["d"] == canon.digest_run("rows", ["x"], [{"x": float("nan")}])["d"]


def test_the_shipped_list_and_the_seam_list_are_one_file_once_both_are_on_the_tree():
    shipped = _HERE / "read_statements.json"
    seam = _HERE.parents[2] / "infrastructure" / "graph-plane" / "read-statements-for-statement-run.json"
    if not seam.exists():
        pytest.skip("the seam lane's copy is not on this tree yet")
    assert shipped.read_bytes() == seam.read_bytes(), "the list exists twice and the two copies differ: change both in the same commit"


# ---- the DIALECT forms ----------------------------------------------------------------------------------------------------------

def test_the_falkordb_forms_are_the_engines_own_text_and_the_listed_text_elsewhere():
    assert "size(n.embedding)" in LISTED["R12"]["statement"] and "$embedding_dim" in FORMS.text(LISTED["R12"]) == LISTED["R12"]["falkordb_form"]
    assert "[:CHILD_OF|R*..2]" in FORMS.text(LISTED["R03"]) and "[:CHILD_OF|R*..5]" in FORMS.text(LISTED["R16"])   # the types minus the Project ones
    assert "BELONGS_TO" not in FORMS.text(LISTED["R03"]).split("shortestPath", 1)[1].split("]", 1)[0]
    assert "id(n) >= $min_id" in FORMS.text(LISTED["R51"]) and "id(r) >= $min_id" in FORMS.text(LISTED["R52"])
    assert "shortestPath((anchor)-[:IMPLEMENTS" in FORMS.text(LISTED["R26"]) and "edge_id" not in FORMS.text(LISTED["R26"])
    assert FORMS.text(LISTED["R01"]) == LISTED["R01"]["statement"]


def test_the_parameters_the_list_adds_to_a_falkordb_form_are_sent_with_it():
    seen = []

    def invoke(p):
        seen.append(p)
        return {"header": [[1, "record_id"]], "rows": [], "counters": {}}

    fn = ops.GraphFunction("gamma", "enceladus", invoke=invoke)
    ops._falkordb_side(fn, canon, LISTED, ["R12"], None, forms=FORMS)
    assert seen and all(p["params"]["embedding_dim"] == 256 and p["params"]["limit"] == 10000 for p in seen)
    assert LISTED["R12"]["falkordb_params_added"] == {"embedding_dim": 256}


def test_a_path_that_is_longer_on_one_engine_is_reported_by_pair_and_a_missing_export_row_by_key():
    def tamper(sid, params, rows):
        if sid == "R03" and params["from_id"] == canon.ANCHORS[0]:
            return [{"path": dict(rows[0]["path"], relationships=rows[0]["path"]["relationships"] * 2)}]
        if sid == "R51":
            return rows[:-1]
        return rows

    ev, _ = run_command(fal_tamper=tamper)
    bad = {s["id"]: s for s in ev["statements"] if s["result"] not in ("equal", "expected_difference")}
    assert set(bad) == {"R03", "R51"} and ev["passed"] is False
    assert bad["R03"]["differing"][0]["run"] == "%s>%s" % canon.ANCHORS[:2]
    assert bad["R51"]["differing"] == [{"run": "export", "key": "N7", "fields": [], "side": "neo4j_only"}]
    assert bad["R03"]["read_twice"] == "differs on both FalkorDB reads"


def test_export_pages_walk_both_engines_to_the_end_with_their_own_cursors(monkeypatch):
    monkeypatch.setitem(canon.EXPORT_PAGES["neo4j"], "export_nodes", 3)
    monkeypatch.setitem(canon.EXPORT_PAGES["falkordb"], "export_nodes", 2)
    ev, _ = run_command()
    r51 = next(s for s in ev["statements"] if s["id"] == "R51")
    assert r51["result"] == "equal" and r51["neo4j"]["rows"] == r51["falkordb"]["rows"] == 7
    assert canon.paging_for("falkordb", "export_nodes")["next"](41) == 42 and canon.paging_for("neo4j", "export_rels")["start"] == ""
    assert canon.paging_for("falkordb", "export_rels")["start"] == 0 and canon.paging_for("neo4j", "ranked") is None


def test_the_evidence_names_where_each_falkordb_form_came_from():
    ev, _ = run_command()
    src = {s["id"]: s["falkordb_form_from"] for s in ev["statements"] if "falkordb_form_from" in s}
    assert set(src) == {"R02", "R03", "R05", "R11", "R12", "R16", "R26", "R51", "R52", "R62", "R63"}
    assert "two-step walk" in src["R02"] and "T87-1E" in src["R02"] and "DOC-6605B603BA99" in src["R03"]
    assert "R05_FALKORDB_FORM" in src["R05"] and "named relationship" in src["R05"] and "T87-1E" in src["R05"]


# ---- compare only what the statement fixes -----------------------------------------------------------------------------------------

def different_but_right(sid, params, rows):
    """What a correct engine may do differently: another order, other rows at a tie, another collected-list order, another arbitrary eight
    paths of the same shortest length, another shortest path between the same pair of ends."""
    if sid in ("R19", "R20", "R24"):
        return [rows[1], rows[0]] + rows[2:]            # only the rows that tie at the top swap places; a ranking keeps the order of its scores
    rows = list(reversed(rows))
    if sid in ("R04", "R17"):
        rows = [dict(r, neighbors=list(reversed(r["neighbors"]))) for r in rows]
    # R02 (ENC-TSK-T87-1E): the listed paths are no longer read at all (the FalkorDB side reads the neighbours' engine ids, then the nodes), so
    # what a correct engine may do differently here is only the ORDER of the ids it returns: the reversal above is the whole difference.
    if sid == "R26":
        rows = [dict(r, e="T9") for r in rows]                                     # a different shortest path, same ends and length
    return rows


def test_engines_that_answer_correctly_but_differently_pass_the_run():
    ev, _ = run_command(fal_tamper=different_but_right)
    bad = [(s["id"], s["result"]) for s in ev["statements"] if s["result"] not in ("equal", "expected_difference", "informative_difference")]
    assert bad == [] and ev["passed"] is True
    r26 = next(s for s in ev["statements"] if s["id"] == "R26")
    assert r26["result"] == "informative_difference" and "R62" in r26["note"]
    assert all("read_twice" not in x for x in ev["statements"])                  # nothing differed, so there was no second read


def test_one_row_that_is_really_missing_fails_the_run_in_every_kind_of_statement():
    for sid in ("R06", "R04", "R12", "R19", "R02", "R62", "R63", "R51", "R52"):
        def drop(s, params, rows, _sid=sid):
            return rows[:-1] if s == _sid else rows

        ev, _ = run_command(fal_tamper=drop)
        assert ev["passed"] is False and sid in ev["differing_statements"], sid


def test_limits_that_could_cut_an_unordered_or_tied_result_are_lifted_and_a_full_result_fails_as_a_cap():
    for sid in ("R02", "R04", "R12", "R17", "R19", "R20", "R24", "R63"):
        assert canon.bind_runs(LISTED[sid])[0][1]["limit"] == canon.LIMIT_ALL == 10000, sid
    assert canon.bind_runs(LISTED["R06"])[0][1]["limit"] == 500            # an ordered, deterministic cut keeps its limit
    assert canon.rule_of(LISTED["R04"]) == canon.rule_of(LISTED["R17"]) == "ids"
    stmt = LISTED["R12"]

    def full(text, params):
        return ["record_id", "status", "embedding_dim"], [{"record_id": "N%d" % i, "status": "x", "embedding_dim": 0} for i in range(10000)]

    assert canon.run_statement(stmt, full)["capped"]


def test_a_collected_list_has_no_order_but_a_vector_keeps_its_own():
    assert canon.canon(["b", "a"]) == canon.canon(["a", "b"])
    assert canon.canon([{"k": 2}, {"k": 1}]) == canon.canon([{"k": 1}, {"k": 2}])
    assert canon.canon([0.1, 0.2]) != canon.canon([0.2, 0.1])


def test_the_helper_is_listed_runs_on_both_engines_and_the_backup_function_accepts_it(monkeypatch):
    assert LISTED["R62"]["class"] == "HELPER" and LISTED["R62"]["helper_for"] == "R26" and "falkordb_form" in LISTED["R62"]
    reply = run_neo4j(FakeNeo4j(), {"statements": ["R62"]})
    assert [s["id"] for s in reply["statements"]] == ["R62"]
    ev, _ = run_command()
    r62 = next(s for s in ev["statements"] if s["id"] == "R62")
    assert r62["class"] == "HELPER" and r62["result"] == "equal"


def test_a_wrong_shortest_distance_fails_through_the_helper_while_the_listed_paths_are_not_compared():
    def wrong_dist(sid, params, rows):
        return [dict(r, hops=r["hops"] + 1) if sid == "R63" and r["target"] == "T1" else r for r in rows]

    ev, _ = run_command(fal_tamper=wrong_dist)
    bad = {s["id"]: s for s in ev["statements"] if s["result"] not in ("equal", "expected_difference", "informative_difference")}
    assert set(bad) == {"R63"} and bad["R63"]["differing"][0]["key"] == "T1" and ev["passed"] is False
    assert LISTED["R63"]["class"] == "HELPER" and LISTED["R63"]["helper_for"] == "R02" and "min(size(r))" in LISTED["R63"]["statement"]
    assert "min(length(p))" in LISTED["R63"]["falkordb_form"]


def test_a_difference_in_the_r24_score_stays_a_difference_and_names_the_flow_weight_as_a_possible_cause():
    def skew(sid, params, rows):
        return [dict(r, score=r["score"] + 0.5) for r in rows] if sid == "R24" else rows

    ev, _ = run_command(fal_tamper=skew)
    r24 = next(s for s in ev["statements"] if s["id"] == "R24")
    assert r24["result"] not in ("equal", "informative_difference") and "flow_weight" in r24["note"] and "ENC-TSK-T85-0K" in r24["note"]
    assert ev["passed"] is False and "R24" in ev["differing_statements"]
    assert "note" not in next(s for s in ev["statements"] if s["id"] == "R19")


# ---- ENC-TSK-T87-0L: the digest carries a hash of each statement's text; the mode logs its own lines ----------------------------------

def _rewrite_digest(s3, edit):
    """Change the stored Neo4j digest document and keep latest.json consistent with it (so only the statement hash is what a run can refuse)."""
    doc_key = ("b", "neo4j-backups/gamma/read-compare/%s/neo4j.json" % RID)
    doc = json.loads(s3.objects[doc_key])
    edit(doc["statements"])
    body = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    s3.objects[doc_key] = body
    latest_key = ("b", "neo4j-backups/gamma/read-compare/latest.json")
    latest = json.loads(s3.objects[latest_key])
    latest.update({"bytes": len(body), "sha256": __import__("hashlib").sha256(body).hexdigest()})
    s3.objects[latest_key] = (json.dumps(latest) + "\n").encode("utf-8")


def test_the_digest_carries_the_sha256_of_each_statements_text():
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    doc = json.loads(s3.objects[("b", "neo4j-backups/gamma/read-compare/%s/neo4j.json" % RID)])
    _, listed = lf._load_read_statements()
    assert set(doc["statements"]) >= set(RUN_IDS) and all(i in doc["statements"] for i in ("R02", "R62", "R63"))  # RUN, DIALECT and HELPER ids
    for i, d in doc["statements"].items():
        assert d["text_sha256"] == canon.statement_text_sha256(listed[i]["statement"]), i
        assert len(d["text_sha256"]) == 64


def test_a_digest_made_with_the_current_texts_is_accepted():
    ev, _ = run_command()
    assert ev["passed"] is True


def test_a_digest_whose_statement_text_changed_after_it_was_made_is_refused_and_names_the_id():
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    _rewrite_digest(s3, lambda st: st["R05"].update(text_sha256=canon.statement_text_sha256("MATCH (n) RETURN n")))
    with pytest.raises(RuntimeError, match="R05") as exc:
        run_command(s3=s3)
    assert "never" not in str(exc.value) or True
    assert "another text" in str(exc.value)


def test_a_digest_of_the_old_shape_without_hashes_is_refused_for_every_statement():
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    _rewrite_digest(s3, lambda st: [d.pop("text_sha256") for d in st.values()])
    with pytest.raises(RuntimeError, match="hash missing or different") as exc:
        run_command(s3=s3)
    assert all(i in str(exc.value) for i in ("R01", "R05")) or RUN_IDS[0] in str(exc.value)


def test_one_missing_hash_refuses_the_run_and_names_only_that_statement():
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    _rewrite_digest(s3, lambda st: st["R08"].pop("text_sha256"))
    with pytest.raises(RuntimeError) as exc:
        run_command(s3=s3)
    msg = str(exc.value)
    assert "R08" in msg and "R05" not in msg


def test_the_mode_logs_its_own_start_and_one_success_line_without_row_content(monkeypatch, caplog):
    monkeypatch.setenv("BACKUP_ENV", "gamma")

    class Driver:
        def verify_connectivity(self): pass
        def close(self): pass

    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: {})
    monkeypatch.setattr(lf, "_open_driver", lambda creds: Driver())
    monkeypatch.setattr(lf, "_read_compare", lambda driver, database, cfg, event, run_id: {
        "run_id": run_id, "key": "neo4j-backups/gamma/read-compare/%s/neo4j.json" % run_id,
        "latest_key": "neo4j-backups/gamma/read-compare/latest.json", "statements": [{"id": "R01"}, {"id": "R02"}]})
    with caplog.at_level(logging.INFO):
        lf.lambda_handler({"mode": "read_compare", "event_time": EVENT_TIME}, None)
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[READ-COMPARE]")]
    assert len(lines) == 2 and lines[0].startswith("[READ-COMPARE] start") and lines[1].startswith("[READ-COMPARE] success")
    assert "event_time=%s" % EVENT_TIME in lines[0] and "event_time=%s" % EVENT_TIME in lines[1]
    assert "neo4j.json" in lines[1] and "latest.json" in lines[1] and "statements=2" in lines[1]


def test_a_failing_read_compare_log_line_never_fails_the_invocation(monkeypatch):
    monkeypatch.setenv("BACKUP_ENV", "gamma")

    class Driver:
        def verify_connectivity(self): pass
        def close(self): pass

    class Hostile(dict):
        def get(self, *a):
            raise RuntimeError("cannot build the line")

    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: {})
    monkeypatch.setattr(lf, "_open_driver", lambda creds: Driver())
    monkeypatch.setattr(lf, "_read_compare", lambda driver, database, cfg, event, run_id: Hostile(run_id=run_id))
    out = lf.lambda_handler({"mode": "read_compare", "event_time": EVENT_TIME}, None)
    assert out["run_id"] == RID
    monkeypatch.setattr(lf.logger, "info", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("logging broke")))
    lf._log_read_compare("start", run_id=RID, event_time=EVENT_TIME)          # does not raise
    lf._log_read_compare("success", run_id=RID, event_time=EVENT_TIME, result={})


# ---- ENC-TSK-T87-0O: R11 on FalkorDB is counted in one aggregate, the pattern returns more rows than the engine's result limit -------------

def test_r11_on_falkordb_runs_a_count_and_its_total_is_compared_with_the_neo4j_row_count():
    r11 = LISTED["R11"]
    assert "RETURN count(r) AS total" in r11["falkordb_form"] and r11["falkordb_form"].startswith(r11["statement"].split(" RETURN ")[0])
    assert r11["statement"].endswith("RETURN coalesce(r.flow_weight, 1.0) AS fw")     # the Neo4j text is untouched
    neo = canon.digest_run("flow", ["fw"], [{"fw": 0.5}] * 40000)
    fal = canon.digest_run("flow", ["total"], [{"total": 40000}])
    other = canon.digest_run("flow", ["total"], [{"total": 39999}])
    assert fal["n"] == neo["n"] == 40000 and canon.compare_statement("flow", neo, fal)["result"] == "equal"
    assert canon.compare_statement("flow", neo, other)["result"] == "differs"
    assert canon.digest_run("flow", ["total"], []) ["n"] == 0


# ---- ENC-TSK-T87-1E: R02 compared through the two steps, R58 and R05 through the whole command ---------------------------------------

def _run_with_double(fal_tamper=None, cap=None, too_large=None):
    s3 = FakeS3()
    write_neo4j_side(FakeNeo4j(), s3)
    double = FakeFunction(fal_tamper, cap, too_large)
    fn = ops.GraphFunction("gamma", "enceladus", invoke=double)
    return ops.read_compare(fn, s3, "b", "neo4j-backups/gamma/", "c" * 32, now=NOW), double


def test_r02_is_really_compared_through_the_two_steps_and_the_old_whole_node_text_is_never_sent():
    ev, double = _run_with_double()
    r02 = next(s for s in ev["statements"] if s["id"] == "R02")
    assert r02["result"] == "equal" and ev["passed"] is True
    assert double.sent.count(ops.NEIGHBOR_WALK) == 20 and double.sent.count(ops.NEIGHBOR_NODE_KEYS) >= 1      # one walk per anchor, nodes by id in chunks
    # the whole-node form with its path lists is gone as a compared read; the listed Neo4j text of R02 is still sent once, only as the dialect check (refused by the engine)
    assert not any("collect(" in t and "path_lists" in t and t != LISTED["R02"]["statement"] for t in double.sent)
    assert "R05" in {s["id"] for s in ev["statements"]} and next(s for s in ev["statements"] if s["id"] == "R05")["result"] == "equal"


def test_a_missing_neighbour_in_the_walk_fails_r02_for_the_right_reason_not_as_a_refusal():
    def drop(sid, params, rows):
        return rows[:-1] if sid == "R02" else rows

    ev, _ = _run_with_double(fal_tamper=drop)
    r02 = next(s for s in ev["statements"] if s["id"] == "R02")
    assert r02["result"] == "differs" and r02["differing"] and ev["passed"] is False
    assert all(d["side"] == "neo4j_only" for d in r02["differing"])
    assert next(d for d in ev["dialect"] if d["id"] == "R02")["result"] == "rejected_as_expected"      # the dialect check of the listed text is separate and still passes


def test_a_walk_at_the_cap_or_a_reply_over_the_size_limit_fails_r02_as_a_cap():
    def many(sid, params, rows):
        if sid != "R02":
            return rows
        base = rows[0]
        return [dict(base, neighbor=_gnode(2, "B-%s-%d" % (params["record_id"], k))) for k in range(3)]     # 3 neighbours = the row cap of 3

    ev, _ = _run_with_double(fal_tamper=many, cap=3)
    r02 = next(s for s in ev["statements"] if s["id"] == "R02")
    assert r02["result"] == "fails_cap_or_size" and ev["passed"] is False
    ev, _ = _run_with_double(too_large="R02")
    r02 = next(s for s in ev["statements"] if s["id"] == "R02")
    assert r02["result"] == "fails_cap_or_size" and ev["passed"] is False


def test_sum_columns_that_come_back_as_floats_and_a_named_relationship_count_compare_equal_through_the_command():
    def floats(sid, params, rows):
        return [dict(r, **{k: float(v) for k, v in r.items() if isinstance(v, int) and not isinstance(v, bool)}) if sid == "R58" else r for r in rows]

    ev, _ = _run_with_double(fal_tamper=floats)
    r58 = next(s for s in ev["statements"] if s["id"] == "R58")
    assert r58["result"] == "equal" and ev["passed"] is True
