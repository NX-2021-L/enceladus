"""ENC-TSK-T87-0H: the read comparison. The one canonical form (read_compare_canon.py), the gamma-only read_compare mode of the backup function,
and the ops script's read-compare command, joined end to end against fakes. No engine, S3 or Lambda is contacted."""
from __future__ import annotations

import importlib.util
import json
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
RID = "a" * 32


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


def rows_for(stmt_id, params):
    """The same rows on both engines, deterministic from the statement id and its parameters."""
    anchor = params.get("record_id") or params.get("rid") or "ALL"
    rule = LISTED[stmt_id]["rule"]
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


CFG = {"bucket": "b", "prefix": "neo4j-backups/gamma/", "env": "gamma"}


def run_neo4j(driver, event=None, s3=None):
    ev = dict({"mode": "read_compare", "run_id": RID}, **(event or {}))
    return lf._read_compare(driver, None, CFG, ev, RID, s3=s3 or FakeS3())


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
    assert canon.bind_runs(by["R19"])[0][1]["limit"] == 20 and canon.bind_runs(by["R06"])[0][1]["limit"] == 500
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
        lf.lambda_handler({"mode": "read_compare", "run_id": RID}, None)
    assert "gamma only" in str(exc.value) and opened == []


def test_the_mode_accepts_only_its_own_keys_and_ids_of_the_shipped_list(monkeypatch):
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    for bad in ({"statement": "MATCH (n) DETACH DELETE n"}, {"cypher": "x"}, {"dry_run": True}, {"source_engine": "falkordb"}, {"run_id": "nothex"}):
        ev = dict({"mode": "read_compare", "run_id": RID}, **bad)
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

class FakeFunction:
    """The in-network function as ops.GraphFunction._invoke sees it: op health and op query."""

    ENGINE_REFUSAL = "graph function error: {'errorMessage': \"Unknown function elementId\", 'errorType': \"ResponseError\"}"

    def __init__(self, tamper=None, cap=None, too_large=None, dialect_error=None):
        self.tamper, self.cap, self.too_large, self.calls = tamper, cap, too_large, 0
        self.dialect_error = dialect_error or self.ENGINE_REFUSAL

    def __call__(self, payload):
        if payload["op"] == "health":
            return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": self.cap or 10000, "TIMEOUT_DEFAULT": 10000}}
        self.calls += 1
        assert payload.get("read_only") is True
        sid = next(i for i, s in LISTED.items() if s["statement"] == payload["cypher"])
        if LISTED[sid]["class"] == "DIALECT":
            raise RuntimeError(self.dialect_error)
        if self.too_large == sid:
            return {"error": "reply_too_large", "bytes": 7_000_000}
        cols, rows = rows_for(sid, payload["params"])
        if self.tamper:
            rows = self.tamper(sid, payload["params"], rows)
        return {"header": [[1, c] for c in cols], "rows": [[r[c] for c in cols] for r in rows], "counters": {}}


class FakeLambda:
    def __init__(self, driver, s3):
        self.driver, self.s3, self.events = driver, s3, []

    def invoke(self, FunctionName, InvocationType, Payload):
        assert FunctionName == "enceladus-neo4j-backup-gamma"
        event = json.loads(Payload)
        self.events.append(event)
        body = json.dumps(lf._read_compare(self.driver, None, CFG, event, event["run_id"], s3=self.s3)).encode()
        import io
        return {"Payload": io.BytesIO(body)}


def run_command(neo_tamper=None, fal_tamper=None, cap=None, too_large=None, s3=None, dialect_error=None):
    s3 = s3 or FakeS3()
    fn = ops.GraphFunction("gamma", "enceladus", invoke=FakeFunction(fal_tamper, cap, too_large, dialect_error))
    lam = FakeLambda(FakeNeo4j(neo_tamper), s3)
    return ops.read_compare(fn, lam, s3, "c" * 32), lam


def test_equal_engines_pass_and_every_statement_is_accounted_for():
    ev, lam = run_command()
    assert ev["passed"] is True and ev["differing_statements"] == []
    assert [s["id"] for s in ev["statements"]] == RUN_IDS and len(RUN_IDS) == 43
    assert len(ev["refused_by_design"]) == 12 and all(not r["sent_to_engine"] for r in ev["refused_by_design"])
    assert len(ev["dialect"]) == 6 and ev["dialect_forms_compared"] is False
    assert len(lam.events) == 1 and set(lam.events[0]) == {"mode", "run_id"}                  # nothing but the mode and a run id goes to the function
    assert ev["no_row_contents"] is True and "Fix the" not in json.dumps(ev)


def test_a_difference_that_stays_on_the_second_read_is_reported_with_the_record_and_field_names():
    def tamper(sid, params, rows):
        return [dict(r, v=9.0) if sid == "R40" or r.get("rid") == "ENC-TSK-3" and sid == "R12" else r for r in rows]

    ev, lam = run_command(fal_tamper=tamper)
    bad = {s["id"]: s for s in ev["statements"] if s["result"] not in ("equal", "expected_difference")}
    assert "R12" in bad and bad["R12"]["read_twice"] == "differs on both reads"
    assert {d["key"] for d in bad["R12"]["differing"]} == {"ENC-TSK-3"} and bad["R12"]["differing"][0]["fields"] == ["v"]
    assert ev["passed"] is False and "R12" in ev["differing_statements"]
    assert len(lam.events) == 2 and lam.events[1]["statements"] == sorted(bad)             # the second read asks only for what differed


def test_a_difference_that_goes_away_on_the_second_read_is_not_reported():
    state = {"n": 0}

    def tamper(sid, params, rows):
        if sid == "R06":
            state["n"] += 1
            return rows[:1] if state["n"] == 1 else rows
        return rows

    ev, lam = run_command(fal_tamper=tamper)
    r06 = next(s for s in ev["statements"] if s["id"] == "R06")
    assert r06["result"] == "equal" and "second read" in r06["read_twice"] and ev["passed"] is True


def test_a_reply_at_the_row_cap_or_over_the_size_limit_fails_the_run():
    ev, _ = run_command(cap=3)
    assert ev["passed"] is False and "fails_cap_or_size" in {s["result"] for s in ev["statements"]}
    ev, _ = run_command(too_large="R08")
    r08 = next(s for s in ev["statements"] if s["id"] == "R08")
    assert r08["result"] == "fails_cap_or_size" and ev["passed"] is False


def test_the_digest_read_back_must_match_the_checksum_the_function_reported():
    s3 = FakeS3()

    class Tampering(FakeS3):
        def get_object(self, Bucket, Key):
            import io
            return {"Body": io.BytesIO(b"{}")}

    fn = ops.GraphFunction("gamma", "enceladus", invoke=FakeFunction(lambda sid, p, rows: rows[:1] if sid == "R06" else rows))
    lam = FakeLambda(FakeNeo4j(), s3)
    ev = ops.read_compare(fn, lam, Tampering(), "c" * 32)
    assert ev["detail_unavailable"] and "sha256" in ev["detail_unavailable"] and ev["passed"] is False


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
    assert ops.is_engine_refusal('ResponseError Invalid input "x": expected a') and not ops.is_engine_refusal("Type mismatch")  # no engine error class, no refusal


def test_the_backup_function_client_never_retries_and_waits_longer_than_the_function_runs():
    client = ops.backup_lambda_client()
    cfg = client.meta.config
    assert cfg.read_timeout == 910 and cfg.connect_timeout == 5 and cfg.retries["total_max_attempts"] == 1


def test_the_ops_job_timeout_covers_two_runs_of_the_backup_function():
    import yaml
    wf = yaml.safe_load((_HERE.parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml").read_text())
    assert wf["jobs"]["ops"]["timeout-minutes"] >= 2 * 15 + 10          # two 15-minute runs of the function plus the FalkorDB side


def test_nan_and_infinity_have_fixed_forms_the_same_on_both_engines():
    assert canon.canon(float("nan")) == "NaN" and canon.canon(float("inf")) == "Infinity" and canon.canon(float("-inf")) == "-Infinity"
    assert canon.digest_run("rows", ["x"], [{"x": float("nan")}])["d"] == canon.digest_run("rows", ["x"], [{"x": float("nan")}])["d"]


def test_the_shipped_list_and_the_seam_list_are_one_file_once_both_are_on_the_tree():
    shipped = _HERE / "read_statements.json"
    seam = _HERE.parents[2] / "infrastructure" / "graph-plane" / "read-statements-for-statement-run.json"
    if not seam.exists():
        pytest.skip("the seam lane's copy is not on this tree yet")
    assert shipped.read_bytes() == seam.read_bytes(), "the list exists twice and the two copies differ: change both in the same commit"
