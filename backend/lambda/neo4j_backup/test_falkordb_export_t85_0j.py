"""ENC-TSK-T85-0J: the FalkorDB export. One writer (this module), engine-aware page queries, the same file format. With the engine at neo4j
nothing changes (the pre-existing Q61 tests and the no-op snapshot pin that). No graph function, S3 or CloudWatch is contacted."""
from __future__ import annotations

import gzip
import importlib.util
import json
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import lambda_function as lf  # noqa: E402
from test_streamed_export_q61 import CREDS, FakeCloudWatch, FakeDriver, FakeGraph, FakeS3  # noqa: E402


class FakeReader:
    """What FunctionReadRepository is to the export: engine_name, read(), verify_connectivity(), close(), last_response_bytes."""
    engine_name = "falkordb"
    _fn = "enceladus-graph-gamma-fn"
    _graph = "enceladus"

    def __init__(self, n_nodes=10, n_rels=7, bytes_per_row=100):
        self.nodes = [{"eid": i + 1, "labels": ["Task"], "props": {"record_id": "ENC-TSK-%04d" % i, "title": "t%d" % i}}
                      for i in range(n_nodes)]
        by = {n["eid"]: n for n in self.nodes}
        self.rels = [{"eid": i + 1, "type": "RELATED_TO", "props": {"w": i}, "start_eid": self.nodes[i % n_nodes]["eid"],
                      "end_eid": self.nodes[(i + 1) % n_nodes]["eid"], "start_labels": ["Task"], "end_labels": ["Task"],
                      "start_key": by[self.nodes[i % n_nodes]["eid"]]["props"]["record_id"],
                      "end_key": by[self.nodes[(i + 1) % n_nodes]["eid"]]["props"]["record_id"]} for i in range(n_rels)]
        self.bytes_per_row = bytes_per_row
        self.last_response_bytes = 0
        self.requested = []          # (kind, after, page) of every page read
        self.refuse_above_rows = None  # an answer with more rows than this is refused for size
        self.before_read = None       # hook(self, n_reads) to move rows under the export
        self.reads = 0
        self.closed = False
        self.counts_override = None

    def verify_connectivity(self):
        pass

    def close(self):
        self.closed = True

    def read(self, cypher, params=None, **kw):
        self.reads += 1
        if self.before_read:
            self.before_read(self, self.reads)
        params = params or {}
        if cypher.startswith("MATCH (n) RETURN count(n)"):
            return [{"c": (self.counts_override or {}).get("nodes", len(self.nodes))}]
        if cypher.startswith("MATCH ()-[r]->() RETURN count(r)"):
            return [{"c": (self.counts_override or {}).get("relationships", len(self.rels))}]
        if cypher.startswith("CALL db.indexes()"):
            return [{"label": "Task", "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}, "status": "OPERATIONAL"}]
        if cypher.startswith("CALL db.labels()"):
            return [{"label": "Task"}]
        if cypher.startswith("CALL db.relationshipTypes()"):
            return [{"relationshipType": "RELATED_TO"}]
        is_node = cypher.startswith("MATCH (n) WHERE id(n)")
        assert is_node or cypher.startswith("MATCH (a)-[r]->(b) WHERE id(r)"), cypher
        rows = self.nodes if is_node else self.rels
        # like the real engine: a comparison with a NEGATIVE number wraps to a huge unsigned id and matches nothing (statement run 51592622819)
        self.requested.append(("nodes" if is_node else "rels", params["min_id"], params["page"]))
        sel = [] if params["min_id"] < 0 else [dict(r) for r in rows if r["eid"] >= params["min_id"]][:params["page"]]
        sel.sort(key=lambda r: r["eid"])
        if self.refuse_above_rows is not None and len(sel) > self.refuse_above_rows:
            raise RuntimeError("graph function error: b'{\"errorType\": \"Function.ResponseSizeTooLarge\"}'")
        self.last_response_bytes = len(sel) * self.bytes_per_row
        return sel


EV = {"source_engine": "falkordb"}


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setenv("BACKUP_BUCKET", "test-backup-bucket")
    monkeypatch.setenv("BACKUP_PREFIX", "neo4j-backups/")
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "enceladus-graph-gamma-fn")
    monkeypatch.delenv("BACKUP_SOURCE_ENGINE", raising=False)
    monkeypatch.delenv("GRAPH_ENGINE", raising=False)
    monkeypatch.setattr(lf, "_neo4j_creds", None)

    def _wire(reader, node_page=4, rel_page=4):
        s3 = FakeS3()
        cw = FakeCloudWatch(s3)
        monkeypatch.setattr(lf, "FALKORDB_NODE_PAGE", node_page)
        monkeypatch.setattr(lf, "FALKORDB_REL_PAGE", rel_page)
        monkeypatch.setattr(lf, "_open_falkordb_reader", lambda: reader)
        monkeypatch.setattr(lf, "_get_s3", lambda: s3)
        monkeypatch.setattr(lf, "_get_cloudwatch", lambda: cw)
        return s3, cw

    return _wire


def _manifest(s3):
    keys = [k for k in s3.order if k.endswith("/manifest.json")]
    assert len(keys) == 1
    return keys[0], json.loads(s3.objects[("test-backup-bucket", keys[0])])


def test_the_export_lands_under_its_own_prefix_with_fk_ids_and_a_consistency_block(wired):
    reader = FakeReader()
    s3, cw = wired(reader)
    out = lf.lambda_handler(EV, None)
    assert out["ok"] and out["node_count"] == 10 and out["rel_count"] == 7
    key, m = _manifest(s3)
    assert key.startswith("neo4j-backups/gamma/falkordb/")
    assert "neo4j-backups/gamma/falkordb/latest.json" in [k for _b, k in s3.objects]
    assert ("test-backup-bucket", "neo4j-backups/gamma/latest.json") not in s3.objects  # never the Neo4j pointer
    assert m["source"] == {"engine": "falkordb", "function": "enceladus-graph-gamma-fn", "graph": "enceladus"}
    c = m["consistency"]
    assert c["ok"] and c["nodes"] == {"count_before": 10, "count_after": 10, "rows_written": 10, "distinct_ids": 10,
                                       "change_between_counts": 0, "gap_outside_range": 0, "ok": True}
    nodes = [json.loads(l) for l in gzip.decompress(s3.objects[("test-backup-bucket", m["files"]["nodes"]["key"])]).decode().splitlines()]
    assert nodes[0]["eid"] == "fk:1" and nodes[0]["key_prop"] == "record_id"
    rels = [json.loads(l) for l in gzip.decompress(s3.objects[("test-backup-bucket", m["files"]["relationships"]["key"])]).decode().splitlines()]
    assert rels[0]["start_eid"] == "fk:1" and rels[0]["end_eid"] == "fk:2" and rels[0]["start_key"] == "ENC-TSK-0000"
    assert cw.calls == []  # a FalkorDB export never satisfies the Neo4j freshness alarm
    assert reader.closed


def test_the_plane_reads_the_export_back_with_its_integrity_checks(wired):
    reader = FakeReader(n_nodes=9, n_rels=6)
    s3, _ = wired(reader)
    lf.lambda_handler(EV, None)
    spec = importlib.util.spec_from_file_location("graph_plane_ops_for_0j", _HERE / ".." / ".." / ".." / "infrastructure" / "graph-plane" / "graph_plane_ops.py")
    ops = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ops)

    class Shim:
        def get_object(self, Bucket, Key):
            import io
            return {"Body": io.BytesIO(s3.objects[(Bucket, Key)])}

    block, nodes_raw, rels_raw = ops.read_export(Shim(), "test-backup-bucket", "neo4j-backups/gamma/falkordb/", "gamma")
    assert block["integrity"]["nodes"]["lines_in_manifest"] == 9
    assert block["schema"] is not None


def test_pages_halve_when_an_answer_comes_near_the_limit(wired):
    reader = FakeReader(n_nodes=40, n_rels=0, bytes_per_row=int(lf.RESPONSE_LIMIT_BYTES * 0.9 / 8))  # 8 rows would be 90% of the limit
    s3, _ = wired(reader, node_page=8)
    lf.lambda_handler(EV, None)
    sizes = [p for k, _a, p in reader.requested if k == "nodes"]
    assert sizes[:3] == [8, 4, 4]  # the first answer was at 90% of the limit: the pages after it have half the rows (4 rows are at 45%, no further halving)
    assert _manifest(s3)[1]["node_count"] == 40  # and nothing was lost


def test_a_page_refused_for_size_is_read_again_from_the_same_place_with_half_the_rows(wired):
    reader = FakeReader(n_nodes=20, n_rels=0)
    reader.refuse_above_rows = 5
    s3, _ = wired(reader, node_page=16)
    lf.lambda_handler(EV, None)
    node_reads = [(a, p) for k, a, p in reader.requested if k == "nodes"]
    assert node_reads[:3] == [(0, 16), (0, 8), (0, 4)]  # same place (from = 0), half each time, until it fits
    _key, m = _manifest(s3)
    assert m["node_count"] == 20 and m["consistency"]["nodes"]["distinct_ids"] == 20  # no row lost, none twice


def test_a_single_row_that_does_not_fit_fails_loudly_and_writes_no_manifest(wired):
    reader = FakeReader(n_nodes=5, n_rels=0)
    reader.refuse_above_rows = 0
    s3, _ = wired(reader, node_page=4)
    with pytest.raises(lf.BackupError) as e:
        lf.lambda_handler(EV, None)
    assert "one row does not fit" in str(e.value)
    assert not [k for k in s3.order if k.endswith("manifest.json") or k.endswith("latest.json")]


def test_rows_that_move_under_writes_by_more_than_the_counts_changed_make_the_export_red(wired):
    reader = FakeReader(n_nodes=12, n_rels=0)

    s3, _ = wired(reader, node_page=4)

    def drop(r, n):
        if r.reads == 5:  # after the node pages the graph has lost 2 nodes: the counts read at the end say 10
            r.counts_override = {"nodes": 10, "relationships": 0}
    reader.before_read = drop
    out = lf.lambda_handler(EV, None)  # 12 exported, counts 12 -> 10: 12 lies inside [10, 12]: fine
    assert out["ok"]
    # now the dangerous case: 12 exported, but both counts say 7 (a row read twice or nodes never there): red
    reader2 = FakeReader(n_nodes=12, n_rels=0)
    reader2.counts_override = {"nodes": 7, "relationships": 0}
    s3b, _ = wired(reader2, node_page=4)
    with pytest.raises(lf.BackupError) as e:
        lf.lambda_handler(EV, None)
    assert "consistency" in str(e.value) or "rows moved" in str(e.value)
    assert not [k for k in s3b.order if k.endswith("manifest.json") or k.endswith("latest.json")]


def test_a_row_written_twice_is_red_even_when_the_counts_agree(wired):
    reader = FakeReader(n_nodes=6, n_rels=0)
    s3, _ = wired(reader, node_page=4)
    orig = reader.read

    def dup(cypher, params=None, **kw):
        rows = orig(cypher, params, **kw)
        if cypher.startswith("MATCH (n) WHERE id(n)") and params["min_id"] == 5:
            rows = rows + [dict(rows[0])]  # a boundary row delivered twice
        return rows
    reader.read = dup
    with pytest.raises(lf.BackupError):
        lf.lambda_handler(EV, None)


def test_the_consistency_rule_in_numbers():
    c = lf._consistency({"nodes": 100, "relationships": 50}, {"nodes": 103, "relationships": 50}, 101, 50, 101, 50)
    assert c["ok"] and c["nodes"]["gap_outside_range"] == 0
    assert not lf._consistency({"nodes": 100, "relationships": 50}, {"nodes": 100, "relationships": 50}, 99, 50, 99, 50)["ok"]  # gap 1 > change 0
    assert lf._consistency({"nodes": 100, "relationships": 50}, {"nodes": 101, "relationships": 50}, 99, 50, 99, 50)["ok"]    # gap 1 <= change 1
    assert not lf._consistency({"nodes": 10, "relationships": 5}, {"nodes": 10, "relationships": 5}, 10, 5, 11, 5)["ok"]      # rows != distinct


def test_neo4j_statements_and_keys_are_the_pre_existing_ones():
    assert lf.NODE_PAGE_CYPHER == ("MATCH (n) WHERE elementId(n) > $after "
                                   "RETURN elementId(n) AS eid, labels(n) AS labels, properties(n) AS props "
                                   "ORDER BY eid LIMIT $page")
    assert lf.REL_PAGE_CYPHER.startswith("MATCH (a)-[r]->(b) WHERE elementId(r) > $after RETURN elementId(r) AS eid")
    assert lf._eid("4:abc:12") == "4:abc:12" and lf._eid(12) == "fk:12"


def test_the_source_engine_follows_the_stage_or_the_invocation(monkeypatch):
    monkeypatch.delenv("GRAPH_ENGINE", raising=False)
    monkeypatch.delenv("FALKORDB_FUNCTION_NAME", raising=False)
    assert lf._source_engine({}) == "neo4j"
    monkeypatch.setenv("GRAPH_ENGINE", "dual-write")
    assert lf._source_engine({}) == "neo4j"  # reads and the nightly export stay on Neo4j while it is the primary
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    assert lf._source_engine({}) == "falkordb"
    # an environment variable no longer chooses the engine
    monkeypatch.setenv("BACKUP_SOURCE_ENGINE", "falkordb")
    monkeypatch.setenv("GRAPH_ENGINE", "dual-write")
    assert lf._source_engine({}) == "neo4j"


def test_the_invocation_can_ask_for_falkordb_only_where_the_function_is_wired_to_the_graph_function(monkeypatch):
    monkeypatch.delenv("FALKORDB_FUNCTION_NAME", raising=False)
    monkeypatch.delenv("GRAPH_DUAL_WRITE_FUNCTION", raising=False)
    with pytest.raises(lf.BackupError) as e:
        lf._source_engine({"source_engine": "falkordb"})
    assert "FALKORDB_FUNCTION_NAME" in str(e.value)  # an error, never a silent Neo4j export
    with pytest.raises(lf.BackupError):
        lf._source_engine({"source_engine": "postgres"})
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn")
    assert lf._source_engine({"source_engine": "falkordb"}) == "falkordb"
    assert lf._source_engine({"source_engine": "neo4j"}) == "neo4j"


def test_the_falkordb_schema_has_one_entry_per_property_and_type():
    reader = FakeReader()
    orig = reader.read

    def read(cypher, params=None, **kw):
        if cypher.startswith("CALL db.indexes()"):
            return [{"label": "Task", "properties": ["embedding", "record_id"],
                     "types": {"embedding": ["VECTOR"], "record_id": ["RANGE", "FULLTEXT"]}, "status": "OPERATIONAL",
                     "options": {"embedding": {"dimension": 256}}}]
        return orig(cypher, params, **kw)
    reader.read = read
    schema = lf.collect_schema(reader)
    got = sorted((i["properties"][0], i["type"]) for i in schema["indexes"])
    assert got == [("embedding", "VECTOR"), ("record_id", "FULLTEXT"), ("record_id", "RANGE")]
    assert [i["options"] for i in schema["indexes"] if i["type"] == "VECTOR"] == [{"dimension": 256}]
    assert len(schema["vector_indexes"]) == 1 and schema["constraints"] == []
    assert schema["labels"] == ["Task"] and schema["relationship_types"] == ["RELATED_TO"]


def _reuse(reader, ids_from=1):
    """After the node file is read an id is handed to ANOTHER node: the relationship rows still carry the old keys."""
    def before(r, n):
        if n == r.reuse_at:
            r.nodes_after = True
    reader.reuse_at = None
    return before


def test_a_reused_id_makes_the_relationship_end_key_differ_from_the_node_file_and_the_export_red(wired):
    reader = FakeReader(n_nodes=6, n_rels=4)
    s3, _ = wired(reader, node_page=10, rel_page=10)
    orig = reader.read

    def read(cypher, params=None, **kw):
        rows = orig(cypher, params, **kw)
        if cypher.startswith("MATCH (a)-[r]->(b) WHERE id(r)"):
            rows[0]["start_key"] = "SOME-OTHER-NODE"  # the id now belongs to another node: the key the row carries differs
        return rows
    reader.read = read
    with pytest.raises(lf.BackupError) as e:
        lf.lambda_handler(EV, None)
    assert "key_mismatch" in str(e.value)
    assert not [k for k in s3.order if k.endswith("manifest.json") or k.endswith("latest.json")]


def test_an_endpoint_missing_from_the_node_file_is_counted_and_red_only_above_the_change_between_the_counts(wired):
    reader = FakeReader(n_nodes=6, n_rels=4)
    s3, _ = wired(reader, node_page=10, rel_page=10)
    orig = reader.read
    state = {"calls": 0}

    def read(cypher, params=None, **kw):
        rows = orig(cypher, params, **kw)
        if cypher.startswith("MATCH (a)-[r]->(b) WHERE id(r)"):
            rows[0]["start_eid"] = 999  # a node created after the node file was read
            rows[0]["start_key"] = "NEW"
        if cypher.startswith("MATCH ()-[r]->() RETURN count(r)"):
            state["calls"] += 1
            return [{"c": 4 if state["calls"] == 1 else 5}]  # the relationship count moved by one
        return rows
    reader.read = read
    out = lf.lambda_handler(EV, None)  # one dangling end, change 1: tolerated and counted
    assert out["ok"]
    _k, m = _manifest(s3)
    assert m["consistency"]["relationships"]["dangling"] == 1 and m["consistency"]["relationships"]["change_between_counts"] == 1
    # two dangling ends against a change of 1 is red
    reader2 = FakeReader(n_nodes=6, n_rels=4)
    s3b, _ = wired(reader2, node_page=10, rel_page=10)
    orig2 = reader2.read
    st2 = {"calls": 0}

    def read2(cypher, params=None, **kw):
        rows = orig2(cypher, params, **kw)
        if cypher.startswith("MATCH (a)-[r]->(b) WHERE id(r)"):
            for x in rows[:2]:
                x["end_eid"] = 998
        if cypher.startswith("MATCH ()-[r]->() RETURN count(r)"):
            st2["calls"] += 1
            return [{"c": 4 if st2["calls"] == 1 else 5}]
        return rows
    reader2.read = read2
    with pytest.raises(lf.BackupError):
        lf.lambda_handler(EV, None)


def test_a_failed_consistency_is_repeated_once_and_the_manifest_names_the_attempt(wired):
    reader = FakeReader(n_nodes=8, n_rels=4)
    s3, _ = wired(reader, node_page=10, rel_page=10)
    orig = reader.read
    state = {"count_calls": 0}

    def read(cypher, params=None, **kw):
        if cypher.startswith("MATCH (n) RETURN count(n)"):
            state["count_calls"] += 1
            # attempt 1: counts say 5 and 5 while 8 were read (red); attempt 2: 8 and 8 (fine)
            return [{"c": 5 if state["count_calls"] <= 2 else 8}]
        return orig(cypher, params, **kw)
    reader.read = read
    out = lf.lambda_handler(EV, None)
    assert out["ok"]
    _k, m = _manifest(s3)
    assert m["consistency"]["attempt"] == 2
    assert [a["ok"] for a in m["consistency"]["attempts"]] == [False, True]


def test_a_second_failure_or_too_little_time_is_red_with_the_attempts_in_the_error(wired):
    reader = FakeReader(n_nodes=8, n_rels=0)
    reader.counts_override = {"nodes": 5, "relationships": 0}
    s3, _ = wired(reader, node_page=10)
    with pytest.raises(lf.BackupError) as e:
        lf.lambda_handler(EV, None)
    assert '"attempt": 2' in str(e.value)  # both attempts are named
    # with no time left the second attempt is not tried
    class Ctx:
        @staticmethod
        def get_remaining_time_in_millis():
            return 20_000
    reader2 = FakeReader(n_nodes=8, n_rels=0)
    reader2.counts_override = {"nodes": 5, "relationships": 0}
    wired(reader2, node_page=10)
    with pytest.raises(lf.BackupError) as e2:
        lf.lambda_handler(EV, Ctx())
    assert '"attempt": 2' not in str(e2.value) and '"attempt": 1' in str(e2.value)


def test_a_falkordb_export_reports_what_it_used_against_the_limits_and_neo4j_adds_nothing(wired, monkeypatch):
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_MEMORY_SIZE", "2048")

    class Ctx:
        @staticmethod
        def get_remaining_time_in_millis():
            return 900_000
    reader = FakeReader(n_nodes=10, n_rels=7)
    s3, _ = wired(reader)
    out = lf.lambda_handler(EV, Ctx())
    _k, m = _manifest(s3)
    r = m["resources"]
    assert out["resources"] == r and out["engine"] == "falkordb"
    assert r["memory_limit_mb"] == 2048.0 and r["time_limit_s"] == 900.0 and r["attempts"] == 1
    for key in ("duration_s", "max_rss_mb", "spool_mb_max_attempt", "tmp_total_mb", "time_headroom_pct", "memory_headroom_pct", "tmp_headroom_pct"):
        assert key in r
    assert r["memory_headroom_pct"] is not None and r["memory_headroom_pct"] < 100.0


def test_the_resources_headroom_arithmetic():
    r = lf._resources(450.0, 900.0, 1024 * 1024 * 512, 2)
    assert r["time_headroom_pct"] == 50.0 and r["attempts"] == 2 and r["spool_mb_max_attempt"] == 512.0


# ---- who sends the freshness metric (the second nightly rule never does) ----

def _neo4j_wired(monkeypatch):
    monkeypatch.setenv("BACKUP_BUCKET", "test-backup-bucket")
    monkeypatch.setenv("BACKUP_PREFIX", "neo4j-backups/")
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    monkeypatch.setattr(lf, "_neo4j_creds", None)
    s3, cw = FakeS3(), None
    cw = FakeCloudWatch(s3)
    monkeypatch.setattr(lf, "PAGE_SIZE", 4)
    monkeypatch.setattr(lf, "_get_neo4j_credentials", lambda: CREDS)
    monkeypatch.setattr(lf, "_open_driver", lambda creds: FakeDriver(FakeGraph(6, 4)))
    monkeypatch.setattr(lf, "_get_s3", lambda: s3)
    monkeypatch.setattr(lf, "_get_cloudwatch", lambda: cw)
    return s3, cw


def test_the_primary_neo4j_nightly_sends_the_metric_for_an_empty_or_a_scheduled_event(monkeypatch):
    for event in ({}, {"source": "aws.events", "detail-type": "Scheduled Event", "detail": {}}):
        s3, cw = _neo4j_wired(monkeypatch)
        monkeypatch.setenv("GRAPH_ENGINE", "neo4j")
        assert lf.lambda_handler(event, None)["ok"]
        assert len(cw.calls) == 1


def test_the_second_nightly_never_sends_it_for_either_engine(monkeypatch, wired):
    # stage dual-write: the second rule asks for FalkorDB; stage falkordb: it asks for Neo4j. Neither sends.
    monkeypatch.setenv("GRAPH_ENGINE", "dual-write")
    s3, cw = wired(FakeReader())
    assert lf.lambda_handler({"source_engine": "falkordb"}, None)["ok"]
    assert cw.calls == []
    s3n, cwn = _neo4j_wired(monkeypatch)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    assert lf.lambda_handler({"source_engine": "neo4j"}, None)["ok"]
    assert cwn.calls == []
    assert ("test-backup-bucket", "neo4j-backups/gamma/latest.json") in s3n.objects  # the way back stays fresh in its own pointer


def test_the_falkordb_primary_nightly_at_stage_falkordb_sends_it(monkeypatch, wired):
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    s3, cw = wired(FakeReader())
    assert lf.lambda_handler({}, None)["ok"]      # no source_engine: the stage's own primary
    assert len(cw.calls) == 1
    assert cw.calls[0][0] == "EnceladusBackup"


def test_no_page_parameter_is_ever_below_zero_and_the_first_page_starts_at_zero(wired):
    """Statement run 51592622819: the engine matched nothing for `id(n) > -1`, so the node file would have been empty."""
    reader = FakeReader(n_nodes=9, n_rels=5)
    s3, _ = wired(reader, node_page=4, rel_page=2)
    out = lf.lambda_handler(EV, None)
    assert out["ok"]
    assert reader.requested and all(frm >= 0 for _k, frm, _p in reader.requested), reader.requested
    assert [frm for k, frm, _p in reader.requested if k == "nodes"][0] == 0
    assert [frm for k, frm, _p in reader.requested if k == "rels"][0] == 0
    _key, m = _manifest(s3)
    assert m["node_count"] == 9 and m["consistency"]["relationships"]["distinct_ids"] == 5


def test_the_statements_compare_with_greater_or_equal_a_from_parameter_never_after():
    for q in (lf.NODE_PAGE_CYPHER_FALKORDB, lf.REL_PAGE_CYPHER_FALKORDB):
        assert ">= $min_id" in q and "$after" not in q and "> $min_id" not in q.replace(">= $min_id", "")


def test_an_export_that_reads_no_node_while_the_graph_has_nodes_is_refused(wired):
    """The consistency check must catch an empty node file on a graph that holds nodes (what the negative start id did)."""
    reader = FakeReader(n_nodes=10, n_rels=0)
    orig = reader.read

    def blind(cypher, params=None, **kw):
        if cypher.startswith("MATCH (n) WHERE id(n)"):
            reader.requested.append(("nodes", params["min_id"], params["page"]))
            return []  # every node page empty, the counts below still say 10
        return orig(cypher, params, **kw)
    reader.read = blind
    s3, _ = wired(reader, node_page=4)
    with pytest.raises(lf.BackupError):
        lf.lambda_handler(EV, None)
    assert not [k for k in s3.order if k.endswith("manifest.json") or k.endswith("latest.json")]
