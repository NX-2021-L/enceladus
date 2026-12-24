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
from test_streamed_export_q61 import FakeCloudWatch, FakeS3  # noqa: E402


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
        sel = [dict(r) for r in rows if r["eid"] > params["after"]][:params["page"]]
        sel.sort(key=lambda r: r["eid"])
        self.requested.append(("nodes" if is_node else "rels", params["after"], params["page"]))
        if self.refuse_above_rows is not None and len(sel) > self.refuse_above_rows:
            raise RuntimeError("graph function error: b'{\"errorType\": \"Function.ResponseSizeTooLarge\"}'")
        self.last_response_bytes = len(sel) * self.bytes_per_row
        return sel


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setenv("BACKUP_BUCKET", "test-backup-bucket")
    monkeypatch.setenv("BACKUP_PREFIX", "neo4j-backups/")
    monkeypatch.setenv("BACKUP_ENV", "gamma")
    monkeypatch.setenv("BACKUP_SOURCE_ENGINE", "falkordb")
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
    out = lf.lambda_handler({}, None)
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
    lf.lambda_handler({}, None)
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
    lf.lambda_handler({}, None)
    sizes = [p for k, _a, p in reader.requested if k == "nodes"]
    assert sizes[:3] == [8, 4, 4]  # the first answer was at 90% of the limit: the pages after it have half the rows (4 rows are at 45%, no further halving)
    assert _manifest(s3)[1]["node_count"] == 40  # and nothing was lost


def test_a_page_refused_for_size_is_read_again_from_the_same_place_with_half_the_rows(wired):
    reader = FakeReader(n_nodes=20, n_rels=0)
    reader.refuse_above_rows = 5
    s3, _ = wired(reader, node_page=16)
    lf.lambda_handler({}, None)
    node_reads = [(a, p) for k, a, p in reader.requested if k == "nodes"]
    assert node_reads[:3] == [(-1, 16), (-1, 8), (-1, 4)]  # same place (after = -1), half each time, until it fits
    _key, m = _manifest(s3)
    assert m["node_count"] == 20 and m["consistency"]["nodes"]["distinct_ids"] == 20  # no row lost, none twice


def test_a_single_row_that_does_not_fit_fails_loudly_and_writes_no_manifest(wired):
    reader = FakeReader(n_nodes=5, n_rels=0)
    reader.refuse_above_rows = 0
    s3, _ = wired(reader, node_page=4)
    with pytest.raises(lf.BackupError) as e:
        lf.lambda_handler({}, None)
    assert "one row does not fit" in str(e.value)
    assert not [k for k in s3.order if k.endswith("manifest.json") or k.endswith("latest.json")]


def test_rows_that_move_under_writes_by_more_than_the_counts_changed_make_the_export_red(wired):
    reader = FakeReader(n_nodes=12, n_rels=0)

    s3, _ = wired(reader, node_page=4)

    def drop(r, n):
        if r.reads == 5:  # after the node pages the graph has lost 2 nodes: the counts read at the end say 10
            r.counts_override = {"nodes": 10, "relationships": 0}
    reader.before_read = drop
    out = lf.lambda_handler({}, None)  # 12 exported, counts 12 -> 10: 12 lies inside [10, 12]: fine
    assert out["ok"]
    # now the dangerous case: 12 exported, but both counts say 7 (a row read twice or nodes never there): red
    reader2 = FakeReader(n_nodes=12, n_rels=0)
    reader2.counts_override = {"nodes": 7, "relationships": 0}
    s3b, _ = wired(reader2, node_page=4)
    with pytest.raises(lf.BackupError) as e:
        lf.lambda_handler({}, None)
    assert "consistency" in str(e.value) or "rows moved" in str(e.value)
    assert not [k for k in s3b.order if k.endswith("manifest.json") or k.endswith("latest.json")]


def test_a_row_written_twice_is_red_even_when_the_counts_agree(wired):
    reader = FakeReader(n_nodes=6, n_rels=0)
    s3, _ = wired(reader, node_page=4)
    orig = reader.read

    def dup(cypher, params=None, **kw):
        rows = orig(cypher, params, **kw)
        if cypher.startswith("MATCH (n) WHERE id(n)") and params["after"] == 4:
            rows = rows + [dict(rows[0])]  # a boundary row delivered twice
        return rows
    reader.read = dup
    with pytest.raises(lf.BackupError):
        lf.lambda_handler({}, None)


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


def test_the_source_engine_follows_the_stage_unless_forced(monkeypatch):
    monkeypatch.delenv("BACKUP_SOURCE_ENGINE", raising=False)
    monkeypatch.delenv("GRAPH_ENGINE", raising=False)
    assert lf._source_engine() == "neo4j"
    monkeypatch.setenv("GRAPH_ENGINE", "dual-write")
    assert lf._source_engine() == "neo4j"  # reads and the nightly export stay on Neo4j while it is the primary
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    assert lf._source_engine() == "falkordb"
    monkeypatch.setenv("BACKUP_SOURCE_ENGINE", "neo4j")
    assert lf._source_engine() == "neo4j"


def test_the_falkordb_schema_is_shaped_for_the_planes_reader():
    reader = FakeReader()
    schema = lf.collect_schema(reader)
    assert schema["constraints"] == [] and schema["vector_indexes"][0]["labelsOrTypes"] == ["Task"]
    assert schema["labels"] == ["Task"] and schema["relationship_types"] == ["RELATED_TO"]
