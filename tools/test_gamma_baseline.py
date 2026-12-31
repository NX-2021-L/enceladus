"""ENC-TSK-V40-0A: the gamma baseline tool. No AWS: a small in-memory table client."""
import copy
import json

import pytest

import gamma_baseline as gb


def S(**kw):
    return {k: {"S": v} for k, v in kw.items()}


def task(i, title="Real work", created="2026-05-01", **extra):
    return S(project_id="enceladus", record_id=f"task#{i}", item_id=i, record_type="task", title=title,
             status="open", created_at=created, **extra)


def rel(a, b):
    return S(project_id="enceladus", record_id=f"rel#{a}#blocks#{b}", record_type="relationship", relationship_type="blocks",
             source_id=a, target_id=b, created_at="2026-05-01")


class Db:
    def __init__(self, tracker, docs=None, rels=None):
        self.rows = {gb.TRACKER: tracker, gb.DOCUMENTS: docs or [S(document_id="DOC-1", title="Note", created_at="2026-05-01")],
                     gb.RELATIONSHIPS: rels if rels is not None else [r for r in tracker if gb.s(r, "record_type") == "relationship"]}
        self.writes = []

    def scan(self, TableName, **kw):
        return {"Items": copy.deepcopy(self.rows[TableName])}

    def batch_write_item(self, RequestItems):
        for table, requests in RequestItems.items():
            for r in requests:
                self.writes.append((table, r))
                key = gb.key_of(table, r["PutRequest"]["Item"] if "PutRequest" in r else r["DeleteRequest"]["Key"])
                self.rows[table] = [i for i in self.rows[table] if gb.key_of(table, i) != key]
                if "PutRequest" in r:
                    self.rows[table].append(r["PutRequest"]["Item"])
        return {}

    def update_item(self, TableName, Key, ExpressionAttributeValues, **kw):
        self.writes.append((TableName, Key))


def fixture():
    return Db([task("ENC-TSK-1"), task("ENC-TSK-2"), rel("ENC-TSK-1", "ENC-TSK-2"),
               S(project_id="audit#ENC-TSK-1", record_id="2026-11-01T00:00:00Z#x")])


def baseline_of(db, tmp_path, excluded=()):
    data = gb.take_snapshot(db, tmp_path / "snap")
    gb.write_folder(tmp_path / "base", gb.without(data, set(excluded)), {"kind": "baseline", "name": "b1"})
    return tmp_path / "base"


@pytest.mark.parametrize("table", ["devops-project-tracker", "documents", "projects-gamma", ""])
def test_only_the_three_gamma_tables_can_be_named(table):
    with pytest.raises(gb.DirectionLockError):
        gb.lock(table)


def test_a_folder_naming_another_table_is_refused(tmp_path):
    base = baseline_of(fixture(), tmp_path)
    manifest = json.loads((base / "manifest.json").read_text())
    manifest["tables"]["devops-project-tracker"] = manifest["tables"].pop(gb.TRACKER)
    (base / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(gb.DirectionLockError):
        gb.read_folder(base)


def test_dry_run_snapshots_lists_and_writes_nothing(tmp_path):
    db = fixture()
    base = baseline_of(db, tmp_path)
    db.rows[gb.TRACKER].append(task("ZNC-TSK-9", created="2026-07-01"))
    assert gb.reset(db, base, tmp_path / "work", False, 0) == 0
    assert db.writes == []
    assert list((tmp_path / "work").glob("pre-reset-*/manifest.json"))
    changes = json.loads(next((tmp_path / "work").glob("changes-*.json")).read_text())
    assert changes[gb.TRACKER]["delete"] == [["enceladus", "task#ZNC-TSK-9"]]


def test_execute_restores_the_baseline_and_leaves_receipts(tmp_path):
    db = fixture()
    base = baseline_of(db, tmp_path)
    db.rows[gb.TRACKER][0]["status"] = {"S": "closed"}
    db.rows[gb.TRACKER].append(task("ZNC-TSK-9", created="2026-07-01"))
    del db.rows[gb.TRACKER][1]
    assert gb.reset(db, base, tmp_path / "work", True, 0) == 0
    rows = {i["record_id"]["S"]: i for i in db.rows[gb.TRACKER]}
    assert rows["task#ENC-TSK-1"]["status"]["S"] == "open" and "task#ENC-TSK-2" in rows and "task#ZNC-TSK-9" not in rows
    assert "2026-11-01T00:00:00Z#x" in rows
    assert all(table in gb.TABLES for table, _ in db.writes)


def test_projection_markers_are_not_a_difference(tmp_path):
    db = fixture()
    base = baseline_of(db, tmp_path)
    db.rows[gb.TRACKER][0].update({"projected_version_seq": {"N": "7"}, gb.REDRIVE_ATTR: {"S": "r"}})
    assert gb.empty(gb.diff(gb.read_folder(base)[1], db.rows))


def test_an_empty_table_in_a_baseline_is_refused(tmp_path):
    base = baseline_of(Db([task("ENC-TSK-1")], rels=[]), tmp_path)
    with pytest.raises(ValueError):
        gb.reset(fixture(), base, tmp_path / "work", True, 0)


def test_execute_without_the_word_is_refused(tmp_path):
    assert gb.main(["reset", "--baseline", str(tmp_path), "--work", str(tmp_path), "--execute"]) == 2
    assert gb.main(["redrive", "--work", str(tmp_path), "--execute", "--confirm", gb.RESET_WORD]) == 2


def test_residue_by_marker_and_old_titles():
    data = {gb.TRACKER: [task("ZNC-TSK-1", "[TEST:r1] probe", "2026-12-30"), task("ZNC-TSK-2", "[BENCH] write-bench task 4", "2026-11-01"),
                         task("ZNC-TSK-3", "A real gamma follow-up", "2026-11-01"), task("ENC-TSK-4", "[BENCH] seeded", "2026-05-01")],
            gb.DOCUMENTS: [S(document_id="DOC-2", title="SCRATCH ENC-TSK-P1 x", created_at="2026-09-01")], gb.RELATIONSHIPS: []}
    found = gb.classify(data)
    assert sorted(e["id"] for e in found["test"]) == ["DOC-2", "ZNC-TSK-1", "ZNC-TSK-2"]
    assert [e["id"] for e in found["review"]] == ["ZNC-TSK-3"]


def test_excluding_a_record_drops_its_relationship_rows():
    db = fixture()
    left = gb.without(db.rows, {"ENC-TSK-2"})
    assert [i["record_id"]["S"] for i in left[gb.TRACKER]] == ["task#ENC-TSK-1", "2026-11-01T00:00:00Z#x"]
    assert left[gb.RELATIONSHIPS] == []


def test_redrive_touches_records_before_relationship_rows():
    kinds = [i["record_type"]["S"] if "record_type" in i else "document" for _, i in gb.redrive_rows(fixture().rows)]
    assert kinds == ["task", "task", "document", "relationship"]


def test_compare_graph_names_each_difference():
    nodes = [{"labels": ["Task"], "key": "ENC-TSK-1", "properties": {"title": "Real work", "status": "closed"}},
             {"labels": ["Document"], "key": "DOC-1", "properties": {"is_placeholder": True}},
             {"labels": ["Task"], "key": "ENC-TSK-8", "properties": {"title": "gone"}}]
    found = gb.compare_graph(fixture().rows, nodes, [])
    assert found["node_missing"] == ["Task:ENC-TSK-2"]
    assert found["node_placeholder"] == ["Document:DOC-1"]
    assert found["node_different"] == ["Task:ENC-TSK-1 (status)"]
    assert found["node_extra"] == ["Task:ENC-TSK-8"]
    assert found["relationship_missing"] == ["BLOCKS|ENC-TSK-1|ENC-TSK-2"]


def test_graph_sync_constants_are_readable():
    assert "relates-to" in gb.graph_sync_constant("RELATIONSHIP_TYPE_TO_EDGE_LABEL")
    assert "projected_version_seq" in gb.ignored_attrs()
