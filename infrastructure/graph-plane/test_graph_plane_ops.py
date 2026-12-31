"""ENC-TSK-T83-0D / ENC-TSK-T85-0A: the plane scripts, against fakes (no AWS, no engine)."""
import datetime
import gzip
import io
import json
import sys
import unittest
from unittest import mock
from unittest.mock import MagicMock

import re

import graph_plane_ops as ops

_gr, _emb = ops._seam_modules()
if not hasattr(_gr, "to_secondary_dialect"):  # this tree may predate ENC-TSK-T85-0C; the real one is tested there
    _gr.to_secondary_dialect = lambda q: re.sub(r"(\.embedding\s*=\s*)\$(\w+)", r"\1vecf32($\2)", q)


def _gz(rows):
    return gzip.compress("\n".join(json.dumps(r) for r in rows).encode())


class _S3:
    """An in-memory bucket that answers what the loader calls (get_object) and what the WRITER calls (upload_fileobj, put_object)."""

    def __init__(self, files=None):
        self.files = files if files is not None else {}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.files[Key])}

    def upload_fileobj(self, Fileobj, Bucket, Key, ExtraArgs=None, Config=None):
        self.files[Key] = Fileobj.read()

    def put_object(self, Bucket, Key, Body, ContentType=None):
        self.files[Key] = Body


def _writer():
    """The real writer, backend/lambda/neo4j_backup/lambda_function.py, loaded by path under its own name: the export in these
    tests is produced by ITS node_record, relationship_record, GzipNdjsonSpool, _put_json and _run_export, so a change of the writer
    turns the loader's tests red (the first dry run failed because an invented format passed here)."""
    import importlib.util
    import os

    path = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "backend", "lambda",
                                         "neo4j_backup", "lambda_function.py"))
    spec = importlib.util.spec_from_file_location("neo4j_backup_writer", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _nrow(eid, labels, props):
    return {"eid": eid, "labels": labels, "props": props}


def _rrow(eid, rtype, start, end, props, slabels, elabels):
    return {"eid": eid, "type": rtype, "props": props, "start_eid": start, "end_eid": end, "start_labels": slabels,
            "end_labels": elabels, "start_key": "k", "end_key": "k"}


# what the writer's collect_schema returns from Neo4j (SHOW CONSTRAINTS / SHOW INDEXES YIELD *), shortened to the fields that matter
SOURCE_SCHEMA = {
    "server": {"version": "5.26", "edition": "enterprise", "components": []},
    "constraints": [{"name": "task_record_id", "type": "UNIQUENESS", "entityType": "NODE", "labelsOrTypes": ["Task"],
                     "properties": ["record_id"]}],
    "indexes": [{"name": "task_record_id", "type": "RANGE", "entityType": "NODE", "labelsOrTypes": ["Task"], "properties": ["record_id"]},
                {"name": "issue_status", "type": "RANGE", "entityType": "NODE", "labelsOrTypes": ["Issue"], "properties": ["status"]},
                {"name": "governed_task_embedding", "type": "VECTOR", "entityType": "NODE", "labelsOrTypes": ["Task"],
                 "properties": ["embedding"]},
                {"name": "governed_record_title_ft", "type": "FULLTEXT", "entityType": "NODE", "labelsOrTypes": ["Task", "Issue"],
                 "properties": ["title"]}],
    "vector_indexes": [], "labels": ["Task"], "relationship_types": [], "stable_key_order": [],
}

EID = {"1": "4:abc:1", "2": "4:abc:2", "3": "4:abc:3", "4": "4:abc:4"}


def _default_nodes():
    return [_nrow(EID["1"], ["Task"], {"record_id": "T1"}), _nrow(EID["2"], ["Task"], {"record_id": "T2"}),
            _nrow(EID["3"], ["Project"], {"project_id": "P"})]


def _default_rels(extra_rel=None):
    rels = [_rrow("5:abc:1", "BELONGS_TO", EID["1"], EID["3"], {}, ["Task"], ["Project"]),
            _rrow("5:abc:2", "RELATES_TO", EID["1"], EID["2"], {"w": 1}, ["Task"], ["Task"])]
    if extra_rel:
        rels.append(extra_rel)
    return rels


def _export(extra_rel=None, node_rows=None, rel_rows=None, env="gamma", bucket="b"):
    """A complete run as the writer's own _run_export lays it out in the bucket, returned as the in-memory bucket."""
    from unittest import mock

    w = _writer()
    s3 = _S3()
    nodes = node_rows if node_rows is not None else _default_nodes()
    rels = rel_rows if rel_rows is not None else _default_rels(extra_rel)

    class _Stage:
        def set(self, name):
            pass

    def pages(driver, cypher, page_size=None, database=None, max_pages=None):
        return iter([nodes if cypher == w.NODE_PAGE_CYPHER else rels])

    with mock.patch.object(w, "_get_s3", return_value=s3), mock.patch.object(w, "iter_pages", side_effect=pages), \
            mock.patch.object(w, "collect_schema", return_value=SOURCE_SCHEMA), \
            mock.patch.object(w, "_emit_metrics"):
        w._run_export(None, {"prefix": "neo4j-backups/", "env": env, "bucket": bucket}, {"NEO4J_URI": "neo4j+s://h.example"}, None,
                      _Stage())
    return s3


def _run_prefix(s3):
    return next(k for k in s3.files if k.endswith("/manifest.json"))[: -len("manifest.json")]


class _Fn(ops.GraphFunction):
    """Answers the count queries from what was 'loaded' (statement text is recorded)."""

    def __init__(self, counts):
        super().__init__("gamma", "scratch", invoke=lambda p: {})
        self.log = []
        self.counts = counts

    def query(self, cypher, params=None, graph=None):
        self.log.append((cypher, params))
        if cypher.startswith("UNWIND $rows"):
            self.loaded = True
        if "UNWIND labels(n)" in cypher:
            return [{"label": k, "c": v} for k, v in self.counts["labels"].items()]
        if "type(r) AS t" in cypher:
            return [{"t": k, "c": v} for k, v in self.counts["types"].items()]
        if "RETURN count(n) AS c" in cypher:
            if not getattr(self, "loaded", False):
                return [{"c": self.counts.get("existing", 0)}]
            return [{"c": self.counts["nodes"]}]
        if "RETURN count(r) AS c" in cypher:
            return [{"c": self.counts["rels"]}]
        return []


GOOD = {"labels": {"Task": 2, "Project": 1}, "types": {"BELONGS_TO": 1, "RELATES_TO": 1}, "nodes": 3, "rels": 2}


class WriterFormatTests(unittest.TestCase):
    """The loader reads the WRITER's format exactly (ENC-TSK-T85-0N; the first dry run, 51563622623, failed on invented names)."""

    def test_the_names_the_loader_reads_are_the_names_the_writer_writes(self):
        w = _writer()
        node = w.node_record({"eid": "e", "labels": ["L"], "props": {"record_id": "r"}})
        rel = w.relationship_record(_rrow("r1", "T", "a", "b", {}, ["A"], ["B"]))
        for k in ops.NODE_KEYS:
            self.assertIn(k, node, k)
        for k in ops.REL_KEYS:
            self.assertIn(k, rel, k)
        s3 = _export()
        pre = "neo4j-backups/gamma/"
        latest = json.loads(s3.files[pre + "latest.json"])
        manifest = json.loads(s3.files[latest["manifest_key"]])
        for k in ops.LATEST_KEYS:
            self.assertIn(k, latest, k)
        for k in ops.MANIFEST_KEYS:
            self.assertIn(k, manifest, k)
        for name in ("nodes", "relationships"):
            for k in ops.FILE_KEYS:
                self.assertIn(k, manifest["files"][name], (name, k))
        self.assertEqual(manifest["export_version"], ops.EXPORT_VERSION)
        self.assertEqual(w.EXPORT_VERSION, ops.EXPORT_VERSION)
        self.assertEqual(manifest["prefix"], _run_prefix(s3))

    def test_the_first_runs_latest_json_names_a_manifest_key_and_no_prefix(self):
        # the exact key list the failed run reported
        keys = ["env", "export_version", "finished_at", "manifest_key", "manifest_sha256", "node_count", "rel_count", "run_ts"]
        s3 = _export()
        latest = json.loads(s3.files["neo4j-backups/gamma/latest.json"])
        self.assertEqual(sorted(latest), keys)
        # and the loader follows manifest_key and reads the run prefix from the manifest
        ev = ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["run_prefix"], _run_prefix(s3))

    def test_guessed_names_are_refused_with_a_clear_message(self):
        with self.assertRaises(ops.ExportFormatError) as cm:
            ops._node_fields({"id": "1", "labels": ["Task"], "properties": {}})
        self.assertIn("eid", str(cm.exception))
        with self.assertRaises(ops.ExportFormatError) as cm:
            ops._rel_fields({"type": "T", "start": "1", "end": "2", "properties": {}})
        self.assertIn("start_eid", str(cm.exception))
        with self.assertRaises(ops.ExportFormatError):
            ops._node_fields({"eid": "", "labels": [], "properties": {}})
        with self.assertRaises(ops.ExportFormatError):
            ops._rel_fields({"eid": "x", "type": "", "start_eid": "a", "end_eid": "b", "properties": {}})

    def test_a_latest_json_in_another_shape_is_refused_naming_what_it_lacks(self):
        s3 = _export()
        s3.files["neo4j-backups/gamma/latest.json"] = json.dumps({"prefix": "x/"}).encode()
        with self.assertRaises(ops.ExportFormatError) as cm:
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertIn("manifest_key", str(cm.exception))

    def test_other_env_other_version_other_bucket_are_refused(self):
        with self.assertRaises(ops.ExportFormatError):
            ops.export_load(_Fn(GOOD), _export(env="prod"), "b", "neo4j-backups/prod/", "r", dry_run=True)
        s3 = _export()
        latest = json.loads(s3.files["neo4j-backups/gamma/latest.json"])
        latest["export_version"] = 2
        s3.files["neo4j-backups/gamma/latest.json"] = json.dumps(latest).encode()
        with self.assertRaises(ops.ExportFormatError):
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)
        with self.assertRaises(ops.ExportFormatError):
            ops.export_load(_Fn(GOOD), _export(bucket="other"), "b", "neo4j-backups/gamma/", "r", dry_run=True)

    def test_a_stored_run_is_read_by_its_run_ts_without_latest_json(self):
        s3 = _export()
        run = _run_prefix(s3)
        ts = run.rstrip("/").rsplit("/", 1)[1]
        del s3.files["neo4j-backups/gamma/latest.json"]
        ev = ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True, run_ts=ts)
        self.assertEqual((ev["run_prefix"], ev["latest"]["run_ts"]), (run, ts))
        self.assertIsNone(ev["integrity"]["manifest_sha256_matches_latest"])  # nothing to compare with, and it says so
        self.assertTrue(ev["integrity"]["nodes"]["sha256_matches"])

    def test_a_stored_run_is_refused_when_its_manifest_or_files_do_not_belong_to_it(self):
        s3 = _export()
        run = _run_prefix(s3)
        ts = run.rstrip("/").rsplit("/", 1)[1]
        with self.assertRaises(ops.ExportFormatError):
            ops.read_export(s3, "b", "neo4j-backups/gamma/", "gamma", "latest")
        good = s3.files[run + "manifest.json"]
        for change in (lambda m: m.update(prefix="x/"), lambda m: m["files"]["nodes"].update(key="x/nodes"),
                       lambda m: m.update(env="prod")):
            manifest = json.loads(good)
            change(manifest)
            s3.files[run + "manifest.json"] = json.dumps(manifest).encode()
            with self.assertRaises(ops.ExportFormatError):
                ops.read_export(s3, "b", "neo4j-backups/gamma/", "gamma", ts)
        s3.files[run + "manifest.json"] = good
        key = json.loads(good)["files"]["nodes"]["key"]
        s3.files[key] = s3.files[key] + b"x"
        with self.assertRaises(ops.ExportFormatError):
            ops.read_export(s3, "b", "neo4j-backups/gamma/", "gamma", ts)

    # integrity: the writer's own sha256 and size, checked before a row is counted
    def test_the_evidence_carries_the_integrity_result(self):
        ev = ops.export_load(_Fn(GOOD), _export(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        integ = ev["integrity"]
        self.assertTrue(integ["manifest_sha256_matches_latest"])
        for name in ("nodes", "relationships"):
            self.assertTrue(integ[name]["size_matches"] and integ[name]["sha256_matches"], name)
        self.assertEqual(integ["nodes"]["lines_in_manifest"], 3)
        self.assertTrue(ev["export_consistent"])
        self.assertEqual(ev["endpoint_label_mismatches"]["count"], 0)

    def test_the_dry_run_reports_what_the_source_graph_has_besides_data(self):
        ev = ops.export_load(_Fn(GOOD), _export(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        sch = ev["source_schema"]
        self.assertTrue(sch["available"])
        self.assertEqual([c["name"] for c in sch["constraints"]], ["task_record_id"])
        self.assertEqual(sch["vector_index_count"], 1)
        self.assertEqual(sch["fulltext_index_count"], 1)
        # the keys a constraint or a range index covers: what the second engine needs ordinary indexes on
        self.assertEqual(sch["ordinary_lookup_keys"], [{"labels": ["Issue"], "properties": ["status"]},
                                                        {"labels": ["Task"], "properties": ["record_id"]}])
        self.assertTrue(ev["integrity"]["schema"]["size_and_sha256_match"])

    def test_a_changed_schema_file_is_refused(self):
        s3 = _export()
        key = _run_prefix(s3) + "schema.json"
        s3.files[key] = s3.files[key] + b" "
        with self.assertRaises(ops.ExportFormatError):
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)

    def test_a_changed_manifest_is_refused(self):
        s3 = _export()
        key = _run_prefix(s3) + "manifest.json"
        s3.files[key] = s3.files[key] + b" "
        with self.assertRaises(ops.ExportFormatError) as cm:
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertIn("sha256", str(cm.exception))

    def test_a_changed_data_file_is_refused_before_any_row_is_counted(self):
        for name in ("nodes", "relationships"):
            s3 = _export()
            key = _run_prefix(s3) + f"{name}.ndjson.gz"
            s3.files[key] = s3.files[key][:-1] + bytes([s3.files[key][-1] ^ 1])  # one flipped bit, same size
            fn = _Fn(GOOD)
            with self.assertRaises(ops.ExportFormatError) as cm:
                ops.export_load(fn, s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)
            self.assertIn("not counting any row", str(cm.exception))
            self.assertEqual(fn.log, [], name)  # nothing was asked of the target graph

    def test_a_truncated_data_file_is_refused(self):
        s3 = _export()
        key = _run_prefix(s3) + "nodes.ndjson.gz"
        s3.files[key] = s3.files[key][:-5]
        with self.assertRaises(ops.ExportFormatError):
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r", dry_run=True)

    def test_a_relationship_row_that_disagrees_with_its_node_rows_makes_the_export_inconsistent(self):
        rels = [_rrow("5:abc:1", "BELONGS_TO", EID["1"], EID["3"], {}, ["Issue"], ["Project"])]  # node 1 is a Task
        ev = ops.export_load(_Fn(GOOD), _export(rel_rows=rels), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["endpoint_label_mismatches"]["count"], 1)
        self.assertFalse(ev["export_consistent"])
        with self.assertRaises(ops.ExportFormatError):
            ops.export_load(_Fn(GOOD), _export(rel_rows=rels), "b", "neo4j-backups/gamma/", "r")  # a real load refuses

    # special values: what the writer's _dumps makes of them
    def test_dates_become_iso_strings_bytes_become_a_map_sets_become_lists(self):
        class _Date:
            def iso_format(self):
                return "2026-12-24T10:00:00.000000000+00:00"

        w = _writer()
        out = json.loads(w._dumps({"d": _Date(), "b": b"\x00\x01", "s": {"b", "a"}, "o": object.__new__(type("X", (), {"__str__": lambda s: "x"}))}))
        self.assertEqual(out["d"], "2026-12-24T10:00:00.000000000+00:00")  # a STRING in FalkorDB too
        self.assertEqual(out["b"], {"$base64": "AAE="})  # a MAP: the dry run counts it, a real load refuses it
        self.assertEqual(out["s"], ["a", "b"])
        self.assertEqual(out["o"], "x")
        ev = ops.export_load(_Fn(GOOD), _export(node_rows=[_nrow(EID["1"], ["Task"], {"record_id": "T1", "blob": out["b"]})],
                                                  rel_rows=[]), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["non_primitive_properties"]["nodes"], {"Task.blob": 1})


class NonPrimitiveTests(unittest.TestCase):
    """ENC-TSK-T85-0N: the dry run counts property values the second engine refuses (a map, a list that holds a map or a list)."""

    def _s3(self, node_props=None, rel_props=None):
        nodes = [_nrow(EID["1"], ["Task"], dict({"record_id": "T1", "tags": ["a", "b"]}, **(node_props or {}))),
                 _nrow(EID["2"], ["Task"], {"record_id": "T2"}), _nrow(EID["3"], ["Project"], {"project_id": "P"})]
        rels = [_rrow("5:abc:1", "BELONGS_TO", EID["1"], EID["3"], {}, ["Task"], ["Project"]),
                _rrow("5:abc:2", "RELATES_TO", EID["1"], EID["2"], dict({"w": 1}, **(rel_props or {})), ["Task"], ["Task"])]
        return _export(node_rows=nodes, rel_rows=rels)

    def test_a_clean_export_counts_zero(self):
        ev = ops.export_load(_Fn(GOOD), self._s3(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["non_primitive_properties"], {"nodes": {}, "relationships": {}, "total": 0, "examples": []})

    def test_maps_and_nested_lists_are_counted_per_label_and_type_with_examples(self):
        ev = ops.export_load(_Fn(GOOD), self._s3({"meta": {"a": 1}, "grid": [[1, 2], [3]], "ok": [1, 2, 3]},
                                                 {"extra": {"k": "v"}}),
                             "b", "neo4j-backups/gamma/", "r", dry_run=True)
        npp = ev["non_primitive_properties"]
        self.assertEqual(npp["nodes"], {"Task.meta": 1, "Task.grid": 1})
        self.assertEqual(npp["relationships"], {"RELATES_TO.extra": 1})
        self.assertEqual(npp["total"], 3)
        self.assertIn({"where": "Task.meta", "id": EID["1"]}, npp["examples"])
        self.assertIn({"where": "RELATES_TO.extra", "id": f"{EID['1']}->{EID['2']}"}, npp["examples"])
        self.assertTrue(ev["dry_run"])  # a dry run only reports

    def test_a_real_load_refuses_to_start_when_one_exists_and_writes_nothing(self):
        fn = _Fn(GOOD)
        with self.assertRaises(ValueError) as cm:
            ops.export_load(fn, self._s3({"meta": {"a": 1}}), "b", "neo4j-backups/gamma/", "r")
        self.assertIn("map or nested-list", str(cm.exception))
        self.assertFalse([c for c, _ in fn.log if c.startswith("UNWIND $rows")])

    def test_a_flat_list_of_numbers_is_not_counted(self):
        ev = ops.export_load(_Fn(GOOD), self._s3({"nums": [1.5, 2.5], "words": ["x"], "empty": []}),
                             "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["non_primitive_properties"]["total"], 0)


class ExportLoadTests(unittest.TestCase):
    def test_load_and_count_check_pass(self):
        fn = _Fn(GOOD)
        ev = ops.export_load(fn, _export(), "b", "neo4j-backups/gamma/", "r")
        self.assertTrue(ev["passed"])
        self.assertEqual(ev["not_loaded"], [])
        writes = [c for c, _ in fn.log if c.startswith("UNWIND")]
        self.assertEqual(len(writes), 4)  # two label sets, two relationship groups
        self.assertTrue(any("REMOVE n.__eid" in c for c, _ in fn.log))
        self.assertTrue(any(c.startswith("CREATE INDEX") for c, _ in fn.log))

    def test_relationship_with_missing_start_is_listed_with_reason(self):
        extra = _rrow("5:abc:9", "RELATES_TO", "4:abc:999", EID["2"], {}, ["Task"], ["Task"])
        fn = _Fn(GOOD)  # graph has 2 relationships; the export has 3, one unloadable
        ev = ops.export_load(fn, _export(extra), "b", "neo4j-backups/gamma/", "r")
        self.assertEqual(ev["not_loaded_count"], 1)
        self.assertEqual(ev["not_loaded"][0]["reason"], "start node missing from export")
        self.assertEqual(ev["relationships_unexplained"], 0)
        self.assertTrue(ev["passed"])

    def test_a_short_load_fails_loudly(self):
        bad = dict(GOOD, rels=1, types={"BELONGS_TO": 1})
        ev = ops.export_load(_Fn(bad), _export(), "b", "neo4j-backups/gamma/", "r")
        self.assertFalse(ev["passed"])
        self.assertEqual(ev["relationships_unexplained"], 1)
        self.assertIn("RELATES_TO", ev["type_differences"])

    def test_dry_run_writes_nothing(self):
        fn = _Fn(GOOD)
        ev = ops.export_load(fn, _export(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual([c for c, _ in fn.log], ["MATCH (n) RETURN count(n) AS c"])  # one read, no write
        self.assertEqual(ev["export_rows"], {"nodes": 3, "relationships": 2})
        # the dry run states what the target holds BEFORE anything is written (ENC-TSK-T85-0H)
        self.assertEqual(ev["existing_nodes_in_target"], 0)
        self.assertIs(ev["target_is_empty"], True)

    def test_dry_run_says_when_the_target_is_not_empty(self):
        fn = _Fn(dict(GOOD, existing=5))
        ev = ops.export_load(fn, _export(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["existing_nodes_in_target"], 5)
        self.assertIs(ev["target_is_empty"], False)

    def test_unsafe_label_is_refused(self):
        s3 = _export(node_rows=[_nrow(EID["1"], ["Task`) DETACH DELETE (n"], {"record_id": "T1"})], rel_rows=[])
        with self.assertRaises(ValueError):
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r")


class NoSinkLineTests(unittest.TestCase):
    def test_the_evidence_names_every_function_with_the_stage_and_no_sink(self):
        got = ops.no_sink_functions()
        self.assertEqual(got["writes_not_replayed_known_gap"], [])  # ENC-TSK-T85-0K: graph_query_api's writes are replayed now
        self.assertEqual(got["no_writes"], ["ProdHealthMonitorFunction"])
        self.assertNotIn("known gap", got["line"])
        self.assertIn("no writes: ProdHealthMonitorFunction", got["line"])

    def test_compare_graphs_leaves_the_flow_weight_properties_out_and_says_so(self):
        a = ops.property_digest({"title": "t", "flow_weight": 0.7})
        self.assertEqual(a, ops.property_digest({"title": "t", "flow_weight": 0.1}))   # a nightly refresh difference is not a difference
        self.assertEqual(ops.property_digest({"name": "m", "last_watermark_epoch_ms": 1, "last_refresh": "a"}),
                         ops.property_digest({"name": "m", "last_watermark_epoch_ms": 2, "last_refresh": "b"}))
        self.assertNotEqual(a, ops.property_digest({"title": "u", "flow_weight": 0.7}))  # every other property still counts
        self.assertEqual(sorted(ops.COMPARE_LEFT_OUT_PROPERTIES), ["flow_cycle", "flow_weight", "last_refresh", "last_watermark_epoch_ms"])


class StatementRunTests(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        p = mock.patch.object(ops, "repair_shape_checks", lambda fn: [])  # their own class below runs them against an emulated engine
        p.start()
        self.addCleanup(p.stop)
        p2 = mock.patch.object(ops, "export_page_checks", lambda fn: [])  # ENC-TSK-T85-0J: its own class runs them against an emulated engine
        p2.start()
        self.addCleanup(p2.stop)
        p3 = mock.patch.object(ops, "read_flip_checks", lambda fn: [])  # ENC-TSK-T87-0E: its own class runs them against an emulated function
        p3.start()
        self.addCleanup(p3.stop)
        p4 = mock.patch.object(ops, "node_id_read_checks", lambda fn, forms: [])  # ENC-TSK-T87-0P: test_node_id_read_checks_t87_0p.py runs them
        p4.start()
        self.addCleanup(p4.stop)
        p5 = mock.patch.object(ops, "node_vector_projection_check", lambda fn, forms: {"name": "x", "ok": True, "required": False})  # its own test file
        p5.start()
        self.addCleanup(p5.stop)
        p6 = mock.patch.object(ops, "neighbour_cut_checks", lambda fn: [])  # ENC-ISS-A36: test_neighbour_cut_checks_a36.py runs them
        p6.start()
        self.addCleanup(p6.stop)
        p6b = mock.patch.object(ops, "vector_index_drop_checks", lambda fn: [])  # ENC-TSK-T87-1F: test_vector_option_sets_t87_1f.py runs it
        p6b.start()
        self.addCleanup(p6b.stop)
        p7 = mock.patch.object(ops, "stamped_flow_weight_checks", lambda fn, forms: [])  # ENC-TSK-T87-0X: test_stamped_flow_weight_checks_t87_0x.py runs them
        p7.start()
        self.addCleanup(p7.stop)
        p8 = mock.patch.object(ops, "stamped_lookup_cost_check", lambda fn, forms: {"name": "y", "ok": True, "required": False})
        p8.start()
        self.addCleanup(p8.stop)

    watermark_rows = [{"wm": 1234567890123, "lr": 1234567890123}]
    neighbor_tamper = None  # a function rows -> rows, to make the engine answer wrongly

    def neighbor_rows(self, cypher):
        """What FalkorDB should answer for the neighbours form: the reference semantics, nearest first."""
        forms = ops._falkordb_forms()
        direction = "outgoing" if "]->(neighbor)" in cypher else ("incoming" if "(start)<-" in cypher else "both")
        types = ["RELATES_TO", "PARENT_OF"] if "[:RELATES_TO|PARENT_OF*" in cypher else None
        want = forms.reference_neighbors(ops.fixture_edges(), "A", 2, direction, types)
        rows = [{"nid": k, "sid": "A", "path_lists": [[{"type": t, "start": a, "end": b} for t, a, b in p]
                                                      for p in sorted(v["paths"])]}
                for k, v in sorted(want.items(), key=lambda kv: (kv[1]["dist"], kv[0]))]
        return self.neighbor_tamper(rows) if self.neighbor_tamper else rows
    flow_state = None
    flow_decays_touched = False  # a broken engine/statement for the negative test

    def flow_engine(self, cypher, params):
        """The flow-weight statements on a tiny model of the FlowT scratch edges; None for any other statement."""
        if cypher == ops.FLOW_EDGES:
            self.flow_state = {("FA", "RELATED_TO", "FB"): None, ("FC", "RELATED_TO", "FD"): None, ("FE", "OTHER_KIND", "FF"): None}
            return []
        if cypher in (ops.FLOW_SEED, "MATCH (n:FlowT) DETACH DELETE n"):
            return []
        forms = ops._falkordb_forms()
        if cypher == forms.REINFORCEMENT_TRIPLES_CYPHER:
            for r in params["rows"]:
                k = (r["src"], r["rtype"], r["dst"])
                if k in self.flow_state:
                    w = self.flow_state[k] if self.flow_state[k] is not None else params["default"]
                    self.flow_state[k] = w + params["delta"] * r["flow"] - params["mu"] * w
            return []
        if cypher == forms.decay_cypher("RELATED_TO"):
            for k in self.flow_state:
                triple = "|".join(k)
                if k[1] == "RELATED_TO" and (self.flow_decays_touched or triple not in params["touched"]):
                    w = self.flow_state[k] if self.flow_state[k] is not None else params["default"]
                    self.flow_state[k] = w * (1 - params["mu"])
            return []
        if cypher == ops.FLOW_READ:
            return [{"s": k[0], "t": k[1], "e": k[2], "w": v} for k, v in self.flow_state.items()]
        return None

    GOOD_WALK = [{"etype": "RELATES_TO", "s": "A", "e": "B"}, {"etype": "PARENT_OF", "s": "B", "e": "C"},
                 {"etype": "RELATES_TO", "s": "A", "e": "D"}]
    left = 0
    readback_rows = {}

    def _fn(self, path_rows, walk_rows, probe=None, fail_probe=False):
        fn = ops.GraphFunction("gamma", "scratch", invoke=lambda p: {})
        seen = []
        outer = self

        def q(cypher, params=None, graph=None):
            seen.append(cypher)
            if cypher in (ops.PATH_STATEMENT, ops.PATH_STATEMENT_DEPTH_9):
                return path_rows
            flow = outer.flow_engine(cypher, params)
            if flow is not None:
                return flow
            if cypher == ops.WALK_STATEMENT:
                return walk_rows
            if cypher.startswith("MATCH p = (start)"):
                return outer.neighbor_rows(cypher)
            if "RETURN m.last_watermark_epoch_ms AS wm" in cypher:
                return outer.watermark_rows
            if "queryNodes" in cypher:
                return [{"vid": 1, "score": 1.0}, {"vid": 3, "score": 0.99}]
            for rb in ops.READBACKS + [ops.DELETE_READBACK]:
                if cypher == rb["cypher"]:
                    return outer.readback_rows.get(rb["name"], rb["good"])
            if cypher == "MATCH (n) RETURN count(n) AS c" or cypher == "MATCH ()-[r]->() RETURN count(r) AS c":
                return [{"c": outer.left}]
            if cypher == ops.ID_PROBE:
                if fail_probe:
                    raise RuntimeError("no id()")
                return probe if probe is not None else [{"rid": 7}]
            return []

        fn.query = q
        fn.seen = seen
        return fn

    def test_passes_and_cleans_up(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], self.GOOD_WALK)
        ev = ops.statement_run(fn, "abcdef123456")
        self.assertTrue(ev["passed"])
        self.assertIn("MATCH (n) DETACH DELETE n", fn.seen)
        self.assertEqual(ev["scratch_after_cleanup"], {"nodes": 0, "relationships": 0})
        self.assertTrue(ev["scratch_empty"])
        self.assertIn("t83-0d", ev["graph"])

    def test_neighbours_and_watermark_checks_pass_on_the_reference_answer(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                      self.GOOD_WALK)
        ev = ops.statement_run(fn, "abcdef123456")
        names = {c["name"]: c["ok"] for c in ev["checks"]}
        for n in ("neighbors_falkordb_both", "neighbors_falkordb_outgoing_typed", "watermark_write_without_datetime"):
            self.assertTrue(names[n], n)

    def test_flow_weight_and_depth_9_checks_pass_on_the_reference_model(self):
        ev = ops.statement_run(self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], self.GOOD_WALK), "abcdef123456")
        names = {c["name"]: c for c in ev["checks"]}
        for n in ("flow_weight_reinforcement_by_triple_readback", "flow_weight_decay_untouched_only_readback", "path_search_depth_9"):
            self.assertTrue(names[n]["ok"] and names[n]["required"], n)
        self.assertTrue(ev["passed"])

    def test_the_lookup_cost_check_is_informative_and_reports_both_forms(self):
        calls = []
        fn = ops.GraphFunction("gamma", "scratch", invoke=lambda p: {})
        fn.query = lambda c, p=None, graph=None: calls.append(c) or []
        ev = ops._falkordb_forms()
        c = ops.lookup_cost_check(fn, ev)
        self.assertFalse(c["required"])
        self.assertTrue(c["ok"])
        r = c["rows"][0]
        for k in ("reinforcement_unlabelled_ms", "reinforcement_labelled_ms", "neighbours_ms", "index", "per_row_unlabelled_ms"):
            self.assertIn(k, r)
        self.assertTrue(any("(a:`LookupT`" in x or "(a:LookupT" in x for x in calls))      # the labelled form was run
        self.assertTrue(any("(a {record_id: row.src})" in x for x in calls))              # and the one the function sends
        self.assertTrue(any("CREATE INDEX FOR (n:LookupT)" in x for x in calls))
        self.assertEqual(calls[-1], "MATCH (n:LookupT) DETACH DELETE n")

    def test_a_lookup_cost_check_that_breaks_never_fails_the_run(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], self.GOOD_WALK)
        orig = fn.query

        def q(cypher, params=None, graph=None):
            if "LookupT" in cypher:
                raise RuntimeError("engine said no")
            return orig(cypher, params, graph)

        fn.query = q
        ev = ops.statement_run(fn, "abcdef123456")
        c = [x for x in ev["checks"] if x["name"] == "flow_weight_lookup_cost_informative"][0]
        self.assertFalse(c["ok"])
        self.assertFalse(c["required"])
        self.assertTrue(ev["passed"])

    def test_a_decay_that_hits_the_touched_edge_fails_the_run(self):
        self.flow_decays_touched = True
        try:
            ev = ops.statement_run(self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], self.GOOD_WALK), "abcdef123456")
        finally:
            self.flow_decays_touched = False
        names = {c["name"]: c["ok"] for c in ev["checks"]}
        self.assertFalse(names["flow_weight_decay_untouched_only_readback"])
        self.assertTrue(names["flow_weight_reinforcement_by_triple_readback"])
        self.assertFalse(ev["passed"])

    def test_the_code_sends_the_texts_the_plane_proves(self):
        import importlib.util
        import os
        here = os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), "..", "..", "backend", "lambda", "graph_query_api")
        forms = ops._falkordb_forms()
        src = open(os.path.join(here, "flow_weight_refresh.py")).read()
        self.assertIn("_fforms.REINFORCEMENT_TRIPLES_CYPHER", src)
        self.assertIn("_fforms.decay_cypher(edge_union)", src)
        self.assertIn("decay(", "decay(")  # the texts themselves live in falkordb_forms only
        self.assertNotIn("(s.record_id + '|' + type(r)", src)
        self.assertIn("WHERE NOT (s.record_id + '|' + type(r) + '|' + d.record_id) IN $touched", forms.decay_cypher("X"))

    def test_a_wrong_neighbours_answer_fails_the_run(self):
        def extra_path(rows):
            rows[-1]["path_lists"].append([{"type": "RELATES_TO", "start": "A", "end": "E"}])
            return rows

        def wrong_start(rows):
            rows[0]["sid"] = "B"
            return rows

        tampers = (lambda rows: rows[:-1],               # a neighbour missing
                   lambda rows: list(reversed(rows)),    # farthest first: breaks the nearest-first rule
                   extra_path, wrong_start, lambda rows: [])
        for tamper in tampers:
            self.neighbor_tamper = tamper
            fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                          self.GOOD_WALK)
            ev = ops.statement_run(fn, "abcdef123456")
            self.assertFalse(ev["passed"])
            self.assertFalse([c for c in ev["checks"] if c["name"] == "neighbors_falkordb_both"][0]["ok"])
        self.neighbor_tamper = None

    def test_a_watermark_that_did_not_advance_fails_the_run(self):
        for rows in ([{"wm": None, "lr": None}], [{"wm": 1, "lr": 1234567890123}], []):
            self.watermark_rows = rows
            fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                          self.GOOD_WALK)
            self.assertFalse(ops.statement_run(fn, "abcdef123456")["passed"])
        self.watermark_rows = [{"wm": 1234567890123, "lr": 1234567890123}]

    def test_path_through_the_project_hub_fails(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "P", "C"]}], [])
        self.assertFalse(ops.statement_run(fn, "abcdef123456")["passed"])

    def test_the_walk_must_return_exactly_the_one_valid_answer(self):
        # the old answer (the second of two tied paths) is now wrong, a missing edge is wrong, an extra edge is wrong
        old = [{"etype": "RELATES_TO", "s": "A", "e": "D"}, {"etype": "PARENT_OF", "s": "D", "e": "C"}]
        for rows in (old, self.GOOD_WALK[:2], self.GOOD_WALK + [{"etype": "RELATES_TO", "s": "D", "e": "E"}], []):
            fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], rows)
            ev = ops.statement_run(fn, "abcdef123456")
            self.assertFalse(ev["passed"], rows)
            self.assertFalse([c for c in ev["checks"] if c["name"] == "pathway_walk_edge_triples"][0]["ok"])

    def test_a_wrong_edge_or_a_wrong_direction_fails_the_walk(self):
        good = self.GOOD_WALK
        wrong_dir = [good[0], {"etype": "PARENT_OF", "s": "C", "e": "B"}, good[2]]   # B-C reversed
        wrong_type = [good[0], {"etype": "RELATES_TO", "s": "B", "e": "C"}, good[2]]  # type swapped
        wrong_edge = [good[0], good[1], {"etype": "RELATES_TO", "s": "A", "e": "E"}]  # right type, wrong end
        for rows in (wrong_dir, wrong_type, wrong_edge):
            fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], rows)
            self.assertFalse(ops.statement_run(fn, "abcdef123456")["passed"], rows)

    def test_the_fixture_has_one_shortest_path_to_each_walk_target(self):
        import re
        edges = re.findall(r"\((\w)\)-\[:(RELATES_TO|PARENT_OF)\]->\((\w)\)", ops.FIXTURE)
        adj = {}
        for a, _t, b in edges:
            a, b = a.upper(), b.upper()
            adj.setdefault(a, set()).add(b)
            adj.setdefault(b, set()).add(a)

        def count(src, dst):
            dist, ways, frontier = {src: 0}, {src: 1}, [src]
            while frontier:
                nxt = []
                for u in frontier:
                    for v in adj.get(u, ()):
                        if v not in dist:
                            dist[v] = dist[u] + 1
                            ways[v] = 0
                            nxt.append(v)
                        if dist[v] == dist[u] + 1:
                            ways[v] += ways[u]
                frontier = nxt
            return dist[dst], ways[dst]

        self.assertEqual(count("A", "C"), (2, 1))
        self.assertEqual(count("A", "D"), (1, 1))

    def test_a_scratch_graph_left_non_empty_fails_the_run(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}], self.GOOD_WALK)
        self.left = 4
        ev = ops.statement_run(fn, "abcdef123456")
        self.assertFalse(ev["passed"])
        self.assertFalse(ev["scratch_empty"])

    def test_optional_probe_failure_does_not_fail_the_run(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                      self.GOOD_WALK, fail_probe=True)
        ev = ops.statement_run(fn, "abcdef123456")
        self.assertTrue(ev["passed"])
        self.assertFalse([c for c in ev["checks"] if c["name"] == "id_of_relationship_probe"][0]["ok"])


VEC = [0.5] * 40


def _export_with_vectors():
    nodes = [_nrow(EID["1"], ["Task"], {"record_id": "T1", "embedding": VEC}), _nrow(EID["2"], ["Task"], {"record_id": "T2"}),
             _nrow(EID["3"], ["Project"], {"project_id": "P"})]
    return _export(node_rows=nodes)


class LoadSafetyTests(unittest.TestCase):
    def test_a_non_empty_target_is_refused_and_nothing_is_written(self):
        fn = _Fn(dict(GOOD, existing=7))
        ev = ops.export_load(fn, _export(), "b", "neo4j-backups/gamma/", "r")
        self.assertFalse(ev["passed"])
        self.assertIn("not empty", ev["refused"])
        self.assertEqual(ev["existing_nodes_in_target"], 7)
        self.assertFalse(any(c.startswith(("UNWIND", "CREATE")) for c, _ in fn.log))

    def test_the_dry_run_reports_the_count_and_writes_nothing(self):
        fn = _Fn(dict(GOOD, existing=3))
        ev = ops.export_load(fn, _export(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["existing_nodes_in_target"], 3)
        self.assertTrue(all(c.startswith("MATCH (n) RETURN count") for c, _ in fn.log))

    def test_an_unreadable_target_is_refused_not_assumed_empty(self):
        class _Broken(_Fn):
            def query(self, cypher, params=None, graph=None):
                if "RETURN count(n) AS c" in cypher:
                    raise RuntimeError("down")
                return super().query(cypher, params, graph)

        ev = ops.export_load(_Broken(GOOD), _export(), "b", "neo4j-backups/gamma/", "r")
        self.assertFalse(ev["passed"])
        self.assertTrue(str(ev["existing_nodes_in_target"]).startswith("unknown"))

    def test_a_node_without_labels_is_listed_and_the_count_accounts_for_it(self):
        nodes = _default_nodes() + [_nrow(EID["4"], [], {"x": 1})]
        s3 = _export(node_rows=nodes)
        fn = _Fn(GOOD)
        ev = ops.export_load(fn, s3, "b", "neo4j-backups/gamma/", "r")
        self.assertEqual(ev["nodes_not_loaded"], [{"id": EID["4"], "reason": "node has no label"}])
        self.assertFalse(any("CREATE (n:)" in c for c, _ in fn.log))
        self.assertTrue(ev["passed"])

    def test_batches_are_bounded_by_bytes_as_well_as_rows(self):
        rows = [{"v": "x" * 1000} for _ in range(10)]
        out = list(ops._batches(rows, n=500, max_bytes=3500))
        self.assertGreater(len(out), 1)
        self.assertTrue(all(len(json.dumps(b)) < 4300 for b in out))
        self.assertEqual(sum(len(b) for b in out), 10)
        self.assertEqual(list(ops._batches([{"v": "y" * 5000}], max_bytes=100)), [[{"v": "y" * 5000}]])  # an oversize row goes alone
        self.assertEqual([len(b) for b in ops._batches(list(range(1200)), n=500)], [500, 500, 200])

    def test_the_invoke_client_never_retries(self):
        seen = {}

        def fake_client(service, config=None, **kw):
            seen["config"] = config
            return MagicMock(invoke=MagicMock(return_value={"Payload": io.BytesIO(b"{}")}))

        from unittest.mock import patch
        with patch("boto3.client", fake_client):
            ops.GraphFunction("gamma", "g")._boto_invoke({"op": "health"})
        self.assertEqual(seen["config"].retries, {"total_max_attempts": 1})


class VectorTests(unittest.TestCase):
    def test_dry_run_reports_vector_fields(self):
        ev = ops.export_load(_Fn(GOOD), _export_with_vectors(), "b", "neo4j-backups/gamma/", "r", dry_run=True)
        self.assertEqual(ev["vector_fields"], {"Task.embedding": {"nodes": 1, "dimensions": [40]}})

    def test_load_refuses_until_a_mode_is_chosen(self):
        fn = _Fn(GOOD)
        with self.assertRaises(ValueError):
            ops.export_load(fn, _export_with_vectors(), "b", "neo4j-backups/gamma/", "r")
        self.assertEqual([c for c, _ in fn.log], ["MATCH (n) RETURN count(n) AS c"])  # one read, no write

    def test_vecf32_mode_converts_only_the_rows_that_have_one(self):
        fn = _Fn(GOOD)
        ev = ops.export_load(fn, _export_with_vectors(), "b", "neo4j-backups/gamma/", "r", vectors="vecf32")
        stmts = [(c, p) for c, p in fn.log if c.startswith("UNWIND $rows AS r CREATE")]
        with_vec = [c for c, _ in stmts if "vecf32(r.vecs.`embedding`)" in c]
        self.assertEqual(len(with_vec), 1)
        self.assertEqual(len(stmts), 3)  # Task with vector, Task without, Project
        self.assertTrue(ev["passed"])

    def test_plain_and_skip_modes(self):
        fn = _Fn(GOOD)
        ops.export_load(fn, _export_with_vectors(), "b", "neo4j-backups/gamma/", "r", vectors="plain")
        self.assertFalse(any("vecf32" in c for c, _ in fn.log))
        sent = [p for c, p in fn.log if c.startswith("UNWIND $rows AS r CREATE")]
        self.assertTrue(any(r["props"].get("embedding") == VEC for p in sent for r in p["rows"]))
        fn2 = _Fn(GOOD)
        ops.export_load(fn2, _export_with_vectors(), "b", "neo4j-backups/gamma/", "r", vectors="skip")
        sent2 = [p for c, p in fn2.log if c.startswith("UNWIND $rows AS r CREATE")]
        self.assertFalse(any("embedding" in r["props"] for p in sent2 for r in p["rows"]))


class ProbeTests(unittest.TestCase):
    MEM_OK = {"used_memory": 100, "used_memory_rss": 300, "used_memory_peak": 120, "maxmemory": 0, "total_system_memory": 2000}

    def _fn(self, health_ok=True, rows=None, raises=False, memory=None):
        mem = self.MEM_OK if memory is None else memory

        def invoke(p):
            if p["op"] == "health" and not health_ok:
                raise RuntimeError("down")
            if p["op"] == "memory":
                if mem == "refused":
                    raise RuntimeError("unknown op: memory")
                return dict(mem)
            return {"header": [[1, "one"]], "rows": rows if rows is not None else [[1]]}
        return ops.GraphFunction("gamma", "scratch", invoke=invoke)

    def test_probe_passes(self):
        ev = ops.probe(self._fn(), "abcdef123456")
        self.assertTrue(ev["passed"])
        self.assertEqual([c["name"] for c in ev["checks"]], ["health", "return_1", "memory_headroom"])
        self.assertEqual(ev["memory"]["used_memory_rss"], 300)
        self.assertEqual(ev["memory"]["share_of_total_after_doubling"], 0.3)

    def test_memory_headroom_rule_two_times_rss_under_seventy_percent_of_total(self):
        edge = dict(self.MEM_OK, used_memory_rss=700)            # 2 x 700 = 1400 = exactly 70 percent of 2000: not under
        self.assertFalse(ops.memory_headroom(edge)["ok"])
        self.assertTrue(ops.memory_headroom(dict(edge, used_memory_rss=699))["ok"])
        self.assertFalse(ops.memory_headroom(dict(self.MEM_OK, total_system_memory=0))["ok"])    # unknown total is red
        ev = ops.probe(self._fn(memory=edge), "abcdef123456")
        self.assertFalse(ev["passed"])
        self.assertEqual([c for c in ev["checks"] if c["name"] == "memory_headroom"][0]["required"], True)

    def test_a_number_that_was_not_measured_is_red_with_its_name(self):
        for name in ("used_memory", "used_memory_rss", "total_system_memory"):
            v = ops.memory_headroom(dict(self.MEM_OK, **{name: 0}))
            self.assertFalse(v["ok"], name)
            self.assertEqual(v["error"], "not measured: " + name)
            ev = ops.probe(self._fn(memory=dict(self.MEM_OK, **{name: 0})), "abcdef123456")
            c = [c for c in ev["checks"] if c["name"] == "memory_headroom"][0]
            self.assertFalse(c["ok"])
            self.assertEqual(c["error"], "not measured: " + name)
            self.assertFalse(ev["passed"])
        gone = {k: v for k, v in self.MEM_OK.items() if k != "used_memory_rss"}   # a key missing altogether reads the same
        self.assertEqual(ops.memory_headroom(gone)["error"], "not measured: used_memory_rss")
        both = ops.memory_headroom(dict(self.MEM_OK, used_memory=0, used_memory_rss=0))
        self.assertEqual(both["error"], "not measured: used_memory, used_memory_rss")

    def test_maxmemory_zero_is_allowed_and_said_so(self):
        v = ops.memory_headroom(self.MEM_OK)               # maxmemory is 0 in MEM_OK
        self.assertTrue(v["ok"])
        self.assertIn("no memory limit", v["maxmemory_note"])
        self.assertEqual(ops.memory_headroom(dict(self.MEM_OK, maxmemory=1000))["maxmemory_note"], "maxmemory is set")
        ev = ops.probe(self._fn(), "abcdef123456")
        self.assertIn("maxmemory_note", ev["memory"])

    def test_a_function_without_op_memory_fails_the_check_with_the_reason(self):
        ev = ops.probe(self._fn(memory="refused"), "abcdef123456")
        c = [c for c in ev["checks"] if c["name"] == "memory_headroom"][0]
        self.assertFalse(c["ok"])
        self.assertIn("unknown op", c["error"])
        self.assertTrue(ev["checks"][0]["ok"] and ev["checks"][1]["ok"])

    def test_probe_reports_a_dead_function_with_evidence_not_a_crash(self):
        ev = ops.probe(self._fn(health_ok=False), "abcdef123456")
        self.assertFalse(ev["passed"])
        self.assertIn("down", ev["checks"][0]["error"])

    def test_probe_wrong_answer_fails(self):
        self.assertFalse(ops.probe(self._fn(rows=[[2]]), "abcdef123456")["passed"])


class ShapesTests(unittest.TestCase):
    def test_golden_file_loads_distinct_statements(self):
        import os
        golden = os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), ops.GOLDEN_REL)
        shapes = ops.load_shapes(golden)
        self.assertGreater(len(shapes), 40)
        self.assertEqual(len({s["text"] for s in shapes}), len(shapes))

    def test_run_shapes_separates_accepted_rejected_and_neo4j_only(self):
        shapes = [{"text": "MATCH (n) RETURN n", "params": [], "callers": ["a"]},
                  {"text": "MATCH (n) WHERE n.k = $k RETURN elementId(n)", "params": ["k"], "callers": ["b"]},
                  {"text": "CALL gds.graph.list()", "params": [], "callers": ["c"]}]
        fn = ops.GraphFunction("gamma", "s", invoke=lambda p: (_ for _ in ()).throw(RuntimeError("unknown function"))
                               if "elementId" in p["cypher"] else {"header": [], "rows": []})
        r = ops.run_shapes(fn, shapes)
        self.assertEqual((r["accepted"], r["rejected"], r["neo4j_only_refused_by_design"]), (1, 1, 1))
        self.assertIn("unknown function", r["rejections"][0]["error"])

    def test_fixture_values_by_name(self):
        self.assertEqual(ops._fixture_value("rids"), [])
        self.assertEqual(ops._fixture_value("k"), 3)
        self.assertEqual(ops._fixture_value("project_id"), "x")
        # typed, so the write statements are really tried (the first run sent the string "x" for every one of these)
        self.assertIsInstance(ops._fixture_value("props"), dict)
        for v in ops._fixture_value("props").values():
            self.assertTrue(v is None or isinstance(v, (str, int, float, bool))
                            or (isinstance(v, list) and all(isinstance(i, str) for i in v)))
        self.assertIn(None, ops._fixture_value("props").values())  # a missing value is one of the kinds graph_sync writes
        self.assertTrue(any(isinstance(v, dict) for v in ops.PROPS_NESTED.values()))
        self.assertFalse(any(isinstance(v, dict) for v in ops.PROPS_REAL.values()))
        self.assertEqual(ops._fixture_value("tokens"), ["x"])
        self.assertIsInstance(ops._fixture_value("offset"), int)
        self.assertIsInstance(ops._fixture_value("page"), int)
        self.assertIsInstance(ops._fixture_value("mu"), float)
        self.assertEqual(len(ops._fixture_value("embedding")), 8)

    def test_roundtrip_writes_with_the_replays_rewritten_statement(self):
        seen = []

        def invoke(p):
            seen.append(p["cypher"])
            if "queryNodes" in p["cypher"]:
                return {"header": [[1, "vid"], [1, "score"]], "rows": [[1, 1.0], [3, 0.99]]}
            return {"header": [], "rows": []}

        r = ops.vector_roundtrip(ops.GraphFunction("gamma", "s", invoke=invoke))
        self.assertTrue(r["ok"])
        sets = [c for c in seen if "SET n.embedding" in c]
        self.assertEqual(len(sets), 3)
        self.assertTrue(all("vecf32($embedding)" in c for c in sets))
        self.assertLess(seen.index([c for c in seen if "VECTOR INDEX" in c][0]), seen.index(sets[0]))

    def test_vector_roundtrip_passes_and_fails_loudly(self):
        def invoke(p):
            if "queryNodes" in p["cypher"]:
                return {"header": [[1, "vid"], [1, "score"]], "rows": [[1, 1.0], [3, 0.99]]}
            return {"header": [], "rows": []}

        self.assertTrue(ops.vector_roundtrip(ops.GraphFunction("gamma", "s", invoke=invoke))["ok"])

        def broken(p):
            if "VECTOR INDEX" in p["cypher"]:
                raise RuntimeError("syntax error")
            return invoke(p)

        r = ops.vector_roundtrip(ops.GraphFunction("gamma", "s", invoke=broken))
        self.assertFalse(r["ok"])
        self.assertIn("syntax error", json.dumps(r))


class DualWriteFormTests(unittest.TestCase):
    """ENC-TSK-T85-0H: the writes are also run as the seam's replay sends them, and a rejected one fails the run."""

    EMB = {"text": "MATCH (n:Task {record_id: $rid}) SET n.embedding = $embedding", "params": ["rid", "embedding"],
           "callers": ["gs._write_embedding"]}
    UPS = {"text": "MERGE (n:Task {record_id: $record_id}) SET n += $props", "params": ["record_id", "props"],
           "callers": ["gs._upsert_node"]}
    READ = {"text": "MATCH (n) RETURN n LIMIT $limit", "params": ["limit"], "callers": ["gqa._q"]}
    FWR = {"text": "MATCH ()-[r]-() WHERE elementId(r) = $rid SET r.w = 1", "params": ["rid"],
           "callers": ["fwr._apply_decay"]}

    def _fn(self, reject=lambda cypher, params: False):
        fn = ops.GraphFunction("gamma", "s", invoke=lambda p: {})
        fn.sent = []

        def q(cypher, params=None, graph=None):
            fn.sent.append((cypher, params))
            if reject(cypher, params or {}):
                raise RuntimeError("rejected: " + cypher[:40])
            return []

        fn.query = q
        return fn

    def _rw(self):
        gr, _ = ops._seam_modules()
        return gr.to_secondary_dialect

    def test_the_replay_form_is_what_gets_sent_and_reads_are_not_run_twice(self):
        fn = self._fn()
        r = ops.run_shapes(fn, [self.EMB, self.UPS, self.READ], rewrite=self._rw())
        dw = r["dual_write_form"]
        self.assertEqual((dw["write_shapes"], dw["changed_by_rewrite"], dw["accepted"]), (2, 1, 2))
        # each shape is sent ONCE; the embedding write only in the rewritten form (to_secondary_dialect changes nothing else)
        emb = [c for c, _ in fn.sent if "embedding" in c and "MATCH (n:Task {record_id: $rid})" in c]
        self.assertEqual(len(emb), 1)
        self.assertIn("vecf32($embedding)", emb[0])
        self.assertEqual(sum(1 for c, _ in fn.sent if "RETURN n LIMIT" in c), 1)
        self.assertEqual(dw["gating_rejected"], [])

    def test_a_write_the_replay_form_gets_rejected_for_is_gating(self):
        fn = self._fn(lambda c, p: "vecf32" in c)  # the engine refuses the rewritten embedding write
        dw = ops.run_shapes(fn, [self.EMB, self.UPS], rewrite=self._rw())["dual_write_form"]
        self.assertEqual(len(dw["gating_rejected"]), 1)
        self.assertEqual(dw["gating_rejected"][0]["callers"], ["gs._write_embedding"])

    def test_a_write_from_a_caller_without_a_sink_is_listed_but_does_not_gate(self):
        fn = self._fn(lambda c, p: "elementId" in c)
        dw = ops.run_shapes(fn, [self.FWR, self.UPS], rewrite=self._rw())["dual_write_form"]
        self.assertEqual(dw["gating_rejected"], [])
        self.assertEqual(len(dw["not_replayed_by_configuration_rejected"]), 1)

    def test_the_run_fails_on_a_gating_write_and_passes_without_one(self):
        class F(StatementRunTests):
            pass

        t = StatementRunTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        fn = t._fn([{"hops": 2, "ids": ["A", "B", "C"]}], t.GOOD_WALK)
        self.assertTrue(ops.statement_run(fn, "abcdef123456")["passed"])
        base = fn.query

        def q(cypher, params=None, graph=None):
            if cypher.startswith("MERGE (n:Task {record_id: $record_id}) SET n += $props SET n.is_placeholder = false SET n.status"):
                raise RuntimeError("Property values can only be of primitive types")
            return base(cypher, params, graph)

        fn.query = q
        ev = ops.statement_run(fn, "abcdef123456")
        self.assertFalse(ev["dual_write_writes_ok"])
        self.assertFalse(ev["passed"])
        self.assertTrue(ev["statement_shapes"]["dual_write_form"]["gating_rejected"])

    def test_accepted_without_a_matching_read_back_fails_the_run(self):
        t = StatementRunTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        for name, bad in (("node_upsert", [{"title": "x"}]), ("batched_upsert_property", []),
                          ("embedding_set", [{"has": False, "hash": None}]),
                          ("delete_effect", [{"c": 1}]),  # the node is still there after the delete shapes
                          ("child_of_batched", [{"c": 0}]), ("belongs_to_per_record", []),
                          ("child_of_per_record", [{"c": 0}]), ("backfill_node_upsert", [{"title": "t"}]),
                          ("project_exists", [{"c": 0}]),
                          # the rows of the first real run (51559562702): the backfill had overwritten the status
                          ("node_upsert", [{"description": None, "ph": False, "priority": 2, "score": 0.5,
                                            "status": "open", "tags": ["a", "b"], "title": "t"}]),
                          ("relationship_upsert", [{"c": 0, "title": None}]), ("recipe_run", [])):
            t.readback_rows = {name: bad}
            fn = t._fn([{"hops": 2, "ids": ["A", "B", "C"]}], t.GOOD_WALK)
            ev = ops.statement_run(fn, "abcdef123456")
            self.assertFalse(ev["readbacks_ok"], name)
            self.assertFalse(ev["passed"], name)

    def _sent(self):
        """Every statement run_shapes sends, with the parameters really sent (batched rows included)."""
        import os
        golden = os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), ops.GOLDEN_REL)
        fn = self._fn()
        ops.run_shapes(fn, ops.load_shapes(golden), rewrite=self._rw())
        return fn.sent

    @staticmethod
    def _pairs(sent, text_marker):
        """(subject, object) pairs the statements containing text_marker were sent with, per record and batched."""
        out = set()
        for cypher, params in sent:
            if text_marker not in cypher or not params:
                continue
            rows = params["__rows"] if "__rows" in params else [params]
            for row in rows:
                subj = [row[k] for k in ops.SUBJECT_KEYS if k in row]
                obj = [row[k] for k in ops.OBJECT_KEYS if k in row]
                if subj and obj:
                    out.add((subj[0], obj[0]))
        return out

    def test_every_statement_with_two_ends_is_sent_with_two_different_nodes(self):
        sent = self._sent()
        for marker in ("[:CHILD_OF", "[:RELATED_TO", "[:ADDRESSES", "[:IMPLEMENTS", "ADVANCES_GENERATION"):
            pairs = self._pairs(sent, marker)
            self.assertTrue(pairs, marker)
            for a, b in pairs:
                self.assertNotEqual(a, b, f"{marker} would be a self-loop: {a} to {b}")
            # per record and batched use different nodes, so one cannot stand in for the other
            self.assertEqual(pairs & {("x", "y")}, {("x", "y")}, marker)

    def test_the_edge_read_backs_look_for_the_ids_the_statements_were_sent(self):
        import re
        sent = self._sent()
        marker = {"CHILD_OF": "[:CHILD_OF", "RELATED_TO": "[:RELATED_TO", "ADDRESSES": "[:ADDRESSES",
                  "IMPLEMENTS": "[:IMPLEMENTS"}
        for rb in ops.READBACKS:
            if rb.get("kind") != "count" or "type" not in rb or rb["type"] not in marker:
                continue
            pairs = self._pairs(sent, marker[rb["type"]])
            ids = re.findall(r"record_id: '(\w+)'", rb["cypher"])
            self.assertIn((ids[0], ids[1]), pairs, f"{rb['name']} reads {ids} but the statements were sent {pairs}")

    def test_the_two_node_writers_write_different_nodes_and_the_read_backs_read_them(self):
        sent = self._sent()
        ids = {}
        for cypher, params in sent:
            if "SET n += $props" in cypher and cypher.startswith("MERGE (n:Task {record_id: $record_id})"):
                # the first send of each writer (the nested-map probe sends the same statements again later)
                ids.setdefault("backfill" if "status_val" not in params else "gs",
                               (params["record_id"], params["props"]["title"]))
        self.assertEqual(ids["gs"][0], ops.SUBJECT)
        self.assertEqual(ids["backfill"][0], ops.BACKFILL_ID)
        self.assertNotEqual(ids["gs"], ids["backfill"])
        by_name = {rb["name"]: rb for rb in ops.READBACKS}
        self.assertIn(f"record_id: '{ids['gs'][0]}'", by_name["node_upsert"]["cypher"])
        self.assertIn(f"record_id: '{ids['backfill'][0]}'", by_name["backfill_node_upsert"]["cypher"])
        self.assertEqual(by_name["backfill_node_upsert"]["good"][0]["title"], ids["backfill"][1])

    def test_every_node_the_statements_name_is_seeded(self):
        sent = self._sent()
        seeded = set(ops.SEED_IDS)
        for _, params in sent:
            for row in (params["__rows"] if params and "__rows" in params else [params or {}]):
                for k in ops.SUBJECT_KEYS + ops.OBJECT_KEYS:
                    if isinstance(row.get(k), str) and k != "record_id":
                        self.assertIn(row[k], seeded, k)

    def test_an_engine_that_accepts_everything_and_stores_nothing_fails(self):
        class Amnesiac(ops.GraphFunction):
            """Answers the checks it can compute from the statement, accepts every write, remembers nothing."""

            def __init__(self):
                super().__init__("gamma", "s", invoke=lambda p: {})

            def query(self, cypher, params=None, graph=None):
                if cypher == ops.PATH_STATEMENT:
                    return [{"hops": 2, "ids": ["A", "B", "C"]}]
                if cypher == ops.WALK_STATEMENT:
                    return [{"etype": t, "s": a, "e": b} for t, a, b in sorted(ops.WALK_EXPECTED)]
                if "queryNodes" in cypher:
                    return [{"vid": 1, "score": 1.0}, {"vid": 3, "score": 0.99}]
                if cypher == ops.ID_PROBE:
                    return [{"rid": 7}]
                if "count(n) AS c" in cypher or "count(r) AS c" in cypher:
                    return [{"c": 0}]
                return []  # every write accepted, every read-back empty: nothing was stored

        with mock.patch.object(ops, "INDEX_WAIT_S", 0.0), mock.patch.object(ops, "STAMPED_INDEX_WAIT_S", 0.0):    # the neighbour checks wait for an OPERATIONAL index row this engine never gives
            ev = ops.statement_run(Amnesiac(), "abcdef123456")
        self.assertFalse(ev["readbacks_ok"])
        self.assertFalse(ev["dual_write_writes_ok"])
        self.assertFalse(ev["passed"])
        self.assertEqual(ev["statement_shapes"]["dual_write_form"]["gating_rejected"], [])  # no write was rejected
        self.assertFalse(all(r["ok"] for r in ev["readbacks"]))

    def test_seeds_exist_before_the_shapes_and_deletes_run_last(self):
        import os
        golden = os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), ops.GOLDEN_REL)
        shapes = ops.load_shapes(golden)
        seeds = ops.seed_statements(shapes)
        for label in ("Task", "Issue", "Feature", "Recipe", "RecipeRun", "AgentSession", "Generation"):
            self.assertTrue(any(f"(n:{label} " in x for x in seeds), label)
        self.assertFalse(any("Project" in x for x in seeds))
        fn = self._fn()
        r = ops.run_shapes(fn, shapes, rewrite=self._rw(), between=lambda: fn.sent.append(("<<readbacks>>", None)))
        order = [c for c, _ in fn.sent]
        mark = order.index("<<readbacks>>")
        self.assertTrue(all("DELETE" not in c.upper().split("SET")[0] or c.startswith("<<") for c in order[:mark]))
        self.assertTrue(any("DETACH DELETE" in c for c in order[mark:]))
        self.assertEqual(r["dual_write_form"]["batched_executed"], 12)

    def test_a_batched_shape_gets_one_real_row_with_the_keys_it_reads(self):
        sh = {"text": ("UNWIND $__rows AS __row CALL { WITH __row MERGE (n:Task {record_id: __row.record_id}) "
                       "SET n += __row.props SET n.status = __row.status_val } RETURN count(*) AS __n"),
              "params": ["__rows"], "callers": ["gs.batched_repository_flush"]}
        fn = self._fn()
        ops.run_shapes(fn, [sh], rewrite=self._rw())
        rows = fn.sent[0][1]["__rows"]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["record_id"], rows[0]["status_val"]), ("y", "x"))
        self.assertIsInstance(rows[0]["props"], dict)
        self.assertEqual(rows[0]["props"]["title"], "batched")

    def test_nested_map_probe_reports_rejected_and_accepted_apart(self):
        rej = ops.run_shapes(self._fn(lambda c, p: isinstance((p.get("props") or {}).get("meta"), dict)),
                             [self.UPS], rewrite=self._rw())
        self.assertTrue(rej["nested_map_probe"]["all_rejected"])
        self.assertEqual(rej["dual_write_form"]["gating_rejected"], [])  # the real property kinds pass
        acc = ops.run_shapes(self._fn(), [self.UPS], rewrite=self._rw())
        self.assertFalse(acc["nested_map_probe"]["all_rejected"])  # accepted means a real record can carry one

    def test_real_property_kinds_are_what_the_writes_are_tried_with(self):
        fn = self._fn()
        ops.run_shapes(fn, [self.UPS], rewrite=self._rw())
        props = [p["props"] for c, p in fn.sent if p and "props" in p][0]
        self.assertEqual({type(v).__name__ for v in props.values()}, {"str", "int", "float", "bool", "list", "NoneType"})


class FunctionSinkTests(unittest.TestCase):
    def test_small_document_is_one_chunk_with_run_and_index(self):
        sent = []
        fn = ops.GraphFunction("gamma", "s", invoke=lambda p: sent.append(p) or {"ok": True})
        ops.emit("probe", "rid", {"a": 1}, None, out=io.StringIO(), sink="function", fn=fn)
        self.assertEqual(len(sent), 1)
        self.assertEqual((sent[0]["op"], sent[0]["seq"], sent[0]["total"], sent[0]["run_id"], sent[0]["command"]),
                         ("evidence", 0, 1, "rid", "probe"))
        self.assertEqual(json.loads(sent[0]["doc"]), {"a": 1})

    def test_large_document_is_chunked_under_the_limit_and_reassembles(self):
        sent = []
        fn = ops.GraphFunction("gamma", "s", invoke=lambda p: sent.append(p) or {"ok": True})
        doc = {"rows": ["x" * 1000] * 400}
        ops.emit("export-load", "rid", doc, None, out=io.StringIO(), sink="function", fn=fn)
        self.assertGreater(len(sent), 2)
        self.assertTrue(all(len(p["doc"]) <= 200_000 for p in sent))
        self.assertEqual([p["seq"] for p in sent], list(range(len(sent))))
        self.assertEqual(json.loads("".join(p["doc"] for p in sent)), doc)

    def test_a_refused_chunk_raises(self):
        fn = ops.GraphFunction("gamma", "s", invoke=lambda p: {"ok": False})
        with self.assertRaises(RuntimeError):
            ops.emit("probe", "rid", {"a": 1}, None, out=io.StringIO(), sink="function", fn=fn)

    def test_log_group_sink_needs_a_group(self):
        with self.assertRaises(ValueError):
            ops.emit("probe", "rid", {"a": 1}, None, out=io.StringIO(), sink="log-group")


class _FakeTime:
    """A clock that only moves when the code sleeps: the wait loops run in no real time."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def clock(self):
        return self.now


def _vec_rows(status_by_label):
    return [{"label": l, "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}, "status": st}
            for l, st in status_by_label.items()]


class EnsureIndexesTests(unittest.TestCase):
    def test_spec_is_derived_from_the_code_that_writes_embeddings(self):
        spec = ops.derived_index_spec()
        self.assertEqual({s[0] for s in spec}, {"Task", "Issue", "Feature", "Plan", "Lesson", "Document"})
        self.assertEqual({s[1] for s in spec}, {_emb.EMBEDDING_PROPERTY})
        self.assertEqual({s[2] for s in spec}, {_emb.EMBEDDING_DIMENSIONS})
        self.assertEqual(_emb.EMBEDDING_DIMENSIONS, 256)

    def test_created_existing_and_error_are_reported_separately(self):
        calls = []

        def q(cypher, params=None, graph=None):
            calls.append(cypher)
            if "`Issue`" in cypher:
                raise RuntimeError("Index already exists for Issue")
            if "`Plan`" in cypher:
                raise RuntimeError("syntax error")
            return []

        fn = ops.GraphFunction("gamma", "g", invoke=lambda p: {})
        fn.query = q
        ft = _FakeTime()
        ev = ops.ensure_vector_indexes(fn, wait_s=6.0, sleep=ft.sleep, clock=ft.clock)
        out = {r["label"]: r["outcome"] for r in ev["indexes"]}
        self.assertEqual(out["Task"], "created")
        self.assertEqual(out["Issue"], "already_existed")
        self.assertEqual(out["Plan"], "error")
        self.assertFalse(ev["passed"])
        self.assertTrue(all("dimension: 256, similarityFunction: 'cosine'" in c
                            for c in calls if c.startswith("CREATE VECTOR INDEX")))

    LABELS = ("Task", "Issue", "Feature", "Plan", "Lesson", "Document")

    def _fn(self, statuses_by_read):
        """db.indexes() answers statuses_by_read[i] on its i-th read (the last one repeats); CREATE says the index already exists."""
        reads = []

        def q(c, p=None, graph=None):
            if c.startswith("CREATE VECTOR"):
                raise RuntimeError("Index already exists")
            if c == "CALL db.indexes()":
                reads.append(1)
                return _vec_rows(statuses_by_read[min(len(reads), len(statuses_by_read)) - 1])
            raise AssertionError(c)

        fn = ops.GraphFunction("gamma", "g", invoke=lambda p: {})
        fn.query = q
        fn.reads = reads
        return fn

    def test_all_created_or_existing_passes_and_a_rerun_is_the_same(self):
        ready = {l: "OPERATIONAL" for l in self.LABELS}
        fn, ft = self._fn([ready]), _FakeTime()
        ev = ops.ensure_vector_indexes(fn, sleep=ft.sleep, clock=ft.clock)
        self.assertTrue(ev["passed"])
        self.assertEqual({r["outcome"] for r in ev["indexes"]}, {"already_existed"})
        self.assertEqual((ev["wait"]["reads"], ev["wait"]["waited_s"]), (1, 0.0))

    def test_an_index_that_becomes_ready_on_the_third_read_passes_and_the_wait_is_in_the_evidence(self):
        ready = {l: "OPERATIONAL" for l in self.LABELS}
        building = dict(ready, Task="[Indexing] 0/5114: UNDER CONSTRUCTION")
        fn, ft = self._fn([building, building, ready]), _FakeTime()
        ev = ops.ensure_vector_indexes(fn, sleep=ft.sleep, clock=ft.clock)
        self.assertTrue(ev["passed"])
        self.assertEqual((ev["wait"]["reads"], ev["wait"]["waited_s"]), (3, 6.0))
        self.assertEqual(ev["not_operational_after_wait"], [])

    def test_an_index_that_never_becomes_ready_fails_and_is_named_with_its_status(self):
        building = {l: "OPERATIONAL" for l in self.LABELS}
        building["Task"] = "[Indexing] 0/5114: UNDER CONSTRUCTION"
        fn, ft = self._fn([building]), _FakeTime()
        ev = ops.ensure_vector_indexes(fn, wait_s=30.0, sleep=ft.sleep, clock=ft.clock)
        self.assertFalse(ev["passed"])  # every create was fine; the index is not ready
        self.assertEqual(ev["not_operational_after_wait"], [{"label": "Task", "property": "embedding",
                                                             "status": "[Indexing] 0/5114: UNDER CONSTRUCTION"}])
        self.assertEqual(ev["wait"]["limit_s"], 30.0)
        self.assertGreaterEqual(ev["wait"]["waited_s"], 30.0)
        self.assertLessEqual(max(ft.sleeps), ops.INDEX_WAIT_STEP_S)

    def test_an_index_missing_from_the_engines_list_is_not_ready(self):
        fn, ft = self._fn([{l: "OPERATIONAL" for l in self.LABELS if l != "Plan"}]), _FakeTime()
        ev = ops.ensure_vector_indexes(fn, wait_s=6.0, sleep=ft.sleep, clock=ft.clock)
        self.assertFalse(ev["passed"])
        self.assertEqual(ev["not_operational_after_wait"][0]["label"], "Plan")

    def test_an_unreadable_list_fails(self):
        fn = ops.GraphFunction("gamma", "g", invoke=lambda p: {})
        fn.query = lambda c, p=None, graph=None: (_ for _ in ()).throw(RuntimeError("down")) if c == "CALL db.indexes()" else []
        ft = _FakeTime()
        ev = ops.ensure_vector_indexes(fn, sleep=ft.sleep, clock=ft.clock)
        self.assertFalse(ev["passed"])
        self.assertEqual(len(ev["not_operational_after_wait"]), 6)

    def test_cli_accepts_only_gamma(self):
        with self.assertRaises(SystemExit):
            ops.main(["ensure-vector-indexes", "--plane", "prod", "--graph", "g"])


class EnsureOrdinaryIndexesTests(unittest.TestCase):  # NOT the name of the vector-index class above: a repeated class name hides the first
    """ENC-TSK-T85-0O: ordinary indexes on FalkorDB, derived from the seam's own statements and the source schema."""

    def _golden(self):
        import os
        return ops.load_shapes(os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), ops.GOLDEN_REL))

    def test_lookup_keys_are_derived_from_node_patterns_and_where_equalities_only(self):
        shapes = [
            {"text": "MERGE (n:Task {record_id: $rid}) SET n.status = $s, n.embedding = $e ON CREATE SET n.placeholder_created_at = $now",
             "params": [], "callers": ["a.one"]},
            {"text": "MATCH (a:Task) WHERE a.record_id = $x AND a.is_placeholder = false MATCH (b:Issue) WHERE b.record_id = $y "
                     "SET b.title = $t RETURN a", "params": [], "callers": ["a.two"]},
            {"text": "MATCH (s {record_id: $a}), (t {record_id: $b}) MERGE (s)-[r:X]->(t)", "params": [], "callers": ["a.edge"]},
            {"text": "MATCH (p:Project {project_id: $pid}) RETURN p", "params": [], "callers": ["a.three"]},
            {"text": "CALL gds.graph.exists($name) YIELD exists", "params": [], "callers": ["a.gds"]},
        ]
        keys, unlabelled = ops.derived_lookup_keys(shapes)
        self.assertEqual(sorted(keys), [("Issue", "record_id"), ("Project", "project_id"), ("Task", "record_id")])
        self.assertEqual(keys[("Task", "record_id")], ["a.one", "a.two"])
        # a SET target is not a lookup, and neither is an equality with a literal
        for k in (("Task", "status"), ("Task", "embedding"), ("Task", "placeholder_created_at"), ("Issue", "title"),
                  ("Task", "is_placeholder")):
            self.assertNotIn(k, keys, k)
        # a label-less lookup cannot be served by a label index: reported, never indexed
        self.assertEqual([u["property"] for u in unlabelled], ["record_id", "record_id"])
        self.assertEqual({u["caller"] for u in unlabelled}, {"a.edge"})

    def test_the_real_golden_statements_give_the_keys_the_seam_looks_nodes_up_by(self):
        keys, unlabelled = ops.derived_lookup_keys(self._golden())
        for must in (("Task", "record_id"), ("Issue", "record_id"), ("Feature", "record_id"), ("Plan", "record_id"),
                     ("Lesson", "record_id"), ("Document", "record_id"), ("Recipe", "record_id"), ("RecipeRun", "record_id"),
                     ("AgentSession", "record_id"), ("Project", "project_id")):
            self.assertIn(must, keys, must)
        for never in (("Task", "status"), ("Task", "embedding"), ("Task", "embedding_text_hash"), ("Task", "placeholder_created_at"),
                      ("RecipeRun", "gate_step_id")):
            self.assertNotIn(never, keys, never)
        self.assertTrue(unlabelled)  # e.g. the relationship upsert's (s {record_id: $source_id}): scans every node

    def test_the_source_schema_adds_its_keys(self):
        summary = ops.summarize_schema(SOURCE_SCHEMA)
        self.assertEqual(ops.source_lookup_keys(summary), {("Task", "record_id"): "export schema", ("Issue", "status"): "export schema"})

    class _E(ops.GraphFunction):
        """An engine with a label index list, `indexing` polls before an index turns operational."""

        def __init__(self, nodes=5, existing=(), indexing_polls=0, fail=None):
            super().__init__("gamma", "g", invoke=lambda p: {})
            self.nodes, self.indexes, self.polls, self.fail, self.log = nodes, [dict(i) for i in existing], indexing_polls, fail, []
            self._left = {}

        def query(self, cypher, params=None, graph=None):
            self.log.append(cypher)
            if cypher == "MATCH (n) RETURN count(n) AS c":
                return [{"c": self.nodes}]
            if cypher == "CALL db.indexes()":
                for i in self.indexes:
                    key = (i["label"], tuple(i["properties"]))
                    if i.get("status") == "UNDER CONSTRUCTION":
                        self._left[key] = self._left.get(key, self.polls) - 1
                        if self._left[key] < 0:
                            i["status"] = "OPERATIONAL"
                return [dict(i) for i in self.indexes]
            if cypher.startswith("CREATE INDEX FOR"):
                import re as _re
                label, prop = _re.search(r"\(n:`(\w+)`\) ON \(n\.`(\w+)`\)", cypher).groups()
                if self.fail and (label, prop) in self.fail:
                    raise RuntimeError(self.fail[(label, prop)])
                if any(i["label"] == label and prop in i["properties"] for i in self.indexes):
                    raise RuntimeError("Attribute '" + prop + "' is already indexed")
                # the engine returns ONE row per label: properties a list, types a map by property; a new index on the label sets the
                # whole row back to under construction (the vector index on it included)
                row = next((i for i in self.indexes if i["label"] == label), None)
                if row is None:
                    row = {"label": label, "properties": [], "types": {}, "status": "OPERATIONAL"}
                    self.indexes.append(row)
                row["properties"] = list(row["properties"]) + [prop]
                row["types"] = {**row["types"], prop: ["RANGE"]}
                if self.polls:
                    row["status"] = "UNDER CONSTRUCTION"
                    self._left.pop((row["label"], tuple(row["properties"][:-1])), None)
                return []
            if cypher.startswith("MATCH (n:") and "IS NOT NULL" in cypher:
                return [{"v": "T1"}]
            if cypher.startswith("MATCH (n:") and "RETURN count(n) AS c" in cypher:
                return [{"c": 1}]
            raise AssertionError(cypher)

    # ENC-TSK-T87-1D: the Neo4j side of ensure-indexes is the document the gamma backup function wrote; absent or foreign is reported, never an error
    NEO_NOW = datetime.datetime(2026, 12, 26, 6, 0, 0, tzinfo=datetime.timezone.utc)

    @staticmethod
    def _neo_doc(at="2026-12-26T04:21:00Z", apply=False, online=False, env="gamma", engine="neo4j"):
        targets = [{"label": l, "property": p, "before": "missing", "after": "exists:ONLINE" if online else "missing", "created": online}
                   for l, p in (("Task", "record_id"), ("Issue", "record_id"), ("Feature", "record_id"), ("Plan", "record_id"),
                                ("Lesson", "record_id"), ("Document", "record_id"), ("Project", "project_id"))]
        return {"mode": "ensure_indexes", "engine": engine, "env": env, "apply": apply, "at": at, "targets": targets, "created": [], "all_online": online}

    class _S3Doc:
        def __init__(self, doc=None, boom=None):
            self.doc, self.boom, self.keys = doc, boom, []

        def get_object(self, Bucket, Key):
            self.keys.append(Key)
            if self.boom:
                raise self.boom
            return {"Body": io.BytesIO(json.dumps(self.doc).encode())}

    def test_neo4j_index_document_is_read_from_the_backup_prefix_and_judged(self):
        s3 = self._S3Doc(self._neo_doc())
        got = ops.read_neo4j_index_doc(s3, "b", "neo4j-backups/gamma/", now=self.NEO_NOW)
        self.assertEqual(s3.keys, ["neo4j-backups/gamma/ensure-indexes/latest.json"])
        self.assertTrue(got["available"]) 
        self.assertFalse(got["stale"])
        self.assertFalse(got["all_online"])
        self.assertEqual(len(got["targets"]), 7)
        self.assertTrue(ops.read_neo4j_index_doc(self._S3Doc(self._neo_doc(at="2026-12-24T04:21:00Z")), "b", "p/", now=self.NEO_NOW)["stale"])
        for bad in (self._S3Doc(boom=RuntimeError("NoSuchKey")), self._S3Doc(self._neo_doc(env="production")), self._S3Doc(self._neo_doc(engine="falkordb")),
                    self._S3Doc({"mode": "ensure_indexes", "engine": "neo4j", "env": "gamma", "targets": [], "at": "not a time"})):
            self.assertFalse(ops.read_neo4j_index_doc(bad, "b", "p/", now=self.NEO_NOW)["available"])

    def test_neo4j_lookup_indexes_are_required_only_once_the_function_applied_them(self):
        ft = _FakeTime()
        absent = ops.ensure_indexes(self._E(), self.SHAPES)                                   # default: not read, reported, nothing required
        self.assertEqual(absent["neo4j"]["available"], False)
        self.assertEqual(absent["neo4j_lookup_indexes_online"], {"required": False, "ok": False})
        listed = ops.read_neo4j_index_doc(self._S3Doc(self._neo_doc()), "b", "p/", now=self.NEO_NOW)
        ev = ops.ensure_indexes(self._E(), self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock, neo4j_doc=listed)
        self.assertEqual(ev["neo4j_lookup_indexes_online"], {"required": False, "ok": False})
        self.assertTrue(ev["passed"])                                                         # a listing alone never fails the FalkorDB side
        applied_red = ops.read_neo4j_index_doc(self._S3Doc(self._neo_doc(apply=True, online=False)), "b", "p/", now=self.NEO_NOW)
        ev = ops.ensure_indexes(self._E(), self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock, neo4j_doc=applied_red)
        self.assertEqual(ev["neo4j_lookup_indexes_online"], {"required": True, "ok": False})
        self.assertFalse(ev["passed"])
        applied_ok = ops.read_neo4j_index_doc(self._S3Doc(self._neo_doc(apply=True, online=True)), "b", "p/", now=self.NEO_NOW)
        ev = ops.ensure_indexes(self._E(), self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock, neo4j_doc=applied_ok)
        self.assertEqual(ev["neo4j_lookup_indexes_online"], {"required": True, "ok": True})
        self.assertTrue(ev["passed"])

    def test_one_merged_row_per_label_each_function_judges_its_own_property(self):
        row = {"label": "Task", "properties": ["embedding", "record_id"],
               "types": {"embedding": ["VECTOR"], "record_id": ["RANGE"]}, "status": "OPERATIONAL"}
        vec_only = {"label": "Task", "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}, "status": "OPERATIONAL"}
        both = {"label": "Task", "properties": ["x"], "types": {"x": ["RANGE", "VECTOR"]}, "status": "OPERATIONAL"}
        self.assertIs(ops._covers([row], "Task", "record_id"), row)            # (a) both found on the same row
        self.assertIs(ops._vector_row([row], "Task", "embedding"), row)
        self.assertIsNone(ops._vector_row([row], "Task", "record_id"))
        self.assertIsNone(ops._covers([row], "Task", "embedding"))
        self.assertIsNone(ops._covers([vec_only], "Task", "record_id"))        # (b) a vector index alone does not cover a lookup
        self.assertIs(ops._covers([both], "Task", "x"), both)                  # (d) one property with both types
        self.assertIs(ops._vector_row([both], "Task", "x"), both)

    def test_apply_on_a_graph_that_already_has_the_vector_index_ends_green_and_a_dry_run_sees_the_missing_one(self):
        vec = {"label": "Task", "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}, "status": "OPERATIONAL"}
        e = self._E(existing=[vec], indexing_polls=1)
        dry = ops.ensure_indexes(e, self.SHAPES)
        self.assertIn("Task", [m["label"] for m in dry["missing_before"]])      # the vector index is not mistaken for a record_id index
        ft = _FakeTime()
        e2 = self._E(existing=[vec], indexing_polls=1)
        ev = ops.ensure_indexes(e2, self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock)   # (c)
        self.assertTrue(ev["passed"], ev.get("not_operational_after_wait"))
        task_rows = [r for r in ev["indexes_after"] if r["label"] == "Task"]
        self.assertEqual(len(task_rows), 1)
        self.assertEqual(task_rows[0]["properties"], ["embedding", "record_id"])
        self.assertEqual(task_rows[0]["types"], {"embedding": ["VECTOR"], "record_id": ["RANGE"]})

    SHAPES = [{"text": "MERGE (n:Task {record_id: $rid}) SET n.x = $x", "params": [], "callers": ["gs.a"]},
              {"text": "MATCH (p:Project {project_id: $p}) RETURN p", "params": [], "callers": ["gs.b"]}]

    def test_a_dry_run_reports_and_creates_nothing(self):
        e = self._E()
        ev = ops.ensure_indexes(e, self.SHAPES)
        self.assertIsNone(ev["passed"])
        self.assertEqual([m["label"] for m in ev["missing_before"]], ["Project", "Task"])
        self.assertFalse([c for c in e.log if c.startswith("CREATE")])
        self.assertIsNotNone(ev["timing_before"])
        self.assertNotIn("timing_after", ev)

    def test_apply_creates_the_missing_ones_waits_until_operational_and_times_before_and_after(self):
        e = self._E(indexing_polls=2)
        ft = _FakeTime()
        waits = ft.sleeps
        ev = ops.ensure_indexes(e, self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock)
        self.assertTrue(ev["passed"])
        self.assertEqual([c["outcome"] for c in ev["created"]], ["created", "created"])
        self.assertTrue(waits)  # it polled db.indexes() until the indexes were operational
        self.assertEqual(ev["not_operational_after_wait"], [])
        self.assertIn("ms_min", ev["timing_before"])
        self.assertIn("ms_min", ev["timing_after"])
        self.assertEqual(ev["timing_before"]["key"], ev["timing_after"]["key"])

    def test_apply_is_idempotent_and_finds_what_the_adapter_made(self):
        existing = [{"label": "Task", "properties": ["record_id"], "types": {"record_id": ["RANGE"]}, "status": "OPERATIONAL"}]
        e = self._E(existing=existing)
        ft = _FakeTime()
        ev = ops.ensure_indexes(e, self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock)
        self.assertEqual([c["label"] for c in ev["created"]], ["Project"])  # Task was present: not touched
        self.assertTrue(ev["passed"])
        again = ops.ensure_indexes(e, self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock)
        self.assertEqual(again["created"], [])
        self.assertTrue(again["passed"])

    def test_an_error_or_an_index_that_never_turns_operational_is_red(self):
        e = self._E(fail={("Task", "record_id"): "boom"})
        ft = _FakeTime()
        ev = ops.ensure_indexes(e, self.SHAPES, apply=True, wait_s=2.0, sleep=ft.sleep, clock=ft.clock)
        self.assertFalse(ev["passed"])
        self.assertEqual([c["outcome"] for c in ev["created"]], ["created", "error"])
        slow = self._E(indexing_polls=10 ** 6)
        ft2 = _FakeTime()
        ev2 = ops.ensure_indexes(slow, self.SHAPES, apply=True, wait_s=6.0, sleep=ft2.sleep, clock=ft2.clock)
        self.assertFalse(ev2["passed"])
        self.assertEqual(len(ev2["not_operational_after_wait"]), 2)

    def test_a_vector_or_fulltext_index_does_not_count_as_a_lookup_index(self):
        existing = [{"label": "Task", "properties": ["record_id"], "types": {"record_id": ["VECTOR"]}, "status": "OPERATIONAL"}]
        ev = ops.ensure_indexes(self._E(existing=existing), self.SHAPES)
        self.assertIn("Task", [m["label"] for m in ev["missing_before"]])

    def test_an_empty_graph_has_no_timing(self):
        ft = _FakeTime()
        ev = ops.ensure_indexes(self._E(nodes=0), self.SHAPES, apply=True, sleep=ft.sleep, clock=ft.clock)
        self.assertIsNone(ev["timing_before"])
        self.assertNotIn("timing_after", ev)

    def test_the_source_schema_is_read_with_the_same_integrity_checks(self):
        s3 = _export()
        summary = ops.read_source_schema(s3, "b", "neo4j-backups/gamma/")
        self.assertTrue(summary["available"])
        key = _run_prefix(s3) + "schema.json"
        s3.files[key] = s3.files[key] + b" "
        with self.assertRaises(ops.ExportFormatError):
            ops.read_source_schema(s3, "b", "neo4j-backups/gamma/")

    def test_the_cli_is_gamma_only_and_ensure_indexes_is_an_evidence_command(self):
        with self.assertRaises(SystemExit):
            ops.main(["ensure-indexes", "--plane", "prod", "--graph", "g"])
        self.assertIn("ensure-indexes", ops.EVIDENCE_COMMANDS)

    def test_the_cli_reads_the_export_unless_told_not_to(self):
        sent = []
        orig = ops.GraphFunction._boto_invoke

        def invoke(self, payload):
            sent.append(payload)
            return {"header": [], "rows": []}

        ops.GraphFunction._boto_invoke = invoke
        try:
            import types
            reads = []

            class _S3Gone:
                def get_object(self, **kw):
                    reads.append(kw["Key"])
                    raise RuntimeError("AccessDenied")

            sys.modules["boto3"] = types.SimpleNamespace(client=lambda n: _S3Gone())
            self.assertEqual(ops.main(["ensure-indexes", "--plane", "gamma", "--graph", "enceladus"]), 2)  # reads latest.json: refused
            self.assertEqual(reads, ["neo4j-backups/gamma/latest.json"])
            self.assertEqual(ops.main(["ensure-indexes", "--plane", "gamma", "--graph", "enceladus", "--golden-only"]), 0)
            self.assertEqual(reads, ["neo4j-backups/gamma/latest.json"])  # --golden-only reads nothing from S3
        finally:
            ops.GraphFunction._boto_invoke = orig
            sys.modules.pop("boto3", None)


class EdgeLabelCensusTests(unittest.TestCase):
    """ENC-TSK-T85-0P: before graph_sync names the inferred label on both ends of an edge, the dry run counts the nodes it would skip."""

    def _ev(self, nodes):
        rows = [_nrow(f"4:abc:{i}", labels, props) for i, (labels, props) in enumerate(nodes)]
        return ops.export_load(_Fn(GOOD), _export(node_rows=rows, rel_rows=[]), "b", "neo4j-backups/gamma/", "r", dry_run=True)["edge_label_census"]

    def test_a_clean_graph_is_zero(self):
        c = self._ev([(["Task"], {"record_id": "ENC-TSK-A01"}), (["Issue"], {"record_id": "ENC-ISS-A01"}),
                      (["Component"], {"record_id": "comp-x"}), (["Document"], {"record_id": "DOC-AB12"}),
                      (["Project"], {"project_id": "enceladus"}), (["Task"], {"record_id": "task#ENC-TSK-A02"})])
        self.assertTrue(c["zero"])
        self.assertEqual((c["nodes"], c["inferred_label_matches"], c["nodes_without_record_id"]), (6, 5, 1))
        self.assertEqual(c["label_differs_total"], 0)

    def test_a_differing_label_is_counted_per_pair_without_ids(self):
        c = self._ev([(["Issue"], {"record_id": "ENC-TSK-A01"}), (["Issue"], {"record_id": "ENC-TSK-A02"}),
                      (["Plan"], {"record_id": "ENC-TSK-A03"}), (["Task"], {"record_id": "ENC-TSK-A04"})])
        self.assertEqual(c["label_differs_from_inferred"], {"Issue -> Task": 2, "Plan -> Task": 1})
        self.assertEqual(c["label_differs_total"], 3)
        self.assertFalse(c["zero"])
        self.assertNotIn("ENC-TSK-A01", json.dumps(c))

    def test_one_record_id_under_two_labels_is_counted_and_an_id_with_no_inference_is_listed_by_label(self):
        c = self._ev([(["Task"], {"record_id": "ENC-TSK-A01"}), (["Task", "Extra"], {"record_id": "ENC-TSK-A01"}),
                      (["Widget"], {"record_id": "weird"})])
        self.assertEqual(c["record_ids_under_more_than_one_label"], 1)
        self.assertEqual(c["no_label_inferred_by_label"], {"Widget": 1})
        self.assertFalse(c["zero"])

    def test_the_copy_of_the_inference_equals_graph_syncs_function_on_every_id_shape(self):
        import importlib.util
        import os
        import sys
        gs_dir = os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), "..", "..", "backend", "lambda", "graph_sync")
        spec = importlib.util.spec_from_file_location("graph_sync_for_census_parity", os.path.join(gs_dir, "lambda_function.py"))
        gs = importlib.util.module_from_spec(spec)
        sys.path.insert(0, gs_dir)
        try:
            spec.loader.exec_module(gs)
        finally:
            sys.path.remove(gs_dir)
        self.assertEqual(ops._ID_PREFIX_TO_LABEL, gs.ID_PREFIX_TO_LABEL)
        ids = ["", "ENC-TSK-A01", "ENC-ISS-1", "ENC-FTR-9", "ENC-PLN-1", "ENC-LSN-1", "ENC-DOC-1", "DOC-ABC", "doc-abc", "comp-x",
               "COMP-X", "CRED-0f", "ENC-SES-029", "ENC-AGT-1", "ENC-GEN-1", "DVP-REC-1", "DVP-RUN-1", "DVP-DPL-1", "ENC-xyz-1",
               "LEGACYFLAT", "a-b", "-", "ENC-tsk-1", "x'; DROP"]
        for rid in ids:
            self.assertEqual(ops.infer_label_from_id(rid), gs._infer_label_from_id(rid), rid)


class CompareGraphsTests(unittest.TestCase):
    """ENC-TSK-T85-0Q: the loaded graph against a verified export, read only, counts and sha256 only, no ids in the output."""

    NODES = [(["Task"], {"record_id": "ENC-TSK-A01"}), (["Task"], {"record_id": "ENC-TSK-A02"}), (["Issue"], {"record_id": "ENC-ISS-A01"}),
             (["Project"], {"project_id": "enceladus"}), (["Task"], {"record_id": "task#ENC-TSK-A03"})]
    # (type, start node index, end node index) in NODES
    RELS = [("RELATED_TO", 0, 1), ("BELONGS_TO", 0, 3), ("RELATED_TO", 1, 2)]

    def _s3(self, rels=None):
        rows = [_nrow(f"4:abc:{i}", labels, props) for i, (labels, props) in enumerate(self.NODES)]
        rrows = [_rrow(f"5:abc:{n}", t, f"4:abc:{a}", f"4:abc:{b}", {}, self.NODES[a][0], self.NODES[b][0])
                 for n, (t, a, b) in enumerate(rels if rels is not None else self.RELS)]
        return _export(node_rows=rows, rel_rows=rrows)

    class _Fake:
        graph = "g"

        def __init__(self, nodes, rels, nodelist=None, rel_props=None, no_properties=False):
            self.nodes, self.rels, self.log = list(nodes), list(rels), []
            self.nodelist = nodelist
            self.rel_props = rel_props or {}
            self.no_properties = no_properties

        def query(self, cypher, params=None, graph=None):
            self.log.append(cypher)
            if cypher.startswith("MATCH (n) RETURN labels(n)"):
                if "properties(n)" in cypher and self.no_properties:
                    raise RuntimeError("Unknown function 'properties'")
                return [{"l": l, "r": p.get("record_id"), "p": p.get("project_id"), "pr": dict(p)}
                        for l, p in self.nodes[params["skip"]:params["skip"] + params["n"]]]
            if cypher.startswith("MATCH (a)-[r]->(b)"):
                nl = self.nodelist or self.nodes
                rows = [{"t": t, "al": nl[a][0], "ar": nl[a][1].get("record_id"), "ap": nl[a][1].get("project_id"),
                         "bl": nl[b][0], "br": nl[b][1].get("record_id"), "bp": nl[b][1].get("project_id"),
                         "pr": dict(self.rel_props.get((t, a, b), {}))} for t, a, b in self.rels]
                return rows[params["skip"]:params["skip"] + params["n"]]
            raise AssertionError(cypher)

    def _same(self):
        return self._Fake(self.NODES, self.RELS)

    def _run(self, fn, s3=None, page=2000):
        return ops.compare_graphs(fn, s3 or self._s3(), "b", "neo4j-backups/gamma/", "r", page=page, node_page=page)

    def _s3_flow(self, export_weight):
        rows = [_nrow(f"4:abc:{i}", labels, props) for i, (labels, props) in enumerate(self.NODES)]
        rrows = [_rrow(f"5:abc:{n}", t, f"4:abc:{a}", f"4:abc:{b}", ({"flow_weight": export_weight} if n == 0 else {}),
                       self.NODES[a][0], self.NODES[b][0]) for n, (t, a, b) in enumerate(self.RELS)]
        return _export(node_rows=rows, rel_rows=rrows)

    def test_the_gds_projection_marker_on_neo4j_only_is_an_expected_difference_counted_apart_and_other_keyless_nodes_still_count(self):
        marker = (["GdsProjectionMeta"], {"name": "projection"})
        nodes = self.NODES + [marker, marker]                                   # two on Neo4j (the export), none replayed
        rows = [_nrow(f"4:abc:{i}", labels, props) for i, (labels, props) in enumerate(nodes)]
        rrows = [_rrow(f"5:abc:{n}", t, f"4:abc:{a}", f"4:abc:{b}", {}, nodes[a][0], nodes[b][0]) for n, (t, a, b) in enumerate(self.RELS)]
        ev = self._run(self._Fake(self.NODES, self.RELS), _export(node_rows=rows, rel_rows=rrows))
        gds = ev["per_label"]["GdsProjectionMeta"]
        self.assertEqual((gds["export"], gds["falkordb"], gds["without_key"]), (2, 0, {"export": 2, "falkordb": 0}))
        self.assertEqual(gds["expected_difference"]["export"], 2)
        self.assertIn("Neo4j only", gds["expected_difference"]["reason"])
        self.assertTrue(ev["nodes_agree"] and ev["passed"], ev)
        # any other keyless node that differs still fails the comparison
        other = (["Mystery"], {"name": "x"})
        nodes2 = self.NODES + [other]
        rows2 = [_nrow(f"4:abc:{i}", labels, props) for i, (labels, props) in enumerate(nodes2)]
        rrows2 = [_rrow(f"5:abc:{n}", t, f"4:abc:{a}", f"4:abc:{b}", {}, nodes2[a][0], nodes2[b][0]) for n, (t, a, b) in enumerate(self.RELS)]
        bad = self._run(self._Fake(self.NODES, self.RELS), _export(node_rows=rows2, rel_rows=rrows2))
        self.assertFalse(bad["passed"])

    def test_the_flow_properties_are_counted_apart_strict_decides_info_does_not(self):
        fn = self._Fake(self.NODES, self.RELS, rel_props={("RELATED_TO", 0, 1): {"flow_weight": 0.9}})
        strict = ops.compare_graphs(fn, self._s3_flow(0.5), "b", "neo4j-backups/gamma/", "r")           # default is strict
        self.assertEqual(strict["flow_properties"]["mode"], "strict")
        self.assertEqual(strict["flow_properties"]["per_property"]["flow_weight"]["differing"], 1)
        self.assertEqual(strict["flow_properties"]["per_property"]["last_refresh"]["differing"], 0)
        self.assertFalse(strict["passed"])                       # a load against its export must read 0
        self.assertTrue(strict["values_agree"] and strict["nodes_agree"] and strict["relationships_agree"])  # the main digest leaves it out
        info = ops.compare_graphs(fn, self._s3_flow(0.5), "b", "neo4j-backups/gamma/", "r", flow_weight_mode="info")
        self.assertEqual(info["flow_properties"]["per_property"]["flow_weight"]["differing"], 1)   # still counted
        self.assertTrue(info["passed"])                          # the nightly comparison is not decided by it
        same = ops.compare_graphs(self._Fake(self.NODES, self.RELS, rel_props={("RELATED_TO", 0, 1): {"flow_weight": 0.5}}),
                                  self._s3_flow(0.5), "b", "neo4j-backups/gamma/", "r")
        self.assertTrue(same["passed"])
        self.assertEqual(same["flow_properties"]["per_property"]["flow_weight"]["differing"], 0)
        with self.assertRaises(ValueError):
            ops.compare_graphs(fn, self._s3_flow(0.5), "b", "neo4j-backups/gamma/", "r", flow_weight_mode="loose")

    def test_the_cli_option_defaults_to_strict(self):
        self.assertIn('"--flow-weight-mode", default="strict"', open(ops.__file__).read())

    def test_an_identical_graph_passes_with_equal_digests_and_no_ids_in_the_output(self):
        fn = self._same()
        ev = self._run(fn, page=2)  # 5 nodes and 3 relationships in pages of 2
        self.assertTrue(ev["passed"])
        self.assertEqual(ev["totals"]["nodes"], {"export": 5, "falkordb": 5, "missing": 0, "extra": 0})
        self.assertEqual(ev["totals"]["relationships"], {"export": 3, "falkordb": 3, "missing": 0, "extra": 0})
        self.assertEqual(ev["per_label"]["Task"]["sha256_export"], ev["per_label"]["Task"]["sha256_falkordb"])
        self.assertEqual(ev["per_type"]["RELATED_TO"]["sha256_export"], ev["per_type"]["RELATED_TO"]["sha256_falkordb"])
        self.assertEqual((ev["timing"]["calls"], ev["timing"]["by"]), (5, {"nodes": 3, "relationships": 2}))

        text = json.dumps(ev)
        for ident in ("ENC-TSK-A01", "ENC-ISS-A01", "enceladus\""):
            self.assertNotIn(ident, text)
        self.assertTrue(all(not c.lstrip().upper().startswith(("CREATE", "MERGE", "DELETE", "SET", "DROP")) for c in fn.log))  # read only

    def test_a_missing_and_an_extra_node_that_offset_are_still_caught(self):
        nodes = [n for n in self.NODES if n[1].get("record_id") != "ENC-TSK-A02"] + [(["Task"], {"record_id": "ENC-TSK-ZZZ"})]
        ev = self._run(self._Fake(nodes, [], nodelist=nodes))
        t = ev["per_label"]["Task"]
        self.assertEqual((t["export"], t["falkordb"], t["missing"], t["extra"]), (3, 3, 1, 1))  # the counts agree; the ids do not
        self.assertNotEqual(t["sha256_export"], t["sha256_falkordb"])
        self.assertFalse(ev["nodes_agree"])
        self.assertFalse(ev["passed"])

    def test_a_missing_and_an_extra_relationship_of_the_same_type_that_offset_are_still_caught(self):
        # same type, same count; the falkordb RELATED_TO joins other nodes (0 -> 2 instead of 1 -> 2)
        ev = self._run(self._Fake(self.NODES, [("RELATED_TO", 0, 1), ("BELONGS_TO", 0, 3), ("RELATED_TO", 0, 2)]))
        r = ev["per_type"]["RELATED_TO"]
        self.assertEqual((r["export"], r["falkordb"], r["missing"], r["extra"]), (2, 2, 1, 1))
        self.assertNotEqual(r["sha256_export"], r["sha256_falkordb"])
        self.assertTrue(ev["nodes_agree"])
        self.assertFalse(ev["relationships_agree"])
        self.assertFalse(ev["passed"])

    def test_a_duplicate_relationship_on_one_side_shows(self):
        ev = self._run(self._Fake(self.NODES, self.RELS + [("RELATED_TO", 0, 1)]))  # the same relationship twice in falkordb, once in the export
        r = ev["per_type"]["RELATED_TO"]
        self.assertEqual((r["export"], r["falkordb"], r["missing"], r["extra"]), (2, 3, 0, 1))
        self.assertFalse(ev["passed"])
        # and the reverse: twice in the export, once in falkordb
        ev2 = self._run(self._Fake(self.NODES, self.RELS), self._s3(self.RELS + [("RELATED_TO", 0, 1)]))
        r2 = ev2["per_type"]["RELATED_TO"]
        self.assertEqual((r2["export"], r2["falkordb"], r2["missing"], r2["extra"]), (3, 2, 1, 0))
        self.assertFalse(ev2["passed"])

    def test_the_direction_of_a_relationship_counts(self):
        ev = self._run(self._Fake(self.NODES, [("RELATED_TO", 1, 0), ("BELONGS_TO", 0, 3), ("RELATED_TO", 1, 2)]))
        self.assertEqual((ev["per_type"]["RELATED_TO"]["missing"], ev["per_type"]["RELATED_TO"]["extra"]), (1, 1))

    def test_a_relationship_type_count_difference_fails(self):
        ev = self._run(self._Fake(self.NODES, [("RELATED_TO", 0, 1), ("RELATED_TO", 1, 2)]))
        self.assertEqual((ev["per_type"]["BELONGS_TO"]["export"], ev["per_type"]["BELONGS_TO"]["falkordb"]), (1, 0))
        self.assertEqual(ev["per_type"]["BELONGS_TO"]["missing"], 1)
        self.assertFalse(ev["passed"])

    def test_a_label_only_in_one_graph_is_listed(self):
        nodes = self.NODES + [(["Widget"], {"record_id": "w1"})]
        ev = self._run(self._Fake(nodes, self.RELS, nodelist=nodes))
        self.assertEqual(ev["per_label"]["Widget"]["export"], 0)
        self.assertEqual(ev["per_label"]["Widget"]["extra"], 1)
        self.assertFalse(ev["passed"])

    def test_the_composite_record_id_prefix_is_stripped_on_both_sides(self):
        nodes = [(l, dict(p, record_id="task#ENC-TSK-A03") if p.get("record_id") == "ENC-TSK-A03" else p) for l, p in self.NODES]
        self.assertTrue(self._run(self._Fake(nodes, self.RELS, nodelist=nodes))["passed"])

    def test_a_changed_export_file_is_refused_before_any_comparison(self):
        s3 = self._s3()
        key = _run_prefix(s3) + "nodes.ndjson.gz"
        s3.files[key] = s3.files[key][:-1] + bytes([s3.files[key][-1] ^ 1])  # one flipped bit, same size
        with self.assertRaises(ops.ExportFormatError):
            self._run(self._same(), s3)

    # ---- values (ENC-TSK-T85-0R) ----
    VNODES = [(["Task"], {"record_id": "ENC-TSK-A01", "title": "one", "n": 3, "w": 0.5, "tags": ["a", "b"], "gone": None,
                          "embedding": [0.1] * 256}),
              (["Task"], {"record_id": "ENC-TSK-A02", "title": "two"}), (["Project"], {"project_id": "enceladus", "name": "e"})]

    def _vs3(self, nodes=None, rels=None, rel_props=None):
        rows = [_nrow(f"4:abc:{i}", l, p) for i, (l, p) in enumerate(nodes or self.VNODES)]
        rr = [_rrow(f"5:abc:{n}", t, f"4:abc:{a}", f"4:abc:{b}", (rel_props or {}).get((t, a, b), {}), ["Task"], ["Task"])
              for n, (t, a, b) in enumerate(rels or [("RELATED_TO", 0, 1)])]
        return _export(node_rows=rows, rel_rows=rr)

    def _vrun(self, nodes, rels=None, rel_props=None, export_nodes=None, export_rel_props=None, **kw):
        fn = self._Fake(nodes, rels or [("RELATED_TO", 0, 1)], rel_props=rel_props, **kw)
        return ops.compare_graphs(fn, self._vs3(export_nodes, rels, export_rel_props), "b", "neo4j-backups/gamma/", "r")

    def test_the_same_values_pass_and_a_changed_value_is_one_missing_and_one_extra_without_changing_the_keys(self):
        ok = self._vrun(self.VNODES)
        self.assertTrue(ok["passed"])
        self.assertTrue(ok["values_agree"])
        late = [(l, dict(p, title="OLD LATE WRITE") if p.get("record_id") == "ENC-TSK-A01" else p) for l, p in self.VNODES]
        ev = self._vrun(late)
        self.assertTrue(ev["nodes_agree"])  # the keys agree: the old comparison could not see it
        self.assertFalse(ev["values_agree"])
        self.assertFalse(ev["passed"])
        self.assertEqual((ev["values"]["per_label"]["Task"]["missing"], ev["values"]["per_label"]["Task"]["extra"]), (1, 1))
        self.assertNotIn("OLD LATE WRITE", json.dumps(ev))  # no property value in the output

    def test_the_type_rule_one_equals_one_point_zero_null_equals_absent_and_vectors_count_by_presence(self):
        engine = [(l, dict(p)) for l, p in self.VNODES]
        engine[0][1].update({"n": 3.0, "w": 0.5000000000001, "title": "one"})  # 3 vs 3.0; 0.5 vs 0.5 at 13 digits
        engine[0][1].pop("gone", None)                                        # null on one side, absent on the other
        engine[0][1]["embedding"] = [0.2] * 256                               # other float values: now a DIFFERENT vector
        self.assertFalse(self._vrun(engine)["values_agree"])
        import struct
        engine[0][1]["embedding"] = [struct.unpack("<f", struct.pack("<f", 0.1))[0]] * 256  # the float32 rounding of the same vector: equal
        self.assertTrue(self._vrun(engine)["values_agree"])
        no_vec = [(l, {k: v for k, v in p.items() if k != "embedding"}) for l, p in engine]
        self.assertFalse(self._vrun(no_vec)["values_agree"])  # a missing vector is a difference
        listdiff = [(l, dict(p, tags=["b", "a"]) if p.get("record_id") == "ENC-TSK-A01" else p) for l, p in engine]
        self.assertFalse(self._vrun(listdiff)["values_agree"])  # a list is compared in order
        booldiff = [(l, dict(p, n=True) if p.get("record_id") == "ENC-TSK-A01" else p) for l, p in engine]
        self.assertFalse(self._vrun(booldiff)["values_agree"])  # True is not 1

    def test_vectors_compare_at_float32_exactly_between_float32_and_by_rounding_against_doubles(self):
        import struct
        f32 = lambda x: struct.unpack("<f", struct.pack("<f", x))[0]
        d = [0.1 * i + 0.0000001234 for i in range(1, 300)]
        a, b = ops.property_digest({"embedding": d}), ops.property_digest({"embedding": [f32(x) for x in d]})
        self.assertEqual(a, b)                                    # double against its float32 rounding: equal at float32 precision
        self.assertEqual(ops.property_digest({"embedding": [f32(x) for x in d]}), b)  # float32 against float32: exact
        self.assertNotEqual(a, ops.property_digest({"embedding": d[:-1] + [d[-1] + 0.01]}))  # a real difference shows
        self.assertNotEqual(a, ops.property_digest({"embedding": d[:-1]}))                    # and so does the dimension
        ev = self._vrun(self.VNODES)
        self.assertEqual(ev["values"]["vector_precision"], "float32")
        self.assertIn("float32", ev["values"]["vectors"])

    def test_a_relationship_property_difference_is_found_by_type(self):
        rp = {("RELATED_TO", 0, 1): {"weight": 0.7, "source_id": "x"}}
        self.assertTrue(self._vrun(self.VNODES, rel_props=rp, export_rel_props=rp)["values_agree"])
        ev = self._vrun(self.VNODES, rel_props={("RELATED_TO", 0, 1): {"weight": 0.9, "source_id": "x"}}, export_rel_props=rp)
        self.assertTrue(ev["relationships_agree"])
        self.assertFalse(ev["values_agree"])
        self.assertEqual((ev["values"]["per_type"]["RELATED_TO"]["missing"], ev["values"]["per_type"]["RELATED_TO"]["extra"]), (1, 1))

    def test_an_engine_that_cannot_give_properties_is_red_and_says_so(self):
        ev = self._vrun(self.VNODES, no_properties=True)
        self.assertFalse(ev["passed"])
        self.assertFalse(ev["values"]["compared"])
        self.assertIn("properties", ev["values"]["could_not_compare_values"])
        self.assertTrue(ev["nodes_agree"] and ev["relationships_agree"])  # keys still compared

    def test_canonical_value_unit(self):
        c = ops.canonical_value
        self.assertEqual((c(1), c(1.0), c(True), c(0.1 + 0.2)), (1, 1, True, 0.3))
        self.assertIsNot(c(True), c(1))
        self.assertEqual(ops.property_digest({"a": None, "b": 1}), ops.property_digest({"b": 1.0}))
        self.assertNotEqual(ops.property_digest({"b": "1"}), ops.property_digest({"b": 1}))

    def test_the_cli_accepts_only_gamma(self):
        with self.assertRaises(SystemExit):
            ops.main(["compare-graphs", "--plane", "prod", "--graph", "g"])


class RepairFromExportTests(unittest.TestCase):
    """ENC-TSK-T85-0R: the last verified export is the truth; only what is missing or different is written, never a delete; what changed
    after the START of the export is reported, not repaired."""

    START = "20261224T032049Z"  # the fixture export's run_ts is whatever the writer stamps; tests read it back below

    def _export_with(self, nodes, rels):
        rows = [_nrow(f"4:abc:{i}", labels, props) for i, (labels, props) in enumerate(nodes)]
        rr = [_rrow(f"5:abc:{n}", t, f"4:abc:{a}", f"4:abc:{b}", p, nodes[a][0], nodes[b][0]) for n, (t, a, b, p) in enumerate(rels)]
        return _export(node_rows=rows, rel_rows=rr)

    class _Engine:
        """FalkorDB stand-in: holds nodes and relationships, answers the paged reads and APPLIES the repair statements."""
        graph = "g"

        def __init__(self, nodes, rels):
            self.nodes = [(list(l), dict(p)) for l, p in nodes]
            self.rels = [(t, a, b, dict(p)) for t, a, b, p in rels]  # a, b: node index
            self.writes = []
            self.before_write = None

        def query(self, cypher, params=None, graph=None):
            if cypher.startswith("MATCH (n) RETURN labels(n)"):
                rows = [{"l": l, "r": p.get("record_id"), "p": p.get("project_id"), "pr": dict(p)} for l, p in self.nodes]
                return rows[params["skip"]:params["skip"] + params["n"]]
            if cypher.startswith("MATCH (a)-[r]->(b)"):
                rows = [{"t": t, "al": self.nodes[a][0], "ar": self.nodes[a][1].get("record_id"), "ap": self.nodes[a][1].get("project_id"),
                         "bl": self.nodes[b][0], "br": self.nodes[b][1].get("record_id"), "bp": self.nodes[b][1].get("project_id"),
                         "pr": dict(p)} for t, a, b, p in self.rels]
                return rows[params["skip"]:params["skip"] + params["n"]]
            if cypher.startswith("UNWIND $rows AS r MERGE (n:") and "ON CREATE SET" in cypher:   # ENC-TSK-T85-0Y: created only, an existing node is matched and untouched
                self.writes.append(cypher)
                if self.before_write:
                    self.before_write(self)
                    self.before_write = None
                done = 0
                for r in params["rows"]:
                    if any(p.get("record_id") == r["k"] or p.get("project_id") == r["k"] for _l, p in self.nodes):
                        continue
                    labels = cypher.split("MERGE (n:", 1)[1].split(" {", 1)[0].replace("`", "").split(":")
                    kp = cypher.split(" {", 1)[1].split(":", 1)[0].replace("`", "")
                    self.nodes.append((labels, dict(r["props"], **{kp: r["k"]})))
                    done += 1
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r MATCH (n:"):   # ENC-TSK-T85-0Y: the node update, held back when a differing property no longer holds the planned value
                self.writes.append(cypher)
                if self.before_write:
                    self.before_write(self)
                    self.before_write = None
                import re as _re
                names = _re.findall(r"n\.`?(\w+)`? = r\.fk\.`?\1`?", cypher)
                done = 0
                for r in params["rows"]:
                    for l, p in self.nodes:
                        if p.get("record_id") == r["k"] or p.get("project_id") == r["k"]:
                            if all(p.get(k) == r["fk"].get(k) for k in names):
                                for k, v in r["ex"].items():          # ENC-ISS-A23: only the differing properties are set; null removes
                                    if v is None:
                                        p.pop(k, None)
                                    else:
                                        p[k] = v
                                done += 1
                            break
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r MERGE (n:"):
                self.writes.append(cypher)
                if self.before_write:
                    self.before_write(self)
                    self.before_write = None
                done = 0
                for r in params["rows"]:
                    for l, p in self.nodes:
                        if p.get("record_id") == r["k"] or p.get("project_id") == r["k"]:
                            if p.get("updated_at") is not None and str(p["updated_at"])[:19] >= params["start"]:
                                break  # the condition in the statement holds this row back
                            p.clear(); p.update(r["props"]); done += 1
                            break
                    else:
                        labels = cypher.split("MERGE (n:", 1)[1].split(" {", 1)[0].replace("`", "").split(":")
                        self.nodes.append((labels, dict(r["props"], **({"record_id": r["k"]} if "record_id" in cypher else {}))))
                        done += 1
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r OPTIONAL MATCH (a:"):   # ENC-TSK-T85-0Y: the read-only diagnosis of planned relationships
                out = []
                for r in params["rows"]:
                    xs = [p for l, p in self.nodes if p.get("record_id") == r["s"] or p.get("project_id") == r["s"]]
                    ys = [p for l, p in self.nodes if p.get("record_id") == r["e"] or p.get("project_id") == r["e"]]
                    ok = lambda p: p.get("updated_at") is None or str(p["updated_at"])[:19] < params["start"]
                    out.append({"i": r["i"], "na": len(xs), "nb": len(ys), "ta": [p.get("updated_at") for p in xs], "tb": [p.get("updated_at") for p in ys],
                                "oka": [ok(p) for p in xs], "okb": [ok(p) for p in ys]})
                return out
            if cypher.startswith("UNWIND $rows AS r MATCH (a:") and "SET x += r.props" in cypher:
                self.writes.append(cypher)
                t = cypher.split("-[x:", 1)[1].split("]", 1)[0].replace("`", "")
                done = 0
                for r in params["rows"]:
                    ia = next(i for i, (l, p) in enumerate(self.nodes) if p.get("record_id") == r["s"])
                    ib = next(i for i, (l, p) in enumerate(self.nodes) if p.get("record_id") == r["e"])
                    if any(self.nodes[i][1].get("updated_at") is not None and str(self.nodes[i][1]["updated_at"])[:19] >= params["start"]
                           for i in (ia, ib)):
                        continue
                    for q in self.rels:
                        if q[0] == t and q[1] == ia and q[2] == ib:
                            q[3].update(r["props"])
                            done += 1
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r MATCH (a:"):
                self.writes.append(cypher)
                done = 0
                for r in params["rows"]:
                    ia = next((i for i, (l, p) in enumerate(self.nodes) if p.get("record_id") == r["s"]), None)
                    ib = next((i for i, (l, p) in enumerate(self.nodes) if p.get("record_id") == r["e"]), None)
                    if ia is None or ib is None:
                        continue   # an end that is not there: the MATCH finds nothing, the row is not written
                    if any(self.nodes[i][1].get("updated_at") is not None and str(self.nodes[i][1]["updated_at"])[:19] >= params["start"]
                           for i in (ia, ib)):
                        continue
                    if "MERGE (a)-[x:" in cypher:
                        t = cypher.split("MERGE (a)-[x:", 1)[1].split("]", 1)[0].replace("`", "")
                        if not any(q[0] == t and q[1] == ia and q[2] == ib for q in self.rels):
                            self.rels.append((t, ia, ib, dict(r["props"])))
                        done += 1
                        continue
                    t = cypher.split("CREATE (a)-[x:", 1)[1].split("]", 1)[0].replace("`", "")
                    self.rels.append((t, ia, ib, dict(r["props"])))
                    done += 1
                return [{"w": done}]
            raise AssertionError(cypher)

    OLD, NEW = "2026-12-24T01:00:00Z", "2026-12-24T09:00:00Z"
    NODES = [(["Task"], {"record_id": "ENC-TSK-A01", "title": "one", "updated_at": OLD}),
             (["Task"], {"record_id": "ENC-TSK-A02", "title": "two", "updated_at": OLD}),
             (["Issue"], {"record_id": "ENC-ISS-A01", "title": "iss", "updated_at": OLD})]
    RELS = [("RELATED_TO", 0, 1, {"w": 1}), ("RELATED_TO", 1, 2, {"w": 2})]

    def _s3(self, nodes=None, rels=None):
        s3 = self._export_with(nodes or self.NODES, rels or self.RELS)
        return s3

    def _start(self, s3):
        return ops._export_start(json.loads(s3.files["neo4j-backups/gamma/latest.json"]))

    def _times(self, s3):
        """An old and a new time relative to THIS export's start (the writer stamps it from the clock)."""
        import datetime as dt
        st = self._start(s3)
        return (st - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"), (st + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _build(self, mutate_engine=None, mutate_export=None):
        probe = self._s3()
        old, new = self._times(probe)
        nodes = [(l, dict(p, updated_at=old)) for l, p in self.NODES]
        rels = [(t, a, b, dict(p)) for t, a, b, p in self.RELS]
        ex_nodes, ex_rels = [(l, dict(p)) for l, p in nodes], list(rels)
        if mutate_export:
            mutate_export(ex_nodes, ex_rels, old, new)
        eng = self._Engine(nodes, rels)
        if mutate_engine:
            mutate_engine(eng, old, new)
        return eng, self._export_with(ex_nodes, ex_rels)

    def _run(self, eng, s3, apply=False, switch_time=None, updates_digest=None, exclude_ids=None, log_checked="2099-01-01T00:00:00Z"):
        if apply and switch_time is None:  # a writing run needs the switch time; by default one hour before the export started
            import datetime as dt
            switch_time = (self._start(s3) - dt.timedelta(hours=1)).strftime("%Y%m%dT%H%M%SZ")
        return ops.repair_from_export(eng, s3, "b", "neo4j-backups/gamma/", "r", apply=apply, switch_time=switch_time,
                                      updates_digest=updates_digest, exclude_ids=exclude_ids, sync_log_checked_through=log_checked)

    def test_a_writing_run_needs_the_switch_time_and_refuses_an_export_that_started_before_it(self):
        import datetime as dt
        eng, s3 = self._build()
        start = self._start(s3)
        with self.assertRaises(ops.EmptyRefused) as e:
            ops.repair_from_export(eng, s3, "b", "neo4j-backups/gamma/", "r", apply=True)               # no switch time at all
        self.assertIn("switch time", str(e.exception))
        before = (start + dt.timedelta(minutes=1)).strftime("%Y%m%dT%H%M%SZ")                            # the switch came AFTER the export started
        with self.assertRaises(ops.EmptyRefused) as e2:
            ops.repair_from_export(eng, s3, "b", "neo4j-backups/gamma/", "r", apply=True, switch_time=before)
        self.assertIn("before dual-write was switched on", str(e2.exception))
        self.assertEqual(eng.writes if hasattr(eng, "writes") else [], [])                               # nothing was written
        ok = ops.repair_from_export(eng, s3, "b", "neo4j-backups/gamma/", "r", apply=True,
                                    switch_time=(start - dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertTrue(ok["export_starts_after_switch"])
        dry = ops.repair_from_export(eng, s3, "b", "neo4j-backups/gamma/", "r", switch_time=before)       # a dry run only says so
        self.assertFalse(dry["export_starts_after_switch"])
        self.assertEqual(dry["switch_time"], (start + dt.timedelta(minutes=1)).isoformat())
        with self.assertRaises(ops.EmptyRefused):
            ops.parse_switch_time("yesterday")

    def test_an_identical_graph_has_nothing_to_write(self):
        eng, s3 = self._build()
        ev = self._run(eng, s3)
        self.assertEqual(ev["would_write"], {"nodes": 0, "relationships": 0})
        self.assertEqual(ev["totals"]["nodes"], {"same": 3})
        self.assertEqual(ev["deletes"], 0)

    def test_a_missing_and_a_different_node_and_a_missing_relationship_are_found_and_a_dry_run_writes_nothing(self):
        def drift(eng, old, new):
            eng.nodes[1][1]["title"] = "LOST WRITE"       # different, old
            eng.nodes.pop(0)                                # missing node 0 ... shifts indices: rebuild rels below
            eng.rels = [("RELATED_TO", 0, 1, {"w": 2})]    # (node1 -> node2) after the pop; the (0 -> 1) edge is missing
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3)
        self.assertEqual((ev["totals"]["nodes"].get("missing"), ev["totals"]["nodes"].get("different")), (1, 1))
        self.assertEqual(ev["would_write"]["nodes"], 2)
        self.assertEqual(ev["would_write"]["relationships"], 1)
        self.assertEqual(eng.writes, [])
        self.assertIsNone(ev["passed"])

    def test_a_bare_placeholder_is_completed_from_the_export_and_counted_apart(self):
        """An edge write for a node dual-write never saw makes a bare placeholder (graph_sync _merge_placeholder: is_placeholder true, no
        updated_at). The repair used to skip it as 'no time property' for ever; now it completes it from the export."""
        def drift(eng, old, new):
            eng.nodes[1] = (eng.nodes[1][0], {"record_id": eng.nodes[1][1]["record_id"], "is_placeholder": True,
                                              "project_id": "enceladus", "placeholder_created_at": new})
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3)
        self.assertEqual(ev["totals"]["nodes"].get("placeholder_completed"), 1)
        self.assertNotIn("no_time_property_not_repaired", ev["totals"]["nodes"])
        self.assertEqual(ev["would_write"]["nodes"], 1)
        done = self._run(eng, s3, apply=True)
        self.assertTrue(done["passed"])
        self.assertEqual(done["written"]["nodes"], 1)
        self.assertEqual(done["after"]["would_write"], {"nodes": 0, "relationships": 0})
        self.assertNotIn("is_placeholder", [k for k, v in eng.nodes[1][1].items() if v is True])

    def test_a_node_without_updated_at_that_is_not_a_placeholder_is_planned_but_never_written_without_the_digest(self):
        def drift(eng, old, new):
            eng.nodes[1][1].pop("updated_at", None)
            eng.nodes[1][1]["title"] = "other"
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3)
        self.assertEqual(ev["totals"]["nodes"].get("different_without_time"), 1)
        self.assertNotIn("no_time_property_not_repaired", ev["totals"]["nodes"])
        self.assertNotIn("placeholder_completed", ev["totals"]["nodes"])
        self.assertEqual(ev["would_write"]["nodes"], 0)                                  # the time-bearing path writes nothing for it
        self.assertEqual(ev["node_property_updates"]["would_write"], 1)
        done = self._run(eng, s3, apply=True)                                          # no digest: planned, not written
        self.assertEqual(done["node_property_updates"]["not_confirmed"], 1)
        self.assertEqual(done["node_property_updates"]["written"], 0)
        self.assertEqual(eng.nodes[1][1]["title"], "other")
        self.assertFalse(done["passed"])

    def test_a_changed_property_of_a_single_existing_edge_is_set_from_the_export_but_flow_weight_is_not_touched(self):
        def drift(eng, old, new):
            eng.rels = [(t, a, b, dict(p)) for t, a, b, p in eng.rels]
            t, a, b, p = eng.rels[0]
            eng.rels[0] = (t, a, b, dict(p, weight=0.1, flow_weight=0.9))   # stale weight in the engine, a different flow_weight too
        def export(ex_nodes, ex_rels, old, new):
            t, a, b, p = ex_rels[0]
            ex_rels[0] = (t, a, b, dict(p, weight=0.8, flow_weight=0.2))
        eng, s3 = self._build(drift, export)
        dry = self._run(eng, s3)
        self.assertEqual(dry["relationship_property_updates"]["would_write"], 1)
        self.assertEqual(dry["relationship_property_updates"]["planned_total"], 1)
        item = dry["relationship_property_updates"]["planned"][0]
        self.assertEqual(item["differing_properties"], ["weight"])                  # flow_weight is not among them
        self.assertEqual((item["type"], len(item["start"]), len(item["end"])), ("RELATED_TO", 2, 2))
        self.assertEqual(dry["would_write"]["relationships"], 0)             # nothing is created
        self.assertEqual(len(dry["relationship_property_updates"]["digest"]), 64)
        self.assertTrue(dry["relationship_property_updates"]["digest_usable"])
        done = self._run(eng, s3, apply=True, updates_digest=dry["relationship_property_updates"]["digest"])
        self.assertEqual(done["relationship_property_updates"]["written"], 1)
        self.assertTrue(done["relationship_property_updates"]["confirmed"])
        self.assertTrue(done["passed"])
        self.assertEqual(eng.rels[0][3]["weight"], 0.8)                      # the export's value is set
        self.assertEqual(eng.rels[0][3]["flow_weight"], 0.9)                 # the left-out property is not sent
        self.assertEqual(done["after"]["relationship_property_updates"], 0)

    def _drifted_single_edge(self):
        def drift(eng, old, new):
            t, a, b, p = eng.rels[0]
            eng.rels[0] = (t, a, b, dict(p, weight=0.1))
        def export(ex_nodes, ex_rels, old, new):
            t, a, b, p = ex_rels[0]
            ex_rels[0] = (t, a, b, dict(p, weight=0.8))
        return self._build(drift, export)

    def test_without_a_digest_a_writing_run_writes_no_property_update_and_is_not_green(self):
        eng, s3 = self._drifted_single_edge()
        done = self._run(eng, s3, apply=True)
        up = done["relationship_property_updates"]
        self.assertEqual((up["written"], up["not_confirmed"], up["confirmed"]), (0, 1, False))
        self.assertEqual(eng.rels[0][3]["weight"], 0.1)                 # untouched
        self.assertFalse(done["passed"])                                 # planned updates are left

    def test_a_wrong_digest_refuses_before_any_write_of_any_kind(self):
        def drift(eng, old, new):
            eng.nodes[1][1]["title"] = "LOST WRITE"                      # a node repair is also planned
            t, a, b, p = eng.rels[0]
            eng.rels[0] = (t, a, b, dict(p, weight=0.1))
        def export(ex_nodes, ex_rels, old, new):
            t, a, b, p = ex_rels[0]
            ex_rels[0] = (t, a, b, dict(p, weight=0.8))
        eng, s3 = self._build(drift, export)
        before_nodes, before_rels = repr(eng.nodes), repr(eng.rels)
        with self.assertRaises(ops.EmptyRefused) as e:
            self._run(eng, s3, apply=True, updates_digest="0" * 64)
        self.assertIn("not the ones the dry run's digest stands for", str(e.exception))
        self.assertEqual((repr(eng.nodes), repr(eng.rels)), (before_nodes, before_rels))   # nothing at all was written

    def test_a_changed_engine_value_gives_a_new_digest_and_the_old_digest_refuses_with_nothing_written(self):
        eng, s3 = self._drifted_single_edge()
        dry = self._run(eng, s3)["relationship_property_updates"]
        self.assertEqual(dry["planned"][0]["values"], {"weight": {"export": 0.8, "falkordb": 0.1}})   # numbers: both sides shown
        t, a, b, p = eng.rels[0]
        eng.rels[0] = (t, a, b, dict(p, weight=0.2))                    # dual-write changed the edge AFTER the dry run
        again = self._run(eng, s3)["relationship_property_updates"]
        self.assertNotEqual(again["digest"], dry["digest"])
        before = repr(eng.rels)
        with self.assertRaises(ops.EmptyRefused):
            self._run(eng, s3, apply=True, updates_digest=dry["digest"])
        self.assertEqual(repr(eng.rels), before)
        self.assertNotEqual(ops.rel_updates_digest([{"rk": ("T", "A", "1", "B", "2"), "props": {"weight": 1.0}}]), ops.rel_updates_digest([]))

    def test_text_values_are_listed_by_name_only(self):
        def drift(eng, old, new):
            t, a, b, p = eng.rels[0]
            eng.rels[0] = (t, a, b, dict(p, reason="old"))
        def export(ex_nodes, ex_rels, old, new):
            t, a, b, p = ex_rels[0]
            ex_rels[0] = (t, a, b, dict(p, reason="new"))
        eng, s3 = self._build(drift, export)
        item = self._run(eng, s3)["relationship_property_updates"]["planned"][0]
        self.assertEqual(item["differing_properties"], ["reason"])
        self.assertEqual(item["values"], {})

    def test_above_the_listed_maximum_a_digest_is_refused_and_writes_nothing(self):
        eng, s3 = self._drifted_single_edge()
        dry = self._run(eng, s3)
        digest = dry["relationship_property_updates"]["digest"]
        old = ops.REL_UPDATE_LIST_MAX
        ops.REL_UPDATE_LIST_MAX = 0
        try:
            self.assertFalse(self._run(eng, s3)["relationship_property_updates"]["digest_usable"])
            with self.assertRaises(ops.EmptyRefused) as e:
                self._run(eng, s3, apply=True, updates_digest=digest)
        finally:
            ops.REL_UPDATE_LIST_MAX = old
        self.assertIn("nobody can have checked the whole list", str(e.exception))
        self.assertEqual(eng.rels[0][3]["weight"], 0.1)

    def test_known_open_differences_are_named_beside_the_result(self):
        def drift(eng, old, new):
            t, a, b, p = eng.rels[0]
            eng.rels[0] = (t, a, b, dict(p, weight=0.1, stray="x"))
        def export(ex_nodes, ex_rels, old, new):
            t, a, b, p = ex_rels[0]
            ex_rels[0] = (t, a, b, dict(p, weight=0.8))
        eng, s3 = self._build(drift, export)
        self.assertEqual(self._run(eng, s3)["known_open_differences"], {"edges_with_a_property_only_in_falkordb": 1})
        self.assertEqual(self._run(eng, s3, apply=True)["known_open_differences"], {"edges_with_a_property_only_in_falkordb": 1})

    def test_a_property_only_on_the_engine_is_counted_apart_with_its_name_and_no_write_is_planned(self):
        def drift(eng, old, new):
            t, a, b, p = eng.rels[0]
            eng.rels[0] = (t, a, b, dict(p, weight=0.1, stray="x"))                 # the engine holds a property the export does not have
        def export(ex_nodes, ex_rels, old, new):
            t, a, b, p = ex_rels[0]
            ex_rels[0] = (t, a, b, dict(p, weight=0.8))
        eng, s3 = self._build(drift, export)
        ev = self._run(eng, s3)
        self.assertEqual(ev["relationship_property_updates"]["would_write"], 0)
        only = ev["relationship_property_updates"]["property_only_in_falkordb_not_planned"]
        self.assertEqual(only["total"], 1)
        self.assertEqual(only["listed"][0]["properties"], ["stray"])
        self.assertEqual(ev["totals"]["relationships"].get("property_only_in_falkordb_not_planned"), 1)
        self.assertEqual(self._run(eng, s3, apply=True)["relationship_property_updates"]["written"], 0)

    def test_apply_repairs_exactly_those_and_a_second_run_finds_nothing(self):
        def drift(eng, old, new):
            eng.nodes[1][1]["title"] = "LOST WRITE"
            eng.nodes.pop(0)
            eng.rels = [("RELATED_TO", 0, 1, {"w": 2})]
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3, apply=True)
        self.assertEqual({k: ev["written"][k] for k in ("nodes", "relationships", "single_edges_matched_or_created")}, {"nodes": 2, "relationships": 0, "single_edges_matched_or_created": 1})
        self.assertTrue(ev["passed"])
        self.assertEqual(ev["after"]["would_write"], {"nodes": 0, "relationships": 0})
        again = self._run(eng, s3, apply=True)
        self.assertEqual({k: again["written"][k] for k in ("nodes", "relationships", "single_edges_matched_or_created")}, {"nodes": 0, "relationships": 0, "single_edges_matched_or_created": 0})
        self.assertTrue(all("DELETE" not in w.upper() for w in eng.writes))

    def test_a_node_changed_after_the_export_start_is_reported_and_not_repaired(self):
        def drift(eng, old, new):
            eng.nodes[0][1].update(title="NEWER FROM DUAL WRITE", updated_at=new)
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3, apply=True)
        self.assertEqual(ev["totals"]["nodes"].get("changed_since_export"), 1)
        self.assertEqual({k: ev["written"][k] for k in ("nodes", "relationships", "single_edges_matched_or_created")}, {"nodes": 0, "relationships": 0, "single_edges_matched_or_created": 0})
        self.assertEqual(eng.nodes[0][1]["title"], "NEWER FROM DUAL WRITE")  # never overwritten with the older export

    def test_a_relationship_next_to_a_changed_node_is_changed_since_export_not_missing(self):
        def drift(eng, old, new):
            eng.nodes[1][1].update(updated_at=new, title="newer")
            eng.rels = [r for r in eng.rels if r[1] != 0]  # the (0 -> 1) edge is gone, and node 1 changed after the start
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3)
        self.assertEqual(ev["would_write"]["relationships"], 0)
        self.assertGreaterEqual(ev["totals"]["relationships"].get("changed_since_export", 0), 1)

    def test_a_node_that_becomes_newer_between_the_read_and_the_write_keeps_its_new_values(self):
        def drift(eng, old, new):
            eng.nodes[1][1]["title"] = "LOST WRITE"  # different and old at read time
            eng.new_time = new
        eng, s3 = self._build(drift)
        def dual_write_arrives(e):  # after the plan was read, before the write: dual-write brings a newer version
            e.nodes[1][1].update(title="NEWER VERSION FROM DUAL WRITE", updated_at=e.new_time)
        eng.before_write = dual_write_arrives
        ev = self._run(eng, s3, apply=True)
        self.assertEqual(eng.nodes[1][1]["title"], "NEWER VERSION FROM DUAL WRITE")
        self.assertEqual(ev["changed_while_repairing"]["nodes"], 1)
        self.assertEqual(ev["written"]["nodes"], 0)
        self.assertIn("substring(n.updated_at, 0, 19) < $start", eng.writes[0])  # the condition is in the statement

    def test_a_relationship_whose_end_node_became_newer_before_the_write_is_held_back(self):
        def drift(eng, old, new):
            eng.rels = [r for r in eng.rels if not (r[1] == 0 and r[2] == 1)]  # the (0 -> 1) edge is missing at read time
            eng.new_time = new
        eng, s3 = self._build(drift)
        eng.before_write = lambda e: None  # no node write happens (nothing different); set the clock on the relationship statement:
        orig = eng.query
        def query(cypher, params=None, graph=None):
            if cypher.startswith("UNWIND $rows AS r MATCH (a:"):
                eng.nodes[1][1].update(updated_at=eng.new_time)  # an end node got a newer version after the read
            return orig(cypher, params, graph)
        eng.query = query
        ev = self._run(eng, s3, apply=True)
        self.assertEqual(ev["changed_while_repairing"]["relationships"], 1)
        self.assertEqual(ev["written"]["relationships"], 0)
        self.assertIn("a.updated_at IS NULL OR substring(a.updated_at, 0, 19) < $start", eng.writes[0])

    def test_a_single_missing_edge_is_created_only_if_there_is_still_none_at_the_write(self):
        def drift(eng, old, new):
            eng.rels = [r for r in eng.rels if not (r[1] == 0 and r[2] == 1)]  # no (0 -> 1) edge at the read
        eng, s3 = self._build(drift)
        orig = eng.query
        def query(cypher, params=None, graph=None):
            if cypher.startswith("UNWIND $rows AS r MATCH (a:"):
                eng.rels.append(("RELATED_TO", 0, 1, {"w": 1}))  # dual-write created it between the read and the write
            return orig(cypher, params, graph)
        eng.query = query
        ev = self._run(eng, s3, apply=True)
        self.assertEqual(len([r for r in eng.rels if r[0] == "RELATED_TO" and r[1] == 0 and r[2] == 1]), 1)  # not twice
        self.assertIn("MERGE (a)-[x:`RELATED_TO`]->(b) ON CREATE SET x = r.props", eng.writes[0])

    def test_pairs_with_several_edges_of_a_type_stay_on_create(self):
        def exp(nodes, rels, old, new):
            rels.append(("RELATED_TO", 0, 1, {"w": 5}))  # two RELATED_TO edges 0 -> 1 in the export
        def drift(eng, old, new):
            eng.rels = [r for r in eng.rels if not (r[1] == 0 and r[2] == 1)]
        eng, s3 = self._build(drift, exp)
        self._run(eng, s3, apply=True)
        self.assertTrue(eng.writes and "CREATE (a)-[x:`RELATED_TO`]->(b) SET x = r.props" in eng.writes[0])
        self.assertEqual(len([r for r in eng.rels if r[1] == 0 and r[2] == 1]), 2)

    def test_the_help_text_carries_the_dry_run_rule(self):
        import io as _io
        import contextlib as _cl
        buf = _io.StringIO()
        with _cl.redirect_stdout(buf), self.assertRaises(SystemExit):
            ops.main(["repair-from-export", "--help"])
        self.assertIn("dry run directly before it", buf.getvalue().replace("\n", " ").replace("  ", " "))

    def test_a_node_in_the_graph_but_not_in_the_export_is_counted_never_deleted(self):
        def drift(eng, old, new):
            eng.nodes.append((["Task"], {"record_id": "ENC-TSK-ZZZ", "updated_at": old}))
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3, apply=True)
        self.assertEqual(ev["totals"]["nodes"].get("extra_counted_not_deleted"), 1)
        self.assertTrue(any(p.get("record_id") == "ENC-TSK-ZZZ" for _l, p in eng.nodes))
        self.assertEqual(ev["deletes"], 0)

    def test_a_node_without_a_time_property_that_differs_is_written_only_with_the_confirmed_digest(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "wrong"}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "right"}))
        eng, s3 = self._build(drift, exp)
        dry = self._run(eng, s3)
        self.assertEqual(dry["totals"]["nodes"].get("different_without_time"), 1)
        item = dry["node_property_updates"]["planned"][0]
        self.assertEqual((item["id"], item["differing_properties"], item["values"]),
                         ("Project:p1", ["name"], {"name": {"export": "right", "falkordb": "wrong"}}))   # id, names and the present value, in the evidence
        self.assertEqual(len(dry["node_property_updates"]["digest"]), 64)
        self.assertEqual(dry["ids"]["different"]["listed"], ["Project:p1"])
        self.assertEqual(dry["ids"]["no_time"]["listed"], ["Project:p1"])
        none = self._run(eng, s3, apply=True)                                            # no digest: nothing written
        self.assertEqual((none["written"]["nodes"], none["node_property_updates"]["written"]), (0, 0))
        with self.assertRaises(ops.EmptyRefused):                                        # a digest of another plan is refused before any write
            self._run(eng, s3, apply=True, updates_digest="0" * 64)
        self.assertEqual(eng.nodes[-1][1]["name"], "wrong")
        done = self._run(eng, s3, apply=True, updates_digest=dry["node_property_updates"]["digest"])
        self.assertEqual(done["node_property_updates"]["written"], 1)
        self.assertEqual(eng.nodes[-1][1]["name"], "right")
        self.assertTrue(done["passed"])

    def test_ISS_A23_a_node_without_a_time_property_that_differs_is_held_unless_the_sync_log_was_read(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "newer live value"}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "older export value"}))
        eng, s3 = self._build(drift, exp)
        held = self._run(eng, s3, log_checked=None)                          # the log was not read: nothing is planned
        self.assertEqual(held["totals"]["nodes"].get("different_without_time"), None)
        self.assertEqual(held["totals"]["nodes"].get("different_without_time_held"), 1)
        self.assertEqual(held["would_write_without_time"]["node_updates"], 0)
        self.assertEqual(held["ids"]["no_time"]["listed"], ["Project:p1"])
        done = self._run(eng, s3, apply=True, log_checked=None, updates_digest="0" * 64) if False else self._run(eng, s3, apply=True, log_checked=None)
        self.assertEqual(eng.nodes[-1][1]["name"], "newer live value")       # never overwritten
        read = self._run(eng, s3)                                            # the log was read and shows no live write: planned
        self.assertEqual(read["would_write_without_time"]["node_updates"], 1)

    def test_ISS_A23_a_run_with_held_nodes_does_not_pass_and_prints_the_count(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "newer live value"}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "older export value"}))
        eng, s3 = self._build(drift, exp)
        dry = self._run(eng, s3, log_checked=None)
        self.assertEqual(dry["held_nodes"], 1)                               # printed beside the would-write counts
        done = self._run(eng, s3, apply=True, log_checked=None)
        self.assertEqual(done["after"]["held_nodes"], 1)
        self.assertFalse(done["passed"])                                     # the two graphs still differ there

    def test_ISS_A23_a_log_time_before_the_export_start_is_refused(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "x"}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "y"}))
        eng, s3 = self._build(drift, exp)
        with self.assertRaises(ops.EmptyRefused):
            self._run(eng, s3, log_checked="2000-01-01T00:00:00Z")
        with self.assertRaises(ops.EmptyRefused):
            self._run(eng, s3, log_checked="not a time")

    def test_ISS_A23_a_placeholder_in_falkordb_is_planned_without_the_log_and_a_real_node_stays_held(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "is_placeholder": True}))          # an edge write made it
            eng.nodes.append((["Project"], {"project_id": "p2", "name": "newer live value"}))       # a real node
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "real", "is_placeholder": False}))
            nodes.append((["Project"], {"project_id": "p2", "name": "older export value"}))
        eng, s3 = self._build(drift, exp)
        dry = self._run(eng, s3, log_checked=None)
        planned = [u["id"] for u in dry["node_property_updates"]["planned"]]
        self.assertEqual(planned, ["Project:p1"])                                  # the placeholder, without sync_log_checked_through
        self.assertEqual(dry["held_nodes"], 1)                                     # the real node stays held
        self.assertEqual(dry["ids"]["held_no_time"]["listed"], ["Project:p2"])
        done = self._run(eng, s3, apply=True, log_checked=None, updates_digest=dry["node_property_updates"]["digest"])
        names = {p["project_id"]: p for _l, p in eng.nodes if "project_id" in p}
        self.assertEqual(names["p1"].get("name"), "real")                          # repaired
        self.assertEqual(names["p2"].get("name"), "newer live value")              # never overwritten
        self.assertFalse(done["passed"])                                           # p2 is still held

    def test_ISS_A23_only_the_differing_properties_are_set(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "wrong", "usage_count": 4}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "right", "usage_count": 2}))
        eng, s3 = self._build(drift, exp)
        digest = self._run(eng, s3)["node_property_updates"]["digest"]
        eng.before_write = lambda e: None
        self._run(eng, s3, apply=True, updates_digest=digest)
        self.assertEqual(eng.nodes[-1][1], {"project_id": "p1", "name": "right", "usage_count": 2})
        # the statement names the differing properties and does not replace the node
        q = ops.repair_node_update_cypher("`Project`", "project_id", ["name"])
        self.assertNotIn("SET n = ", q)
        self.assertIn("SET n.`name` = r.ex.`name`", q.replace("n.name", "n.`name`").replace("r.ex.name", "r.ex.`name`"))
        self.assertNotIn("usage_count", q)
        with self.assertRaises(ValueError):
            ops.repair_node_update_cypher("`Project`", "project_id", [])

    def test_a_node_without_a_time_property_that_changed_between_plan_and_write_keeps_its_values(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "wrong"}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "right"}))
        eng, s3 = self._build(drift, exp)
        digest = self._run(eng, s3)["node_property_updates"]["digest"]
        # the plan inside the writing run reads the graph as it is; dual-write then changes the node before the write statement
        eng.before_write = lambda e: e.nodes[-1][1].update(name="dual-write was here")
        done = self._run(eng, s3, apply=True, updates_digest=digest)
        self.assertEqual((done["node_property_updates"]["written"], done["node_property_updates"]["held_back"]), (0, 1))
        self.assertEqual(eng.nodes[-1][1]["name"], "dual-write was here")

    def test_a_missing_node_without_a_time_property_is_created_and_an_existing_one_is_never_changed(self):
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p2", "name": "from export"}))
        eng, s3 = self._build(None, exp)
        dry = self._run(eng, s3)
        self.assertEqual(dry["totals"]["nodes"].get("missing_without_time"), 1)
        self.assertEqual(dry["would_write_without_time"], {"nodes_created": 1, "node_updates": 0})
        self.assertEqual(dry["ids"]["missing"]["listed"], ["Project:p2"])
        done = self._run(eng, s3, apply=True)
        self.assertEqual(done["written"]["nodes_created_without_time"], 1)
        self.assertEqual(eng.nodes[-1][1], {"project_id": "p2", "name": "from export"})
        self.assertTrue(done["passed"])
        self.assertIn("ON CREATE SET", [w for w in eng.writes if "ON CREATE SET" in w][0])
        self.assertNotIn("SET n = r.props, n.repair_created_flag = true WITH n WHERE n.updated_at", " ".join(eng.writes))   # no time-condition path

    def test_a_node_dual_write_created_between_plan_and_write_keeps_its_values(self):
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p2", "name": "from export"}))
        eng, s3 = self._build(None, exp)
        eng.before_write = lambda e: e.nodes.append((["Project"], {"project_id": "p2", "name": "dual-write made me"}))
        done = self._run(eng, s3, apply=True)
        self.assertEqual((done["written"]["nodes_created_without_time"], done["written"]["nodes_without_time_already_there"]), (0, 1))
        self.assertEqual([p for _l, p in eng.nodes if p.get("project_id") == "p2"], [{"project_id": "p2", "name": "dual-write made me"}])

    def test_a_node_in_the_id_list_is_left_out_of_the_plan_and_named(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "wrong"}))
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "right"}))
            nodes.append((["Project"], {"project_id": "p2", "name": "new"}))
        eng, s3 = self._build(drift, exp)
        ev = self._run(eng, s3, exclude_ids=["Project:p1", "p2"])
        self.assertEqual(ev["would_write_without_time"], {"nodes_created": 0, "node_updates": 0})
        self.assertEqual(ev["totals"]["nodes"].get("left_out_by_id_list"), 2)
        self.assertEqual(sorted(ev["ids"]["changed_since_export"]["listed"]), ["Project:p1", "Project:p2"])
        self.assertEqual(ev["left_out_by_id_list"], ["Project:p1", "p2"])

    def test_the_id_lists_are_capped_and_say_how_many_there_are(self):
        def exp(nodes, rels, old, new):
            for i in range(5):
                nodes.append((["Project"], {"project_id": f"p{i}", "name": "n"}))
        eng, s3 = self._build(None, exp)
        saved = ops.ID_LIST_MAX
        ops.ID_LIST_MAX = 3
        try:
            ev = self._run(eng, s3)
        finally:
            ops.ID_LIST_MAX = saved
        self.assertEqual((ev["ids"]["missing"]["total"], len(ev["ids"]["missing"]["listed"])), (5, 3))

    def test_a_duplicate_key_is_named_with_its_count_on_each_side_and_an_equal_duplicate_is_not_open(self):
        def drift(eng, old, new):
            eng.nodes.append((["Task"], dict(eng.nodes[0][1])))           # FalkorDB holds ENC-TSK-A01 twice, the export once: open
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3)
        self.assertEqual(ev["ids"]["ambiguous"]["listed"], [{"id": "Task:ENC-TSK-A01", "export": 1, "falkordb": 2, "equal": False}])
        self.assertEqual(ev["totals"]["nodes"].get("ambiguous_duplicate_key"), 1)
        def drift2(eng, old, new):
            eng.nodes.append((["Task"], dict(eng.nodes[0][1])))
        def exp2(nodes, rels, old, new):
            nodes.append((["Task"], dict(nodes[0][1])))                   # both sides hold it twice with the same values: an equal duplicate
        eng2, s32 = self._build(drift2, exp2)
        ev2 = self._run(eng2, s32)
        self.assertEqual(ev2["ids"]["ambiguous"]["listed"], [{"id": "Task:ENC-TSK-A01", "export": 2, "falkordb": 2, "equal": True}])
        self.assertEqual((ev2["totals"]["nodes"].get("equal_duplicate"), ev2["totals"]["nodes"].get("ambiguous_duplicate_key")), (1, None))

    def test_a_relationship_to_a_node_that_is_not_there_yet_is_shown_and_follows_the_node_in_the_same_run(self):
        def exp(nodes, rels, old, new):
            nodes.append((["Task"], {"record_id": "ENC-TSK-A03", "title": "no time"}))   # no updated_at: missing without time
            rels.append(("RELATED_TO", 0, len(nodes) - 1, {"w": 3}))
        eng, s3 = self._build(None, exp)
        dry = self._run(eng, s3)
        self.assertEqual(dry["relationships_following_missing_nodes"]["total"], 1)
        self.assertEqual(dry["relationships_following_missing_nodes"]["listed"][0]["end"][1], "ENC-TSK-A03")
        done = self._run(eng, s3, apply=True)
        self.assertEqual(done["written"]["nodes_created_without_time"], 1)
        self.assertEqual(done["written"]["single_edges_matched_or_created"], 1)    # the edge was written right after its node
        self.assertTrue(done["passed"])

    def test_a_duplicate_key_is_ambiguous_and_left_alone(self):
        def drift(eng, old, new):
            eng.nodes.append((["Task"], dict(eng.nodes[0][1])))
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3, apply=True)
        self.assertEqual(ev["totals"]["nodes"].get("ambiguous_duplicate_key"), 1)

    def _offset_time(self, s3, hours=9):
        """A time two hours BEFORE the export start (UTC) written in a zone ahead of UTC: the plan reads it as old, the write compares its text."""
        import datetime as dt
        st = self._start(s3)
        return (st - dt.timedelta(hours=2) + dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S") + "+%02d:00" % hours

    def test_a_relationship_held_by_the_time_test_is_listed_with_the_raw_value_and_what_the_plan_read(self):
        # the write compares the first 19 characters of updated_at as TEXT; the plan parses the time: a zone ahead of UTC makes them disagree
        probe = self._s3()
        def drift(eng, old, new):
            eng.nodes[1][1]["updated_at"] = self._offset_time(probe)        # the end node of the first relationship, old in UTC, text after the start
            eng.rels = eng.rels[1:]                                         # and the relationship is missing in FalkorDB
        eng, s3 = self._build(drift)
        ev = self._run(eng, s3)
        self.assertEqual(ev["would_write"]["relationships"], 1)
        diag = ev["relationship_write_diagnosis"]
        self.assertEqual(diag["by_reason"], {"held_by_time": 1})
        e = diag["not_written_listed"][0]
        self.assertEqual((e["type"], e["end"][1]), ("RELATED_TO", "ENC-TSK-A02"))
        self.assertEqual(e["detail"]["write_time_test_passes"], {"start": True, "end": False})
        self.assertEqual((e["detail"]["end_updated_at"]["type"], e["detail"]["end_updated_at"]["plan_reads_it_as"]), ("str", "before the export start"))
        done = self._run(eng, s3, apply=True)
        self.assertEqual(done["relationship_rows_not_written"]["by_reason"], {"held_by_time": 1})
        self.assertEqual((done["changed_while_repairing"]["relationships_held_by_time"], done["changed_while_repairing"]["relationships_not_matched"]), (1, 0))
        self.assertFalse(done["passed"])

    def test_a_relationship_whose_end_is_not_found_or_matches_several_nodes_is_named_apart_from_one_held_by_time(self):
        def drift(eng, old, new):
            eng.rels = []                                                    # both relationships missing in FalkorDB
            eng.nodes.append((["Issue"], dict(eng.nodes[2][1])))             # ENC-ISS-A01 twice in FalkorDB: several matches for the second relationship
        def exp(nodes, rels, old, new):
            nodes.append((["Task"], {"record_id": "ENC-TSK-A03", "title": "no time"}))
            rels.append(("RELATED_TO", 0, len(nodes) - 1, {"w": 3}))
        eng, s3 = self._build(drift, exp)
        ev = self._run(eng, s3, exclude_ids=["Task:ENC-TSK-A03"])            # the end node is left out of the plan, so it stays absent
        self.assertEqual(ev["relationship_write_diagnosis"]["by_reason"], {"end_not_found": 1, "several_matches": 1, "would_be_written": 1})
        by = {e["reason"]: e for e in ev["relationship_write_diagnosis"]["not_written_listed"]}
        self.assertEqual(by["end_not_found"]["detail"], {"start_matches": 1, "end_matches": 0})
        self.assertEqual(by["several_matches"]["detail"], {"start_matches": 1, "end_matches": 2})
        done = self._run(eng, s3, apply=True, exclude_ids=["Task:ENC-TSK-A03"])
        self.assertEqual(done["relationship_rows_not_written"]["by_reason"], {"end_not_found": 1})      # the stand-in writes to the first of two matches
        self.assertEqual((done["changed_while_repairing"]["relationships_held_by_time"], done["changed_while_repairing"]["relationships_not_matched"]), (0, 1))

    def test_the_after_state_has_per_type_per_label_and_the_ids_of_the_nodes_that_stay_open(self):
        def drift(eng, old, new):
            eng.nodes.append((["Project"], {"project_id": "p1", "name": "wrong"}))
            eng.nodes.append((["Task"], dict(eng.nodes[0][1])))              # a duplicate key that stays open
        def exp(nodes, rels, old, new):
            nodes.append((["Project"], {"project_id": "p1", "name": "right"}))
        eng, s3 = self._build(drift, exp)
        done = self._run(eng, s3, apply=True)                                # no digest: the Project update is not written
        after = done["after"]
        self.assertEqual(after["per_label"]["Project"], {"different_without_time": 1})
        self.assertEqual(after["per_label"]["Task"]["ambiguous_duplicate_key"], 1)
        self.assertIn("RELATED_TO", after["per_type"])
        self.assertEqual(after["ids"]["no_time"]["listed"], ["Project:p1"])
        self.assertEqual(after["ids"]["ambiguous"]["listed"], [{"id": "Task:ENC-TSK-A01", "export": 1, "falkordb": 2, "equal": False}])

    def test_the_guards_for_a_writing_repair(self):
        import os
        root = os.path.join(os.path.dirname(os.path.abspath(ops.__file__)), "..", "..")
        import tempfile
        d = tempfile.mkdtemp()
        mf, ef = os.path.join(d, "m.json"), os.path.join(d, "e.yaml")
        def put(stage_m, stage_e):
            open(mf, "w").write(json.dumps({"expected_graph_engine": {"gamma": stage_m}}))
            open(ef, "w").write(f"graph_engine_stage: {stage_e}\n")
        put("neo4j", "neo4j"); self.assertEqual(ops.repair_guards("g", "g", mf, ef)["env_stage"], "neo4j")
        put("dual-write", "dual-write"); self.assertEqual(ops.repair_guards("g", "g", mf, ef)["manifest_stage"], "dual-write")
        put("falkordb", "falkordb")
        with self.assertRaises(ops.EmptyRefused):
            ops.repair_guards("g", "g", mf, ef)
        put("dual-write", "falkordb")  # the two places must both allow it
        with self.assertRaises(ops.EmptyRefused):
            ops.repair_guards("g", "g", mf, ef)
        put("neo4j", "neo4j")
        with self.assertRaises(ops.EmptyRefused):
            ops.repair_guards("g", "other", mf, ef)

    def test_the_cli_accepts_only_gamma_and_a_write_needs_the_key_twice(self):
        with self.assertRaises(SystemExit):
            ops.main(["repair-from-export", "--plane", "prod", "--graph", "g"])
        self.assertEqual(ops.main(["repair-from-export", "--plane", "gamma", "--graph", "g", "--apply"]), 2)


class RepairShapeChecksTests(unittest.TestCase):
    """ENC-TSK-T85-0R: the repair's write shapes are statement-run cases with a read-back. Here they run against a small emulation of the
    statements; the first real statement run proves them on FalkorDB before any apply."""

    class _E:
        def __init__(self, reject=None):
            self.nodes, self.rels, self.reject, self.log = {}, [], reject, []
            self.graph = "scratch"

        def query(self, cypher, params=None, graph=None):
            self.log.append(cypher)
            if self.reject and self.reject in cypher:
                raise RuntimeError("engine refused: " + self.reject)
            params = params or {}
            if cypher.startswith("MATCH (n:`RepairA`) DETACH DELETE n"):
                self.nodes, self.rels = {}, []
                return []
            if cypher.startswith("CREATE (:`RepairA`"):
                for rid, title, ts in (("R1", "old", params["o"]), ("R2", "newer", params["n"]), ("R4", "end", params["o"])):
                    self.nodes[rid] = {"record_id": rid, "title": title, "updated_at": ts}
                return []
            if cypher.startswith("MATCH (n:`RepairA`) RETURN count(n)"):
                return [{"c": len(self.nodes)}]
            if cypher.startswith("MATCH (:`RepairA`)-[r]->(:`RepairA`) RETURN count(r)"):
                return [{"c": len(self.rels)}]
            if cypher.startswith("UNWIND $rows AS r MERGE (n:") and "ON CREATE SET" in cypher:
                done = 0
                for r in params["rows"]:
                    if r["k"] not in self.nodes:
                        self.nodes[r["k"]] = dict(r["props"])
                        done += 1
                return [{"w": done}]
            if cypher.startswith("MATCH (n:`RepairA`) WHERE n.repair_created_flag IS NOT NULL RETURN count(n)"):
                return [{"c": 0}]
            if cypher.startswith("UNWIND $rows AS r OPTIONAL MATCH (a:"):
                out = []
                for r in params["rows"]:
                    xs, ys = [v for k, v in self.nodes.items() if k == r["s"]], [v for k, v in self.nodes.items() if k == r["e"]]
                    ok = lambda p: p.get("updated_at") is None or str(p["updated_at"])[:19] < params["start"]
                    out.append({"i": r["i"], "na": len(xs), "nb": len(ys), "ta": [p.get("updated_at") for p in xs], "tb": [p.get("updated_at") for p in ys],
                                "oka": [ok(p) for p in xs], "okb": [ok(p) for p in ys]})
                return out
            if cypher.startswith("UNWIND $rows AS r MATCH (n:"):
                import re as _re
                names = _re.findall(r"n\.`?(\w+)`? = r\.fk\.`?\1`?", cypher)
                done = 0
                for r in params["rows"]:
                    cur = self.nodes.get(r["k"])
                    if cur is not None and all(cur.get(k) == r["fk"].get(k) for k in names):
                        for k, v in r["ex"].items():
                            if v is None:
                                self.nodes[r["k"]].pop(k, None)
                            else:
                                self.nodes[r["k"]][k] = v
                        done += 1
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r MERGE (n:"):
                done = 0
                for r in params["rows"]:
                    cur = self.nodes.get(r["k"])
                    if cur is not None and cur.get("updated_at") is not None and cur["updated_at"][:19] >= params["start"]:
                        continue
                    self.nodes[r["k"]] = dict(r["props"], **({"embedding": r["vecs"]["embedding"]} if r.get("vecs") else {}))
                    done += 1
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r MATCH (a:") and "SET x += r.props" in cypher:
                done = 0
                for r in params["rows"]:
                    ends = (self.nodes[r["s"]], self.nodes[r["e"]])
                    if any(e.get("updated_at") is not None and e["updated_at"][:19] >= params["start"] for e in ends):
                        continue
                    for x in self.rels:
                        if x[0] == r["s"] and x[1] == r["e"]:
                            x[2].update(r["props"])
                            done += 1
                return [{"w": done}]
            if cypher.startswith("UNWIND $rows AS r MATCH (a:"):
                done = 0
                for r in params["rows"]:
                    ends = (self.nodes[r["s"]], self.nodes[r["e"]])
                    if any(e.get("updated_at") is not None and e["updated_at"][:19] >= params["start"] for e in ends):
                        continue
                    if "MERGE (a)-[x:" in cypher:
                        if not any(x[0] == r["s"] and x[1] == r["e"] for x in self.rels):
                            self.rels.append((r["s"], r["e"], dict(r["props"])))
                    else:
                        self.rels.append((r["s"], r["e"], dict(r["props"])))
                    done += 1
                return [{"w": done}]
            if cypher.startswith("MATCH (n:`RepairA`) RETURN n.record_id AS k"):
                return [{"k": k, "t": v.get("title")} for k, v in self.nodes.items()]
            if cypher.startswith("MATCH (n:`RepairA` {record_id: 'R1'}) RETURN n.updated_at AS u"):
                return [{"u": self.nodes["R1"].get("updated_at")}]
            if cypher.startswith("MATCH (n:`RepairA` {record_id: 'R1'}) RETURN n.embedding IS NOT NULL"):
                return [{"has": "embedding" in self.nodes["R1"]}]
            if cypher.startswith("MATCH (:`RepairA` {record_id: 'R1'})-[r:`RELATED_TO`]->(:`RepairA` {record_id: 'R4'}) RETURN r.weight"):
                return [{"w": x[2].get("weight")} for x in self.rels if x[0] == "R1" and x[1] == "R4"][:1]
            if cypher == ops.REPAIR_PROPERTIES_READ:
                return [{"pr": dict(self.nodes[params["rid"]])}]
            if cypher == ops.REPAIR_REL_PROPERTIES_READ:
                return [{"pr": dict(x[2])} for x in self.rels if x[0] == params["a"] and x[1] == params["b"]]
            raise AssertionError(cypher)

    def test_all_cases_pass_against_the_emulation_and_run_the_builders_texts(self):
        e = self._E()
        checks = ops.repair_shape_checks(e)
        self.assertEqual([c["name"] for c in checks], ["repair_node_merge_with_time_condition", "repair_node_vector_set",
                                                       "repair_single_edge_merge_on_create_with_both_end_conditions",
                                                       "repair_several_edges_create", "repair_relationship_property_update_keeps_other_properties",
                                                       "properties_function_on_a_node_and_a_relationship",
                                                       "repair_node_create_on_create_only_never_changes_an_existing_node",
                                                       "repair_node_update_only_while_the_planned_value_still_holds",
                                                       "repair_relationship_diagnosis_read_counts_matches_and_applies_the_time_test"])
        self.assertTrue(all(c["ok"] and c["required"] for c in checks), [c for c in checks if not c["ok"]])
        for text in (ops.repair_node_cypher("`RepairA`", "record_id"), ops.repair_node_cypher("`RepairA`", "record_id", ["embedding"]),
                     ops.repair_rel_cypher("RepairA", "record_id", "RepairA", "record_id", "RELATED_TO", "merge"),
                     ops.repair_rel_cypher("RepairA", "record_id", "RepairA", "record_id", "RELATED_TO", "create"),
                     ops.repair_rel_update_cypher("RepairA", "record_id", "RepairA", "record_id", "RELATED_TO"),
                     ops.repair_node_create_cypher("`RepairA`", "record_id"), ops.repair_node_update_cypher("`RepairA`", "record_id", ["title"]),
                     ops.repair_rel_diagnose_cypher("RepairA", "record_id", "RepairA", "record_id")):
            self.assertIn(text, e.log)  # the statements the repair sends are the ones proven

    def test_an_engine_that_refuses_a_shape_makes_that_case_red_with_the_reason(self):
        for needle, name in (("ON CREATE SET", "repair_single_edge_merge_on_create_with_both_end_conditions"),
                             ("vecf32", "repair_node_vector_set"), ("properties(n)", "properties_function_on_a_node_and_a_relationship")):
            checks = ops.repair_shape_checks(self._E(reject=needle))
            bad = [c for c in checks if not c["ok"]]
            self.assertIn(name, [c["name"] for c in bad], needle)
            self.assertIn("engine refused", [c for c in bad if c["name"] == name][0]["error"])

    def test_the_cases_are_part_of_the_statement_run_and_gate_it(self):
        from unittest import mock
        fn = StatementRunTests()._fn([{"hops": 2, "ids": ["A", "B", "C"]}], StatementRunTests.GOOD_WALK)
        red = [{"name": "repair_x", "cypher": "x", "ok": False, "required": True, "error": "no"}]
        with mock.patch.object(ops, "repair_shape_checks", lambda f: red), mock.patch.object(ops, "neighbour_cut_checks", lambda f: []), \
                mock.patch.object(ops, "vector_index_drop_checks", lambda f: []), mock.patch.object(ops, "STAMPED_INDEX_WAIT_S", 0.0):
            ev = ops.statement_run(fn, "abcdef123456")
        self.assertIn("repair_x", [c["name"] for c in ev["checks"]])
        self.assertFalse(ev["passed"])


class ExportPageChecksTests(unittest.TestCase):
    """ENC-TSK-T85-0J: the exporter's page statements as statement-run cases, against a small emulation of the engine."""

    class _E:
        graph = "scratch"

        _UNSET = object()

        def __init__(self, vec_as=_UNSET, reject=None):
            self.vec_as, self.reject, self.log = vec_as, reject, []
            self.nodes = []
            self.graphs_seen, self.params_seen = set(), []

        def query(self, cypher, params=None, graph=None):
            self.log.append(cypher)
            if self.reject and self.reject in cypher:
                raise RuntimeError("engine refused")
            params = params or {}
            self.graphs_seen.add(self.graph)
            if cypher.startswith("MATCH (n) DETACH DELETE") or cypher.startswith("MATCH (n:ExpA) DETACH DELETE"):
                self.nodes = []
                return []
            if cypher.startswith("CREATE (a:ExpA"):
                vec = [0.5, 0.25, 0.125, 1.0, 2.0, 3.0, 4.0, 5.0]
                self.nodes = [{"eid": 7, "labels": ["ExpA"], "props": {"record_id": "E1", "title": "t", "embedding": vec if self.vec_as is self._UNSET else self.vec_as}},
                              {"eid": 9, "labels": ["ExpA"], "props": {"record_id": "E2"}}]
                return []
            if cypher.startswith("MATCH (n) WHERE id(n) >"):
                self.params_seen.append(params["min_id"])
                if params["min_id"] < 0:  # the real engine wraps a negative bound and matches nothing (statement run 51592622819)
                    return []
                return [dict(n) for n in self.nodes if n["eid"] >= params["min_id"]][:params["page"]]
            if cypher.startswith("MATCH (a)-[r]->(b) WHERE id(r)"):
                return [{"eid": 3, "type": "RELATED_TO", "props": {"w": 1}, "start_eid": 7, "end_eid": 9, "start_labels": ["ExpA"],
                         "end_labels": ["ExpA"], "start_key": "E1", "end_key": "E2"}]
            raise AssertionError(cypher)

    def test_both_pass_and_the_vector_is_a_list_of_numbers(self):
        checks = ops.export_page_checks(self._E())
        self.assertEqual([c["name"] for c in checks], ["exporter_node_page_by_id_with_vector_as_list", "exporter_relationship_page_by_id_with_end_keys"])
        self.assertTrue(all(c["ok"] and c["required"] for c in checks), checks)

    def test_the_cases_run_on_their_own_key_and_never_send_a_negative_bound(self):
        e = self._E()
        e.graph = "scratch-t83-0d-abcdef12"
        checks = ops.export_page_checks(e)
        self.assertTrue(all(c["ok"] for c in checks), checks)
        self.assertEqual(e.graphs_seen, {"scratch-t83-0d-abcdef12-exp"})  # not the run's scratch graph
        self.assertEqual(e.graph, "scratch-t83-0d-abcdef12")              # restored, also after a refusal
        self.assertTrue(e.params_seen and all(v >= 0 for v in e.params_seen), e.params_seen)
        e2 = self._E(reject="id(n)")
        e2.graph = "g"
        ops.export_page_checks(e2)
        self.assertEqual(e2.graph, "g")

    def test_a_vector_that_is_not_a_list_of_numbers_fails_the_node_case(self):
        for bad in ("<vecf32 object>", None, ["a", "b", "c", "d", "e", "f", "g", "h"], [0.5] * 3):
            checks = ops.export_page_checks(self._E(vec_as=bad))
            self.assertFalse(checks[0]["ok"], bad)

    def test_an_engine_that_refuses_a_page_statement_makes_that_case_red(self):
        self.assertFalse(ops.export_page_checks(self._E(reject="id(r)"))[1]["ok"])
        self.assertFalse(ops.export_page_checks(self._E(reject="id(n)"))[0]["ok"])

    def test_the_cases_are_part_of_the_statement_run_and_gate_it(self):
        from unittest import mock
        t = StatementRunTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        fn = t._fn([{"hops": 2, "ids": ["A", "B", "C"]}], t.GOOD_WALK)
        red = [{"name": "exporter_x", "cypher": "x", "ok": False, "required": True, "error": "no"}]
        with mock.patch.object(ops, "export_page_checks", lambda f: red):
            ev = ops.statement_run(fn, "abcdef123456")
        self.assertIn("exporter_x", [c["name"] for c in ev["checks"]])
        self.assertFalse(ev["passed"])


class ReadFlipChecksTests(unittest.TestCase):
    """ENC-TSK-T87-0E: the function's read-flip cases as statement-run cases, against canned replies of the function."""

    C0 = {"nodes_created": 0, "nodes_deleted": 0, "relationships_created": 0, "relationships_deleted": 0, "properties_set": 0}

    @staticmethod
    def node(i, k):
        return {"$graph": "node", "id": i, "labels": ["RfA"], "properties": {"k": k}}

    def _invoke(self, typed=True, version=60003, rolled_back=False, stops_at_failure=False, vector_ok=True):
        rel = {"$graph": "relationship", "id": 5, "type": "RF_REL", "properties": {"w": 2}, "start": 1, "end": 2}

        def invoke(p):
            op = p["op"]
            if op == "health":
                return {"ok": True, "module_version": version, "config": {}}
            if op == "transaction":
                ok = {"header": [], "rows": [], "counters": dict(self.C0)}
                res = [dict(ok, counters=dict(self.C0, nodes_created=2)), dict(ok, rows=[[2]]), dict(ok), {"error": "Division by zero"},
                       dict(ok, counters=dict(self.C0, relationships_created=1))]
                if stops_at_failure:
                    res[4] = {"error": "not run"}
                return {"results": res, "failed_index": 3}
            c = p["cypher"]
            if c == ops.READ_FLIP_SEED:
                return {"header": [], "rows": [], "counters": dict(self.C0, nodes_created=2, relationships_created=1, properties_set=4)}
            if c == ops.READ_FLIP_VALUES:
                a = self.node(1, 1) if typed else "(:RfA {k: 1})"
                path = {"$graph": "path", "nodes": [self.node(1, 1), self.node(2, 2)], "relationships": [rel]} if typed else "<path>"
                return {"header": [], "rows": [[a, rel if typed else "[:RF_REL]", path, 1, [1], {"kind": "node"}]], "counters": dict(self.C0)}
            if c == ops.READ_FLIP_VECTOR_QUERY:
                if not vector_ok:
                    raise RuntimeError("Type mismatch: expected Vector")
                return {"header": [], "rows": [[1, 0.0], [2, 0.01]], "counters": dict(self.C0)}
            if "count(n)" in c:
                n = 0 if rolled_back and "RfZ" in c else (1 if "RfZ" in c else 2)
                return {"header": [], "rows": [[n]], "counters": dict(self.C0)}
            return {"header": [], "rows": [], "counters": dict(self.C0)}
        return invoke

    def cases(self, **kw):
        fn = ops.GraphFunction("gamma", "scratch", invoke=self._invoke(**kw))
        return {c["name"]: c for c in ops.read_flip_checks(fn)}

    NAMES = ["function_health_reports_module_version", "function_transaction_runs_all_and_names_the_first_failure",
             "function_typed_values_and_counters", "vector_query_with_a_matched_nodes_own_vector"]

    def test_all_cases_pass_on_a_function_that_does_what_the_task_says(self):
        got = self.cases()
        self.assertEqual(sorted(got), self.NAMES)
        self.assertTrue(all(c["ok"] for c in got.values()), got)
        self.assertEqual([n for n, c in got.items() if not c["required"]], ["vector_query_with_a_matched_nodes_own_vector"])

    def test_a_function_that_still_returns_text_for_graph_values_is_red(self):
        self.assertFalse(self.cases(typed=False)["function_typed_values_and_counters"]["ok"])

    def test_a_missing_or_low_module_version_is_red(self):
        self.assertFalse(self.cases(version=None)["function_health_reports_module_version"]["ok"])
        self.assertFalse(self.cases(version=50000)["function_health_reports_module_version"]["ok"])

    def test_a_transaction_that_stops_at_the_failure_or_rolls_back_is_red(self):
        self.assertFalse(self.cases(stops_at_failure=True)["function_transaction_runs_all_and_names_the_first_failure"]["ok"])
        self.assertFalse(self.cases(rolled_back=True)["function_transaction_runs_all_and_names_the_first_failure"]["ok"])

    def test_an_engine_that_refuses_the_vector_query_is_recorded_and_does_not_gate(self):
        c = self.cases(vector_ok=False)["vector_query_with_a_matched_nodes_own_vector"]
        self.assertFalse(c["ok"])
        self.assertFalse(c["required"])
        self.assertIn("Vector", c["error"])

    def test_the_cases_gate_the_statement_run(self):
        from unittest import mock
        t = StatementRunTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        fn = t._fn([{"hops": 2, "ids": ["A", "B", "C"]}], t.GOOD_WALK)
        red = [{"name": "function_x", "cypher": "x", "ok": False, "required": True, "error": "no"}]
        with mock.patch.object(ops, "read_flip_checks", lambda f: red):
            ev = ops.statement_run(fn, "abcdef123456")
        self.assertIn("function_x", [c["name"] for c in ev["checks"]])
        self.assertFalse(ev["passed"])


class CouldNotRunTests(unittest.TestCase):
    """A failure before any evidence used to be visible only in the job log, which no session can read."""

    def test_a_failed_s3_read_is_sent_through_the_evidence_sink(self):
        sent = []
        orig_invoke = ops.GraphFunction._boto_invoke

        def invoke(self, payload):
            sent.append(payload)
            return {"ok": True}

        class _S3Denied:
            def get_object(self, **kw):
                raise RuntimeError("AccessDenied: s3:GetObject on neo4j-backups/gamma/latest.json")

        import types
        fake_boto3 = types.SimpleNamespace(client=lambda name: _S3Denied())
        ops.GraphFunction._boto_invoke = invoke
        sys.modules["boto3"] = fake_boto3
        try:
            rc = ops.main(["export-load", "--plane", "gamma", "--graph", "enceladus", "--dry-run", "--evidence-sink", "function",
                           "--evidence-stream", "export-load/1"])
        finally:
            ops.GraphFunction._boto_invoke = orig_invoke
            del sys.modules["boto3"]
        self.assertEqual(rc, 2)
        evidence = [p for p in sent if p.get("op") == "evidence"]
        self.assertTrue(evidence)
        body = "".join(p["doc"] for p in evidence)
        self.assertIn("could_not_run", body)
        self.assertIn("AccessDenied", body)
        # nothing was asked of the target graph before the failure
        self.assertFalse([p for p in sent if p.get("op") == "query" and p.get("graph") == "enceladus"])


class EmptyGraphTests(unittest.TestCase):
    """ENC-TSK-T85-0N: the guarded way back from a wrong load."""

    def _files(self, manifest_stage="neo4j", env_stage="neo4j", configured=""):
        import os
        import tempfile

        d = tempfile.mkdtemp()
        m = os.path.join(d, "manifest.json")
        e = os.path.join(d, "gamma.yaml")
        with open(m, "w") as fh:
            json.dump({"expected_graph_engine": {"gamma": manifest_stage, "prod": "neo4j"}}, fh)
        with open(e, "w") as fh:
            fh.write(f'graph_engine_stage: "{env_stage}"  # a comment\ngraph_dual_write_graph: "{configured}"\n')
        return m, e

    def _guard(self, graph="g", confirm="g", **kw):
        m, e = self._files(**kw)
        return ops.empty_graph_guards(graph, confirm, m, e)

    # one test per refusal
    def test_refuses_when_the_key_is_not_typed_twice(self):
        for graph, confirm in (("g", ""), ("g", "h"), ("", ""), ("enceladus", "enceladus2")):
            with self.assertRaises(ops.EmptyRefused, msg=(graph, confirm)):
                self._guard(graph, confirm)

    def test_refuses_an_invalid_key(self):
        with self.assertRaises(ops.EmptyRefused):
            self._guard("a b", "a b")

    def test_refuses_when_the_manifest_says_the_engine_is_not_neo4j(self):
        for stage in ("dual-write", "falkordb", "", "something"):
            with self.assertRaises(ops.EmptyRefused, msg=stage):
                self._guard(manifest_stage=stage)

    def test_refuses_when_gamma_env_says_dual_write_is_on(self):
        for stage in ("dual-write", "falkordb"):
            with self.assertRaises(ops.EmptyRefused, msg=stage):
                self._guard(env_stage=stage)

    def test_refuses_when_a_stage_file_cannot_be_read(self):
        with self.assertRaises(ops.EmptyRefused):
            ops.empty_graph_guards("g", "g", "/nonexistent/manifest.json", "/nonexistent/gamma.yaml")
        m, _ = self._files()
        with self.assertRaises(ops.EmptyRefused):
            ops.empty_graph_guards("g", "g", m, "/nonexistent/gamma.yaml")

    def test_a_clean_neo4j_stage_passes_and_every_other_stage_is_refused(self):
        self.assertEqual(self._guard(), {"manifest_stage": "neo4j", "env_stage": "neo4j"})  # the positive case, so a refusal means something
        self.assertEqual(self._guard("enceladus-trial", "enceladus-trial")["env_stage"], "neo4j")

    def test_the_real_repo_files_follow_the_stage_they_state(self):
        # ENC-TSK-U60: reads the repo's REAL stage, so the test is true at every stage: at neo4j (in both files) the guard passes,
        # at anything else it refuses. The two cases are also pinned on copied files below, so both are tested whatever the repo says.
        with open(ops._repo_file("infrastructure", "lambda_workflow_manifest.json"), encoding="utf-8") as fh:
            manifest_stage = (json.load(fh).get("expected_graph_engine") or {}).get("gamma")
        with open(ops._repo_file("envs", "gamma.yaml"), encoding="utf-8") as fh:
            m = re.search(r"^graph_engine_stage:\s*[\"']?([A-Za-z0-9_-]*)[\"']?\s*(?:#.*)?$", fh.read(), re.M)
        env_stage = m.group(1) if m else None
        if manifest_stage == "neo4j" and env_stage == "neo4j":
            self.assertEqual(ops.empty_graph_guards("g", "g"), {"manifest_stage": "neo4j", "env_stage": "neo4j"})
        else:
            with self.assertRaises(ops.EmptyRefused):
                ops.empty_graph_guards("g", "g")

    # ENC-TSK-V40-0B: the one dated exception for the configured key
    def _allow(self, env_name="gamma", stage="dual-write", allow="2026-12-31", today="2026-12-31", graph="live"):
        m, e = self._files(manifest_stage=stage, env_stage=stage, configured="live")
        with open(e, "a") as fh:
            fh.write(f"env_name: {env_name}\n")
            if allow:
                fh.write(f'graph_empty_configured_key_on: "{allow}"  # a comment\n')
        return ops.empty_graph_guards(graph, graph, m, e, today=today)

    def test_the_configured_key_is_allowed_on_the_dated_day(self):
        self.assertEqual(self._allow(), {"manifest_stage": "dual-write", "env_stage": "dual-write",
                                         "configured_key_allowed_on": "2026-12-31"})

    def test_the_configured_key_stays_refused_otherwise(self):
        for kw in ({"allow": ""}, {"today": "2026-12-30"}, {"today": "2027-01-01"}, {"stage": "neo4j"},
                   {"stage": "falkordb"}, {"env_name": "prod"}, {"allow": "always"}):
            with self.assertRaises(ops.EmptyRefused, msg=kw):
                self._allow(**kw)

    def test_the_allow_line_opens_no_other_key(self):
        with self.assertRaises(ops.EmptyRefused):
            self._allow(graph="other")

    def test_production_is_still_refused(self):
        with open(ops._repo_file("envs", "prod.yaml"), encoding="utf-8") as fh:
            self.assertNotIn("graph_empty_configured_key_on", fh.read())
        with self.assertRaises(ops.EmptyRefused):
            ops.empty_graph_guards("enceladus", "enceladus", env_path=ops._repo_file("envs", "prod.yaml"), today="2026-12-31")
        with self.assertRaises(SystemExit):
            ops.main(["empty-graph", "--plane", "prod", "--graph", "enceladus", "--confirm-graph", "enceladus"])

    def test_both_stage_cases_on_copied_files(self):
        self.assertEqual(self._guard(), {"manifest_stage": "neo4j", "env_stage": "neo4j"})
        for kw in ({"manifest_stage": "dual-write", "env_stage": "dual-write"}, {"manifest_stage": "dual-write"}, {"env_stage": "dual-write"},
                   {"manifest_stage": "falkordb", "env_stage": "falkordb"}):
            with self.assertRaises(ops.EmptyRefused, msg=kw):
                self._guard(**kw)

    # ENC-TSK-T86-0E: the rehearsal keys may be emptied at dual-write, and nothing else
    def _dual(self, graph, configured="enceladus"):
        return self._guard(graph, graph, manifest_stage="dual-write", env_stage="dual-write", configured=configured)

    def test_dual_write_allows_a_rehearsal_key(self):
        self.assertEqual(self._dual("rehearsal-20261222"), {"manifest_stage": "dual-write", "env_stage": "dual-write"})

    def test_dual_write_refuses_every_other_name(self):
        for graph in ("enceladus", "rehearsal-", "rehearsal-2026122", "rehearsal-202612220", "rehearsal-20261222-x",
                      "rehearsal-live", "enceladus-rehearsal-20261222", "g-probe-0123abcd", "", "g"):
            with self.assertRaises(ops.EmptyRefused, msg=graph):
                self._dual(graph)

    def test_the_configured_key_is_refused_at_every_stage_whatever_it_is_called(self):
        for stage in ("neo4j", "dual-write", "falkordb"):
            for key in ("enceladus", "rehearsal-20261222"):
                with self.assertRaises(ops.EmptyRefused, msg=(stage, key)):
                    self._guard(key, key, manifest_stage=stage, env_stage=stage, configured=key)

    def test_dual_write_without_a_stated_live_key_refuses(self):
        with self.assertRaises(ops.EmptyRefused):
            self._dual("rehearsal-20261222", configured="")

    def test_falkordb_and_a_disagreement_refuse_a_rehearsal_key(self):
        key = "rehearsal-20261222"
        for m, e in (("falkordb", "falkordb"), ("dual-write", "neo4j"), ("neo4j", "dual-write")):
            with self.assertRaises(ops.EmptyRefused, msg=(m, e)):
                self._guard(key, key, manifest_stage=m, env_stage=e, configured="enceladus")

    def test_production_is_refused_for_a_rehearsal_key_too(self):
        with self.assertRaises(SystemExit):
            ops.main(["empty-graph", "--plane", "prod", "--graph", "rehearsal-20261222", "--confirm-graph", "rehearsal-20261222"])

    def test_the_cli_refuses_prod_and_a_missing_confirmation_and_sends_nothing(self):
        with self.assertRaises(SystemExit):
            ops.main(["empty-graph", "--plane", "prod", "--graph", "g", "--confirm-graph", "g"])
        calls = []
        orig = ops.GraphFunction._boto_invoke
        ops.GraphFunction._boto_invoke = lambda self, payload: calls.append(payload) or {}
        try:
            self.assertEqual(ops.main(["empty-graph", "--plane", "gamma", "--graph", "g"]), 2)
        finally:
            ops.GraphFunction._boto_invoke = orig
        self.assertEqual(calls, [])

    # behaviour
    class _G(ops.GraphFunction):
        """A graph that holds n nodes and r relationships and deletes `batch` nodes per delete statement."""

        def __init__(self, n, r, stuck=False):
            super().__init__("gamma", "g", invoke=lambda p: {})
            self.n, self.r, self.stuck, self.log = n, r, stuck, []

        def query(self, cypher, params=None, graph=None):
            self.log.append(cypher)
            if cypher == "MATCH (n) RETURN count(n) AS c":
                return [{"c": self.n}]
            if cypher == "MATCH ()-[r]->() RETURN count(r) AS c":
                return [{"c": self.r}]
            if "DETACH DELETE" in cypher:
                if not self.stuck:
                    self.n = max(0, self.n - params["b"])
                    self.r = 0 if self.n == 0 else self.r
                return []
            raise AssertionError(cypher)

    # the trial: proves the delete path on the engine without a real graph
    class _T(ops.GraphFunction):
        def __init__(self, graph, n=0, r=0):
            super().__init__("gamma", graph, invoke=lambda p: {})
            self.n, self.r, self.log = n, r, []

        def query(self, cypher, params=None, graph=None):
            self.log.append(cypher)
            if cypher == "MATCH (n) RETURN count(n) AS c":
                return [{"c": self.n}]
            if cypher == "MATCH ()-[r]->() RETURN count(r) AS c":
                return [{"c": self.r}]
            if cypher.startswith("UNWIND range"):
                self.n = 250
            elif "CREATE (a)-[:TRIAL_NEXT]->(b)" in cypher:
                self.r = 249
            elif "DETACH DELETE" in cypher:
                self.n = max(0, self.n - params["b"])
                self.r = 0 if self.n == 0 else self.r
            return []

    def test_the_trial_seeds_empties_in_three_batches_and_reads_zero(self):
        g = self._T("seam-stmt-t83-0d-8bf8a61e")
        ev = ops.empty_graph_trial(g, "r")
        self.assertTrue(ev["passed"])
        self.assertEqual(ev["before"], {"nodes": 250, "relationships": 249})
        self.assertEqual((ev["batches"], ev["after"]), (3, {"nodes": 0, "relationships": 0}))
        self.assertEqual(ev["trial"], {"seeded_nodes": 250, "seeded_relationships": 249})

    def test_the_trial_refuses_a_real_key_before_any_statement(self):
        for key in ("enceladus", "enceladus-trial", "seam-stmt", "x-t83-0d-ZZZZZZZZ", "x-t83-0d-8bf8a61"):
            g = self._T(key)
            with self.assertRaises(ops.EmptyRefused, msg=key):
                ops.empty_graph_trial(g, "r")
            self.assertEqual(g.log, [], key)

    def test_the_trial_refuses_a_scratch_key_that_holds_anything(self):
        for n, r in ((1, 0), (0, 1), (500, 40)):
            g = self._T("seam-stmt-t83-0d-8bf8a61e", n, r)
            with self.assertRaises(ops.EmptyRefused):
                ops.empty_graph_trial(g, "r")
            self.assertFalse([c for c in g.log if "CREATE" in c or "DELETE" in c])

    def test_the_trial_is_red_when_the_delete_does_not_work(self):
        g = self._T("seam-stmt-probe-8bf8a61e")
        orig = g.query

        def q(cypher, params=None, graph=None):
            if "DETACH DELETE" in cypher:
                g.log.append(cypher)
                return []  # accepted, removes nothing
            return orig(cypher, params, graph)

        g.query = q
        self.assertFalse(ops.empty_graph_trial(g, "r")["passed"])

    def test_the_cli_trial_refuses_a_real_key(self):
        calls = []
        orig = ops.GraphFunction._boto_invoke
        ops.GraphFunction._boto_invoke = lambda self, payload: calls.append(payload) or {}
        try:
            self.assertEqual(ops.main(["empty-graph", "--plane", "gamma", "--graph", "enceladus",
                                       "--confirm-graph", "enceladus", "--trial"]), 2)
        finally:
            ops.GraphFunction._boto_invoke = orig
        self.assertEqual(calls, [])

    def test_a_dry_run_only_counts_and_deletes_nothing(self):
        g = self._G(12000, 30000)
        ev = ops.empty_graph(g, "r")
        self.assertEqual(ev["before"], {"nodes": 12000, "relationships": 30000})
        self.assertIsNone(ev["passed"])
        self.assertFalse(any("DELETE" in c for c in g.log))

    def test_apply_deletes_in_bounded_batches_and_ends_at_zero(self):
        g = self._G(12000, 30000)
        ev = ops.empty_graph(g, "r", apply=True, batch=5000)
        self.assertEqual((ev["batches"], ev["nodes_deleted"]), (3, 12000))
        self.assertEqual(ev["after"], {"nodes": 0, "relationships": 0})
        self.assertTrue(ev["passed"])
        self.assertTrue(all("LIMIT $b" in c for c in g.log if "DELETE" in c))  # never one unbounded delete

    def test_apply_on_an_empty_graph_is_green_and_deletes_nothing(self):
        g = self._G(0, 0)
        ev = ops.empty_graph(g, "r", apply=True)
        self.assertTrue(ev["passed"])
        self.assertFalse(any("DELETE" in c for c in g.log))

    def test_apply_is_red_when_the_graph_does_not_empty(self):
        g = self._G(100, 50, stuck=True)  # the engine accepts the delete and removes nothing
        ev = ops.empty_graph(g, "r", apply=True, batch=10)
        self.assertFalse(ev["passed"])
        self.assertEqual(ev["after"]["nodes"], 100)
        self.assertEqual(ev["batches"], 1)  # it stops at the first batch that makes no progress

    def test_apply_is_red_when_relationships_remain(self):
        g = self._G(10, 5)
        orig = g.query

        def q(cypher, params=None, graph=None):
            r = orig(cypher, params, graph)
            if cypher == "MATCH ()-[r]->() RETURN count(r) AS c":
                return [{"c": 3}]
            return r

        g.query = q
        self.assertFalse(ops.empty_graph(g, "r", apply=True)["passed"])

    def test_a_runaway_stops_at_the_batch_cap(self):
        g = self._G(1000, 0)
        ev = ops.empty_graph(g, "r", apply=True, batch=1, max_batches=3)
        self.assertEqual(ev["batches"], 3)
        self.assertFalse(ev["passed"])


class EmitTests(unittest.TestCase):
    def test_log_events_written_to_stream(self):
        logs = MagicMock()
        out = io.StringIO()
        ops.emit("export-load", "rid", {"passed": True}, "/g/evidence", logs_client=logs, out=out)
        self.assertIn('"passed": true', out.getvalue())
        self.assertEqual(logs.create_log_stream.call_args.kwargs["logStreamName"], "export-load/rid")
        events = logs.put_log_events.call_args.kwargs["logEvents"]
        self.assertEqual(json.loads(events[0]["message"]), {"passed": True})

    def test_explicit_stream_name_and_one_event_for_a_small_document(self):
        logs = MagicMock()
        ops.emit("probe", "rid", {"a": 1}, "/g", logs_client=logs, out=io.StringIO(), stream="probe/custom")
        self.assertEqual(logs.create_log_stream.call_args.kwargs["logStreamName"], "probe/custom")
        self.assertEqual(len(logs.put_log_events.call_args.kwargs["logEvents"]), 1)

    def test_no_log_group_means_stdout_only(self):
        logs = MagicMock()
        ops.emit("x", "r", {"a": 1}, None, logs_client=logs, out=io.StringIO())
        logs.put_log_events.assert_not_called()

    def test_plane_is_gamma_only(self):
        with self.assertRaises(SystemExit):
            ops.main(["statement-run", "--plane", "prod", "--graph", "g"])


class TestDeleteJunkNodes(unittest.TestCase):
    """ENC-TSK-V41-0J: the guarded delete of the one-character placeholder nodes."""

    class _G:
        graph = "enceladus"

        def __init__(self, split=None, stuck=False):
            split = dict(ops.JUNK_APPROVED) if split is None else split
            self.junk, nid = [], 0
            for label, n in split.items():
                for i in range(n):
                    self.junk.append({"nid": nid, "labels": [label], "record_id": "abcdefghijklmnopqrst"[i], "project_id": "p"})
                    nid += 1
            self.stuck, self.deletes, self.nodes, self.rels = stuck, [], 1000, 5000

        def query(self, cypher, params=None, graph=None):
            if cypher == ops.JUNK_LIST:
                return list(self.junk)
            if cypher == ops.JUNK_EDGES:
                return [{"c": 2 * len(self.junk)}]
            if cypher == ops.JUNK_DELETE:
                self.deletes.append(params["ids"])
                if not self.stuck:
                    self.nodes -= len(params["ids"])
                    self.rels -= 2 * len(params["ids"])
                    self.junk = [j for j in self.junk if j["nid"] not in params["ids"]]
                return []
            return [{"c": self.rels if "-[r]->" in cypher else self.nodes}]

    def test_the_selection_is_narrow_and_the_delete_is_bound_to_the_listed_ids(self):
        for text in (ops.JUNK_LIST, ops.JUNK_EDGES, ops.JUNK_DELETE):
            self.assertIn(ops.JUNK_MATCH, text)
        self.assertIn("id(n) IN $ids", ops.JUNK_DELETE)
        self.assertIn("n.is_placeholder = true", ops.JUNK_MATCH)
        self.assertIn("size(n.record_id) = 1", ops.JUNK_MATCH)
        self.assertEqual(sum(ops.JUNK_APPROVED.values()), 38)

    def test_a_dry_run_lists_and_deletes_nothing(self):
        g = self._G()
        ev = ops.delete_junk_nodes(g, "r")
        self.assertEqual((ev["selected"]["count"], ev["selected"]["relationships"], ev["passed"]), (38, 76, None))
        self.assertTrue(ev["is_approved_set_size"])
        self.assertRegex(ev["selected"]["digest"], "^[0-9a-f]{64}$")
        self.assertEqual(g.deletes, [])

    def test_apply_with_the_dry_run_digest_deletes_exactly_that_set(self):
        g = self._G()
        digest = ops.delete_junk_nodes(g, "r")["selected"]["digest"]
        ev = ops.delete_junk_nodes(g, "r", apply=True, digest=digest)
        self.assertTrue(ev["passed"])
        self.assertEqual((ev["nodes_deleted"], ev["relationships_deleted"], ev["selected_after"]), (38, 76, 0))
        self.assertEqual(len(g.deletes), 1)
        self.assertEqual(sorted(g.deletes[0]), list(range(38)))

    def test_a_wrong_digest_deletes_nothing(self):
        g = self._G()
        ev = ops.delete_junk_nodes(g, "r", apply=True, digest="0" * 64)
        self.assertFalse(ev["passed"])
        self.assertEqual(g.deletes, [])

    def test_a_changed_set_has_another_digest(self):
        g = self._G()
        digest = ops.delete_junk_nodes(g, "r")["selected"]["digest"]
        g.junk[0]["record_id"] = "z"
        self.assertFalse(ops.delete_junk_nodes(g, "r", apply=True, digest=digest)["passed"])
        self.assertEqual(g.deletes, [])

    def test_another_count_or_split_deletes_nothing_even_with_its_own_digest(self):
        for split in ({"Feature": 10, "Issue": 18, "Task": 11}, {"Feature": 11, "Issue": 17, "Task": 10}, {}):
            g = self._G(split)
            digest = ops.delete_junk_nodes(g, "r")["selected"]["digest"]
            ev = ops.delete_junk_nodes(g, "r", apply=True, digest=digest)
            self.assertFalse(ev["passed"], split)
            self.assertEqual(g.deletes, [], split)

    def test_nodes_still_there_after_the_delete_is_red(self):
        g = self._G(stuck=True)
        digest = ops.delete_junk_nodes(g, "r")["selected"]["digest"]
        self.assertFalse(ops.delete_junk_nodes(g, "r", apply=True, digest=digest)["passed"])

    def test_the_cli_refuses_before_any_statement(self):
        calls = []
        orig = ops.GraphFunction._boto_invoke
        ops.GraphFunction._boto_invoke = lambda self, payload: calls.append(payload) or {}
        base = ["delete-junk-nodes", "--plane", "gamma", "--graph", "enceladus"]
        try:
            with self.assertRaises(SystemExit):
                ops.main(["delete-junk-nodes", "--plane", "prod", "--graph", "enceladus"])
            self.assertEqual(ops.main(base + ["--apply"]), 2)
            self.assertEqual(ops.main(base + ["--apply", "--digest", "0" * 64]), 2)
            self.assertEqual(ops.main(base + ["--apply", "--confirm-graph", "other", "--digest", "0" * 64]), 2)
            self.assertEqual(ops.main(base + ["--apply", "--confirm-graph", "enceladus"]), 2)
        finally:
            ops.GraphFunction._boto_invoke = orig
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
