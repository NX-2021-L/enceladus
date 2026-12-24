"""ENC-TSK-T83-0D / ENC-TSK-T85-0A: the plane scripts, against fakes (no AWS, no engine)."""
import gzip
import io
import json
import unittest
from unittest.mock import MagicMock

import re

import graph_plane_ops as ops

_gr, _emb = ops._seam_modules()
if not hasattr(_gr, "to_secondary_dialect"):  # this tree may predate ENC-TSK-T85-0C; the real one is tested there
    _gr.to_secondary_dialect = lambda q: re.sub(r"(\.embedding\s*=\s*)\$(\w+)", r"\1vecf32($\2)", q)


def _gz(rows):
    return gzip.compress("\n".join(json.dumps(r) for r in rows).encode())


class _S3:
    def __init__(self, files):
        self.files = files

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.files[Key])}


def _export(extra_rel=None):
    nodes = [{"id": "1", "labels": ["Task"], "properties": {"record_id": "T1"}},
             {"id": "2", "labels": ["Task"], "properties": {"record_id": "T2"}},
             {"id": "3", "labels": ["Project"], "properties": {"record_id": "P"}}]
    rels = [{"type": "BELONGS_TO", "start": "1", "end": "3", "properties": {}},
            {"type": "RELATES_TO", "start": "1", "end": "2", "properties": {"w": 1}}]
    if extra_rel:
        rels.append(extra_rel)
    pre = "neo4j-backups/gamma/"
    run = pre + "2026/12/24/r1/"
    manifest = {"node_count": 3, "rel_count": len(rels), "per_label_counts": {"Task": 2, "Project": 1},
                "per_type_counts": {"BELONGS_TO": 1, "RELATES_TO": 1}}
    if extra_rel:
        manifest["per_type_counts"]["RELATES_TO"] = 2
    return _S3({pre + "latest.json": json.dumps({"prefix": run}).encode(),
                run + "manifest.json": json.dumps(manifest).encode(),
                run + "nodes.ndjson.gz": _gz(nodes), run + "relationships.ndjson.gz": _gz(rels)})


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
        extra = {"type": "RELATES_TO", "start": "999", "end": "2", "properties": {}}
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

    def test_unsafe_label_is_refused(self):
        s3 = _export()
        key = "neo4j-backups/gamma/2026/12/24/r1/nodes.ndjson.gz"
        s3.files[key] = _gz([{"id": "1", "labels": ["Task`) DETACH DELETE (n"], "properties": {}}])
        with self.assertRaises(ValueError):
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r")

    def test_row_without_id_is_refused(self):
        s3 = _export()
        s3.files["neo4j-backups/gamma/2026/12/24/r1/nodes.ndjson.gz"] = _gz([{"labels": ["Task"], "properties": {}}])
        with self.assertRaises(ValueError):
            ops.export_load(_Fn(GOOD), s3, "b", "neo4j-backups/gamma/", "r")


class StatementRunTests(unittest.TestCase):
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

    def _fn(self, path_rows, walk_rows, probe=None, fail_probe=False):
        fn = ops.GraphFunction("gamma", "scratch", invoke=lambda p: {})
        seen = []
        outer = self

        def q(cypher, params=None, graph=None):
            seen.append(cypher)
            if cypher == ops.PATH_STATEMENT:
                return path_rows
            if cypher == ops.WALK_STATEMENT:
                return walk_rows
            if cypher.startswith("MATCH p = (start)"):
                return outer.neighbor_rows(cypher)
            if "RETURN m.last_watermark_epoch_ms AS wm" in cypher:
                return outer.watermark_rows
            if "queryNodes" in cypher:
                return [{"vid": 1, "score": 1.0}, {"vid": 3, "score": 0.99}]
            if cypher == ops.ID_PROBE:
                if fail_probe:
                    raise RuntimeError("no id()")
                return probe if probe is not None else [{"rid": 7}]
            return []

        fn.query = q
        fn.seen = seen
        return fn

    def test_passes_and_cleans_up(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                      [{"etype": "RELATES_TO", "s": "A", "e": "D"}, {"etype": "PARENT_OF", "s": "D", "e": "C"}])
        ev = ops.statement_run(fn, "abcdef123456")
        self.assertTrue(ev["passed"])
        self.assertEqual(fn.seen[-1], "MATCH (n) DETACH DELETE n")
        self.assertIn("t83-0d", ev["graph"])

    def test_neighbours_and_watermark_checks_pass_on_the_reference_answer(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                      [{"etype": "RELATES_TO", "s": "A", "e": "D"}, {"etype": "PARENT_OF", "s": "D", "e": "C"}])
        ev = ops.statement_run(fn, "abcdef123456")
        names = {c["name"]: c["ok"] for c in ev["checks"]}
        for n in ("neighbors_falkordb_both", "neighbors_falkordb_outgoing_typed", "watermark_write_without_datetime"):
            self.assertTrue(names[n], n)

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
                          [{"etype": "RELATES_TO", "s": "A", "e": "D"}, {"etype": "PARENT_OF", "s": "D", "e": "C"}])
            ev = ops.statement_run(fn, "abcdef123456")
            self.assertFalse(ev["passed"])
            self.assertFalse([c for c in ev["checks"] if c["name"] == "neighbors_falkordb_both"][0]["ok"])
        self.neighbor_tamper = None

    def test_a_watermark_that_did_not_advance_fails_the_run(self):
        for rows in ([{"wm": None, "lr": None}], [{"wm": 1, "lr": 1234567890123}], []):
            self.watermark_rows = rows
            fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                          [{"etype": "RELATES_TO", "s": "A", "e": "D"}, {"etype": "PARENT_OF", "s": "D", "e": "C"}])
            self.assertFalse(ops.statement_run(fn, "abcdef123456")["passed"])
        self.watermark_rows = [{"wm": 1234567890123, "lr": 1234567890123}]

    def test_path_through_the_project_hub_fails(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "P", "C"]}], [])
        self.assertFalse(ops.statement_run(fn, "abcdef123456")["passed"])

    def test_optional_probe_failure_does_not_fail_the_run(self):
        fn = self._fn([{"hops": 2, "ids": ["A", "B", "C"]}],
                      [{"etype": "RELATES_TO", "s": "A", "e": "D"}, {"etype": "PARENT_OF", "s": "D", "e": "C"}],
                      fail_probe=True)
        ev = ops.statement_run(fn, "abcdef123456")
        self.assertTrue(ev["passed"])
        self.assertFalse([c for c in ev["checks"] if c["name"] == "id_of_relationship_probe"][0]["ok"])


VEC = [0.5] * 40


def _export_with_vectors():
    s3 = _export()
    key = "neo4j-backups/gamma/2026/12/24/r1/nodes.ndjson.gz"
    s3.files[key] = _gz([{"id": "1", "labels": ["Task"], "properties": {"record_id": "T1", "embedding": VEC}},
                         {"id": "2", "labels": ["Task"], "properties": {"record_id": "T2"}},
                         {"id": "3", "labels": ["Project"], "properties": {"record_id": "P"}}])
    return s3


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
        s3 = _export()
        key = "neo4j-backups/gamma/2026/12/24/r1/nodes.ndjson.gz"
        s3.files[key] = _gz([{"id": "1", "labels": ["Task"], "properties": {}}, {"id": "2", "labels": ["Task"], "properties": {}},
                             {"id": "3", "labels": ["Project"], "properties": {}}, {"id": "4", "labels": [], "properties": {"x": 1}}])
        man = json.loads(s3.files["neo4j-backups/gamma/2026/12/24/r1/manifest.json"])
        man["node_count"] = 4
        s3.files["neo4j-backups/gamma/2026/12/24/r1/manifest.json"] = json.dumps(man).encode()
        fn = _Fn(GOOD)
        ev = ops.export_load(fn, s3, "b", "neo4j-backups/gamma/", "r")
        self.assertEqual(ev["nodes_not_loaded"], [{"id": "4", "reason": "node has no label"}])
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
    def _fn(self, health_ok=True, rows=None, raises=False):
        fn = ops.GraphFunction("gamma", "scratch", invoke=lambda p: (_ for _ in ()).throw(RuntimeError("down"))
                               if (p["op"] == "health" and not health_ok) else {
                                   "header": [[1, "one"]], "rows": rows if rows is not None else [[1]]})
        return fn

    def test_probe_passes(self):
        ev = ops.probe(self._fn(), "abcdef123456")
        self.assertTrue(ev["passed"])
        self.assertEqual([c["name"] for c in ev["checks"]], ["health", "return_1"])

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
        ev = ops.ensure_vector_indexes(fn)
        out = {r["label"]: r["outcome"] for r in ev["indexes"]}
        self.assertEqual(out["Task"], "created")
        self.assertEqual(out["Issue"], "already_existed")
        self.assertEqual(out["Plan"], "error")
        self.assertFalse(ev["passed"])
        self.assertTrue(all("dimension: 256, similarityFunction: 'cosine'" in c
                            for c in calls if c.startswith("CREATE VECTOR INDEX")))

    def test_all_created_or_existing_passes_and_a_rerun_is_the_same(self):
        fn = ops.GraphFunction("gamma", "g", invoke=lambda p: {})
        fn.query = lambda c, p=None, graph=None: (_ for _ in ()).throw(RuntimeError("Index already exists")) \
            if c.startswith("CREATE VECTOR") else []
        ev = ops.ensure_vector_indexes(fn)
        self.assertTrue(ev["passed"])
        self.assertEqual({r["outcome"] for r in ev["indexes"]}, {"already_existed"})

    def test_cli_accepts_only_gamma(self):
        with self.assertRaises(SystemExit):
            ops.main(["ensure-vector-indexes", "--plane", "prod", "--graph", "g"])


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


if __name__ == "__main__":
    unittest.main()
