"""ENC-TSK-T85-1C: the production export loaded under the key rehearsal-99999999 and its live keyword parity, selected by the KEY NAME (no workflow edit).
Each refusal, and that no title can reach stdout, stderr, the evidence or an error text. Against fakes only: no AWS, no engine."""
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import unittest
from unittest import mock

import graph_plane_ops as ops
import test_graph_plane_ops as base

TITLE = "SECRET-TITLE-5f3a9c"
HOST = "secret-host.example.invalid"
RUN_PREFIX = ops.PARITY_PREFIX + "2026/12/22/" + ops.PARITY_RUN_TS + "/"


def prod_s3(extra_rel=None):
    """A real writer export with env prod, moved to the fixed stored-run path of 2026-12-22 (manifest rewritten to name its new keys)."""
    nodes = [base._nrow(base.EID["1"], ["Task"], {"record_id": "ENC-TSK-A1", "project_id": "enceladus", "title": TITLE + " one", "intent": "x " + TITLE}),
             base._nrow(base.EID["2"], ["Task"], {"record_id": "ENC-TSK-A2", "project_id": "enceladus", "title": "second " + TITLE}),
             base._nrow(base.EID["3"], ["Project"], {"project_id": "enceladus"})]
    src = base._export(env="prod", bucket=ops.DEFAULT_BUCKET, node_rows=nodes, extra_rel=extra_rel)
    old_prefix = base._run_prefix(src)
    files = {}
    manifest = json.loads(src.files[old_prefix + "manifest.json"])
    manifest["prefix"] = RUN_PREFIX
    manifest["source"] = {"host": HOST, "database": "neo4j"}
    for name, meta in manifest["files"].items():
        new_key = RUN_PREFIX + meta["key"].rsplit("/", 1)[1]
        files[new_key] = src.files[meta["key"]]
        meta["key"] = new_key
    files[RUN_PREFIX + "manifest.json"] = json.dumps(manifest).encode()
    return base._S3(files)


class FakeEngine:
    """The graph function: op health and op transaction only; every statement is recorded; ``fail_with`` makes a statement answer an engine error."""

    def __init__(self, fail_with=None, kw_rows=None):
        self.ops, self.statements, self.fail_with, self.kw_rows = [], [], fail_with, kw_rows
        self.nodes_created = 0
        self.evidence = []

    def __call__(self, payload):
        self.ops.append(payload["op"])
        if payload["op"] == "health":
            return {"ok": True}
        if payload["op"] == "evidence":
            self.evidence.append(payload["doc"])
            return {"ok": True}
        assert payload["op"] == "transaction", payload["op"]
        out = []
        for st in payload["statements"]:
            self.statements.append(st)
            if self.fail_with and st["query"].startswith("UNWIND $rows AS r CREATE"):
                out.append({"error": self.fail_with})
                continue
            if st["query"].startswith("UNWIND $rows AS r CREATE"):
                self.nodes_created += len(st["params"]["rows"])
            if self.kw_rows is not None and "id(n) >= $after" in st["query"]:
                rows = [r for r in self.kw_rows if r[0] >= st["params"]["after"]][: st["params"]["page"]]
                out.append({"header": ["eid", "rid", "project_id", "labels", "title", "intent", "description", "updated_at"], "rows": rows})
            elif "count(n) AS c" in st["query"] and "UNWIND" not in st["query"]:
                out.append({"header": ["c"], "rows": [[self.nodes_created]]})
            elif "count(r) AS c" in st["query"] and "type(r)" not in st["query"]:
                out.append({"header": ["c"], "rows": [[0]]})
            else:
                out.append({"header": [], "rows": []})
        return {"results": out}


def run_main(argv, s3, engine, keep_boto=True):
    """main() with the fakes in place; returns (exit code, stdout text, stderr text)."""
    out, err = io.StringIO(), io.StringIO()
    fake_boto = mock.MagicMock()
    fake_boto.client.return_value = s3
    made = []
    real = ops.SafeGraphFunction

    def factory(plane, graph):
        fn = real(plane, graph, invoke=engine)
        made.append(fn)
        return fn

    with mock.patch.dict(sys.modules, {"boto3": fake_boto}), mock.patch.object(ops, "SafeGraphFunction", side_effect=factory), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ops.main(argv)
    return code, out.getvalue(), err.getvalue()


LOAD = ["export-load", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS]


class Selection(unittest.TestCase):
    def test_only_the_exact_key_and_run_select_the_production_export(self):
        self.assertTrue(ops.parity_mode(ops.PARITY_KEY, ops.PARITY_RUN_TS))
        for graph, ts in ((ops.PARITY_KEY, ""), (ops.PARITY_KEY, "20261223T030041Z"), ("rehearsal-99999998", ops.PARITY_RUN_TS),
                          ("rehearsal-99999999x", ops.PARITY_RUN_TS), ("xrehearsal-99999999", ops.PARITY_RUN_TS), ("enceladus", ops.PARITY_RUN_TS)):
            self.assertFalse(ops.parity_mode(graph, ts), (graph, ts))

    def test_each_refusal(self):
        r = ops.parity_refusal
        self.assertIsNone(r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "skip", False))
        self.assertIsNone(r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "", True))              # the dry run
        self.assertIn("vectors skip only", r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "vecf32", False))
        self.assertIn("vectors skip only", r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "plain", False))
        self.assertIn("vectors skip only", r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "", False))
        self.assertIn("vectors skip only", r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "vecf32", True))
        self.assertIn("export-load and compare-graphs only", r("repair-from-export", ops.PARITY_KEY, ops.PARITY_RUN_TS))
        self.assertIn("fixed prefix", r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "skip", False, bucket="another"))
        self.assertIn("fixed prefix", r("export-load", ops.PARITY_KEY, ops.PARITY_RUN_TS, "skip", False, prefix="neo4j-backups/prod/"))
        self.assertIsNone(r("export-load", "rehearsal-12345678", ops.PARITY_RUN_TS, "vecf32", False))   # every other combination is not this mode's business

    def test_a_real_load_with_the_wrong_vectors_is_refused_by_main_before_anything_is_read(self):
        eng = FakeEngine()
        code, out, err = run_main(LOAD + ["--vectors", "vecf32"], prod_s3(), eng)
        self.assertEqual(code, 2)
        self.assertIn("vectors skip only", err)
        self.assertEqual(eng.ops, [])                          # no engine call at all

    def test_an_empty_vectors_value_on_a_real_load_is_refused(self):
        code, out, err = run_main(LOAD, prod_s3(), FakeEngine())
        self.assertEqual(code, 2)

    def test_another_prefix_or_bucket_is_refused(self):
        for extra in (["--prefix", "neo4j-backups/prod/"], ["--bucket", "another-bucket"]):
            code, out, err = run_main(LOAD + ["--vectors", "skip"] + extra, prod_s3(), FakeEngine())
            self.assertEqual(code, 2, extra)

    def test_without_the_exact_key_the_gamma_prefix_and_env_gamma_stay_required(self):
        # a different key with the same run: not parity; it reads the gamma prefix, where a prod manifest is refused as before
        eng = FakeEngine()
        code, out, err = run_main(["export-load", "--plane", "gamma", "--graph", "rehearsal-99999998", "--run-ts", ops.PARITY_RUN_TS, "--dry-run"],
                                  prod_s3(), eng)
        self.assertEqual(code, 2)                              # no stored gamma run of that stamp in this bucket: could not run
        self.assertNotIn("parity_key", out)

    def test_the_production_prefix_is_not_readable_without_the_key(self):
        s3 = prod_s3()
        with self.assertRaises(Exception):
            ops.read_export(s3, ops.DEFAULT_BUCKET, ops.PARITY_PREFIX, "gamma", ops.PARITY_RUN_TS)    # env prod is refused for plane gamma
        block, n, r = ops.read_export(s3, ops.DEFAULT_BUCKET, ops.PARITY_PREFIX, "prod", ops.PARITY_RUN_TS)
        self.assertEqual(block["manifest"]["env"], "prod")


class NoTitleLeaks(unittest.TestCase):
    def test_dry_run_and_real_load_print_no_title_and_no_host(self):
        for argv in (LOAD + ["--dry-run"], LOAD + ["--vectors", "skip"]):
            eng = FakeEngine()
            code, out, err = run_main(argv + ["--evidence-sink", "stdout"], prod_s3(), eng)
            self.assertIn(code, (0, 1), (argv, err))
            for text in (out, err):
                self.assertNotIn(TITLE, text)
                self.assertNotIn(HOST, text)
            doc = json.loads(out)
            self.assertTrue(doc["parity_key"])
            self.assertNotIn("source", doc)                       # not on the public log at all
            self.assertIn("source", doc["withheld_fields"])
            self.assertEqual(doc["export_rows"]["nodes"], 3)

    def test_the_lists_of_ids_of_the_load_go_to_the_function_sink_only(self):
        dangling = base._rrow("5:abc:9", "RELATES_TO", base.EID["1"], "4:abc:99", {}, ["Task"], ["Task"])
        for argv in (LOAD + ["--dry-run"], LOAD + ["--vectors", "skip"]):
            eng = FakeEngine()
            code, out, err = run_main(argv + ["--evidence-sink", "function"], prod_s3(extra_rel=dangling), eng)
            self.assertIn(code, (0, 1), err)
            pub = json.loads(out)
            self.assertNotIn("4:abc:", out + err)                 # no element id on stdout or stderr
            self.assertEqual(pub["not_loaded_count"], 1)
            self.assertNotIn("not_loaded", [k for k in pub if k != "not_loaded_count"])
            full = json.loads("".join(eng.evidence))
            self.assertEqual(len(full["not_loaded"]), 1)           # the list itself is in the sink
            self.assertIn("4:abc:99", json.dumps(full))
            self.assertNotIn(TITLE, out + err + "".join(eng.evidence))

    def test_with_another_sink_the_load_lists_are_written_nowhere(self):
        dangling = base._rrow("5:abc:9", "RELATES_TO", base.EID["1"], "4:abc:99", {}, ["Task"], ["Task"])
        eng = FakeEngine()
        code, out, err = run_main(LOAD + ["--dry-run", "--evidence-sink", "stdout"], prod_s3(extra_rel=dangling), eng)
        self.assertNotIn("4:abc:", out)
        self.assertEqual(eng.evidence, [])
        self.assertIn("--evidence-sink function", err)

    def test_every_statement_goes_through_op_transaction_never_op_query(self):
        eng = FakeEngine()
        run_main(LOAD + ["--vectors", "skip"], prod_s3(), eng)
        self.assertIn("transaction", eng.ops)
        self.assertNotIn("query", eng.ops)
        self.assertTrue(any(TITLE in json.dumps(s) for s in eng.statements))     # the titles DO go to the engine: that is the point of the load

    def test_an_engine_error_that_repeats_a_title_is_never_printed(self):
        eng = FakeEngine(fail_with=f"Property value '{TITLE}' is not valid for SET n = r.props")
        code, out, err = run_main(LOAD + ["--vectors", "skip"], prod_s3(), eng)
        self.assertNotEqual(code, 0)
        self.assertNotIn(TITLE, out)
        self.assertNotIn(TITLE, err)
        self.assertIn("withheld", out + err)

    def test_a_function_error_that_repeats_a_title_is_never_printed(self):
        fake_boto = mock.MagicMock()
        payload = json.dumps({"errorMessage": f"bad statement with {TITLE}", "errorType": "ResponseError"}).encode()
        client = mock.MagicMock()
        client.invoke.return_value = {"FunctionError": "Unhandled", "Payload": io.BytesIO(payload)}
        fake_boto.client.return_value = client
        with mock.patch.dict(sys.modules, {"boto3": fake_boto, "botocore": mock.MagicMock(), "botocore.config": mock.MagicMock()}):
            safe = ops.SafeGraphFunction("gamma", ops.PARITY_KEY)
            with self.assertRaises(ops.WithheldError) as cm:
                safe._boto_invoke({"op": "health"})
            plain = ops.GraphFunction("gamma", "x")
            client.invoke.return_value = {"FunctionError": "Unhandled", "Payload": io.BytesIO(payload)}
            with self.assertRaises(RuntimeError) as cm2:
                plain._boto_invoke({"op": "health"})
        self.assertNotIn(TITLE, str(cm.exception))
        self.assertIn("ResponseError", str(cm.exception))
        self.assertIn(TITLE, str(cm2.exception))             # the ordinary function still prints it: that is why this mode has its own

    def test_an_unexpected_exception_is_printed_by_type_only_in_this_mode(self):
        boom = mock.MagicMock(side_effect=ValueError(f"row content {TITLE}"))
        with mock.patch.object(ops, "export_load", boom):
            code, out, err = run_main(LOAD + ["--vectors", "skip"], prod_s3(), FakeEngine())
        self.assertEqual(code, 2)
        self.assertNotIn(TITLE, out + err)
        self.assertIn("ValueError", err)

    def test_outside_the_mode_the_error_text_is_printed_as_before(self):
        boom = mock.MagicMock(side_effect=ValueError("plain text"))
        real = ops.GraphFunction
        with mock.patch.object(ops, "export_load", boom), mock.patch.object(ops, "GraphFunction", side_effect=lambda p, g: real(p, g, invoke=lambda x: {})):
            fake_boto = mock.MagicMock()
            err = io.StringIO()
            with mock.patch.dict(sys.modules, {"boto3": fake_boto}), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                ops.main(["export-load", "--plane", "gamma", "--graph", "rehearsal-12345678", "--vectors", "skip"])
        self.assertIn("plain text", err.getvalue())


class KeywordParity(unittest.TestCase):
    def rows(self):
        anchors = ops.V2_ANCHORS
        out = []
        for i, a in enumerate(anchors):
            out.append([i + 1, a, "enceladus", ["Task"], f"{TITLE} common alpha {i}", f"intent common {i}", "desc", "2026-12-20T00:00:00Z"])
        for i in range(60):
            out.append([100 + i, f"ENC-TSK-F{i}", "enceladus", ["Task"], f"common filler {i} alpha", "x", "d", "2026-12-20T00:00:00Z"])
        return out

    def test_the_load_statement_is_the_functions_own_text(self):
        text = ops.keyword_load_statement()
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "backend", "lambda", "graph_query_api",
                                "lambda_function.py"), encoding="utf-8").read()
        self.assertIn("RETURN id(n) AS eid, n.record_id AS rid, n.project_id AS project_id, labels(n) AS labels, ", src)
        self.assertIn("id(n) >= $after", text)
        self.assertNotIn("{since}", text)
        self.assertIn("n:Task", text)

    def test_compare_graphs_on_the_key_runs_only_the_keyword_part_with_ids_and_counts(self):
        eng = FakeEngine(kw_rows=self.rows())
        argv = ["compare-graphs", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS, "--evidence-sink", "function"]
        with mock.patch.object(ops, "compare_graphs", side_effect=AssertionError("the graph is not compared with the export in this mode")), \
                mock.patch.object(ops, "prove_v2", side_effect=AssertionError("no other V2 part runs in this mode")):
            code, out, err = run_main(argv, prod_s3(), eng)
        self.assertEqual(code, 0, err)
        pub = json.loads(out)                                      # what the public job log got: counts only
        self.assertEqual(pub["part"], "keyword-parity")
        self.assertEqual((pub["rows_read"], pub["records_indexed"], pub["anchors_scored"], pub["not_scored_count"]), (100, 100, 40, 0))
        self.assertIsNone(pub["passed"])                          # no verdict
        self.assertIn("not evaluated", pub["v2_gate"])
        self.assertFalse(pub["record_ids_in_this_document"])
        full = json.loads("".join(eng.evidence))                   # what the function sink got: with the ids
        self.assertEqual(len(full["anchors"]), 40)
        self.assertEqual(set(full["anchors"]), set(ops.V2_ANCHORS))      # ENC-TSK-T86: the production export is still asked for the 40 PRODUCTION ids
        for a, v in full["anchors"].items():
            self.assertLessEqual(len(v["top20"]), 20)
            self.assertNotIn(a, v["top20"])                       # the anchor is removed from its own list
            self.assertTrue(v["top20"])
        # no anchor and no listed id reaches stdout or stderr
        listed = {i for v in full["anchors"].values() for i in v["top20"]} | set(full["anchors"])
        for text in (out, err):
            for i in listed:
                self.assertNotIn(i, text)
        self.assertNotIn("-TSK-", out + err)
        self.assertNotIn(TITLE, out + err + "".join(eng.evidence))
        self.assertEqual(set(eng.ops) - {"health", "transaction", "evidence"}, set())

    def test_with_any_other_sink_the_ids_are_written_nowhere(self):
        eng = FakeEngine(kw_rows=self.rows())
        argv = ["compare-graphs", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS, "--evidence-sink", "stdout"]
        code, out, err = run_main(argv, prod_s3(), eng)
        self.assertEqual(code, 0, err)
        self.assertNotIn("-TSK-", out)
        self.assertEqual(eng.evidence, [])
        self.assertIn("--evidence-sink function", err)
        self.assertEqual(json.loads(out)["anchors_scored"], 40)

    def test_an_anchor_missing_from_the_graph_is_listed_not_scored(self):
        rows = [r for r in self.rows() if r[1] != ops.V2_ANCHORS[0]]
        doc = ops.keyword_parity_prod(ops.SafeGraphFunction("gamma", ops.PARITY_KEY, invoke=FakeEngine(kw_rows=rows)), "r" * 32)
        self.assertEqual(doc["not_scored"], [ops.V2_ANCHORS[0]])
        self.assertEqual(doc["anchors_scored"], 39)

    def test_the_gate_is_not_claimed_and_the_rest_of_the_key_behaves_as_before(self):
        # a different key: compare-graphs is the ordinary comparison (patched here only to prove which path ran)
        with mock.patch.object(ops, "compare_graphs", return_value={"command": "compare-graphs", "passed": True}) as cg, \
                mock.patch.object(ops, "read_export", return_value=({}, b"", b"")), \
                mock.patch.object(ops, "find_keyword_reference", return_value=(None, {})), mock.patch.object(ops, "_neo4j_digest", side_effect=RuntimeError("x")), \
                mock.patch.object(ops, "prove_v2", return_value={"command": "compare-graphs", "part": "v2", "passed": True}):
            fake_boto = mock.MagicMock()
            with mock.patch.dict(sys.modules, {"boto3": fake_boto}), mock.patch.object(ops, "GraphFunction", return_value=mock.MagicMock()), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = ops.main(["compare-graphs", "--plane", "gamma", "--graph", "rehearsal-12345678", "--run-ts", ops.PARITY_RUN_TS])
        self.assertEqual(code, 0)
        cg.assert_called_once()


class ComparisonEvidenceFirst(unittest.TestCase):
    """The comparison's evidence is written first, always; an exception in the V2 part is a V2 document with passed false and the error type."""

    def run_it(self, v2_raises):
        emitted = []
        real = ops.GraphFunction
        argv = ["compare-graphs", "--plane", "gamma", "--graph", "rehearsal-12345678", "--run-ts", "20261225T032049Z", "--evidence-sink", "stdout"]
        with mock.patch.object(ops, "GraphFunction", side_effect=lambda p, g: real(p, g, invoke=lambda x: {})), \
                mock.patch.object(ops, "compare_graphs", return_value={"command": "compare-graphs", "passed": True, "part": "comparison"}), \
                mock.patch.object(ops, "read_export", **v2_raises.get("read_export", {"return_value": ({}, b"", b"")})), \
                mock.patch.object(ops, "find_keyword_reference", return_value=(None, {})), mock.patch.object(ops, "_neo4j_digest", side_effect=RuntimeError("no")), \
                mock.patch.object(ops, "prove_v2", **v2_raises.get("prove_v2", {"return_value": {"command": "compare-graphs", "part": "v2", "passed": True}})), \
                mock.patch.object(ops, "emit", side_effect=lambda cmd, rid, ev, *a, **k: emitted.append((rid, ev))), \
                mock.patch.dict(sys.modules, {"boto3": mock.MagicMock()}), contextlib.redirect_stderr(io.StringIO()):
            code = ops.main(argv)
        return code, emitted

    def test_an_exception_in_prove_v2_keeps_the_comparison_and_ends_red(self):
        code, emitted = self.run_it({"prove_v2": {"side_effect": ValueError("secret text")}})
        self.assertEqual(code, 1)
        self.assertEqual([e[1].get("part") for e in emitted], ["comparison", "v2"])         # the comparison first
        v2 = emitted[1][1]
        self.assertFalse(v2["passed"])
        self.assertEqual(v2["error_type"], "ValueError")
        self.assertNotIn("secret text", json.dumps(v2))                                       # the type only
        self.assertRegex(emitted[1][0], r"^[0-9a-f]{32}$")
        self.assertEqual(emitted[1][1]["run_id"], emitted[1][0])
        self.assertRegex(emitted[1][1]["parent_run_id"], r"^[0-9a-f]{32}$")
        self.assertNotEqual(emitted[1][0], emitted[1][1]["parent_run_id"])

    def test_an_exception_in_reading_the_export_for_v2_is_the_same(self):
        code, emitted = self.run_it({"read_export": {"side_effect": KeyError("NoSuchKey")}})
        self.assertEqual(code, 1)
        self.assertEqual([e[1].get("part") for e in emitted], ["comparison", "v2"])
        self.assertEqual(emitted[1][1]["error_type"], "KeyError")

    def test_without_an_exception_both_documents_are_written_and_the_run_is_green(self):
        code, emitted = self.run_it({})
        self.assertEqual(code, 0)
        self.assertEqual([e[1].get("part") for e in emitted], ["comparison", "v2"])


class AllowListOnly(unittest.TestCase):
    """The public job log gets a FIXED list of fields; anything else, however it got into the evidence, goes through the function sink only."""

    def test_an_unknown_field_with_a_title_never_reaches_stdout_or_stderr(self):
        for cmd, patch_name in (("export-load", "export_load"), ("compare-graphs", "keyword_parity_prod")):
            evidence = {"command": cmd, "run_id": "r" * 32, "graph": ops.PARITY_KEY, "passed": None, "rows_read": 3,
                        "mystery_field": TITLE, "notes": [TITLE, TITLE], "nested": {"title": TITLE}, "error": TITLE,
                        "anchors": {"ENC-TSK-1": {"top20": [TITLE]}}, "not_loaded": [{"start": TITLE}], "anchors_scored": 1}
            eng = FakeEngine()
            argv = LOAD + ["--dry-run"] if cmd == "export-load" else ["compare-graphs", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS]
            with mock.patch.object(ops, patch_name, return_value=dict(evidence)):
                code, out, err = run_main(argv + ["--evidence-sink", "function"], prod_s3(), eng)
            self.assertEqual(code, 0, err)
            self.assertNotIn(TITLE, out + err)
            self.assertNotIn("ENC-TSK-1", out + err)
            pub = json.loads(out)
            self.assertEqual(pub["rows_read"], 3)
            self.assertEqual(pub["not_loaded_count"], 1)
            for name in ("mystery_field", "notes", "nested", "error", "anchors", "not_loaded"):
                self.assertIn(name, pub["withheld_fields"])
                self.assertNotIn(name, [k for k in pub if k != "withheld_fields"])
            full = json.loads("".join(eng.evidence))
            self.assertEqual(full["mystery_field"], TITLE)          # all of it is in the function sink

    def test_only_allowed_names_with_scalar_values_pass(self):
        ev = {"command": "x", "passed": True, "rows_read": 5, "export_rows": {"nodes": 1, "relationships": 2}, "graph_counts": {"nodes": "a title"},
              "run_id": ["a", "list"], "scorer_sha256": "ab12", "dry_run": False, "extra": 1}
        pub = ops.parity_public_view(ev)
        self.assertEqual(pub["export_rows"], {"nodes": 1, "relationships": 2})
        self.assertNotIn("graph_counts", pub)                      # a count map with a non-integer is dropped
        self.assertNotIn("run_id", pub)                            # an allowed name with a list value is dropped
        self.assertNotIn("extra", pub)
        self.assertEqual(sorted(pub["withheld_fields"]), ["extra", "graph_counts", "run_id"])


if __name__ == "__main__":
    unittest.main()
