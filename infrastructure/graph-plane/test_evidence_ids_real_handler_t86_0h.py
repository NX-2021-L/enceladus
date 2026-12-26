"""ENC-TSK-T86-0H: every evidence document the ops script can emit goes through the REAL inline handler of graph-function.yaml, not a fake emitter.
The handler's evidence op takes a run id of exactly 32 characters of 0-9a-f; a fake emitter hid that the V2 document was sent with run_id + "-v2"."""
import contextlib
import io
import json
import pathlib
import re
import sys
import types
import unittest
from unittest import mock

import graph_plane_ops as ops
import test_graph_plane_deploy as dep

ROOT = pathlib.Path(__file__).resolve().parents[2]
HEX32 = re.compile(r"^[0-9a-f]{32}$")


def real_handler():
    """The function's inline code from the parsed template, executed with stand-ins for boto3 and falkordb (it imports both at module level)."""
    code = dep.graph_function_code(ROOT)
    saved = {k: sys.modules.get(k) for k in ("boto3", "falkordb")}
    fake_boto3, fake_falkor = types.ModuleType("boto3"), types.ModuleType("falkordb")
    fake_boto3.client = lambda name, **kw: types.SimpleNamespace(get_object=lambda **k: {"Body": io.BytesIO(b"secret\n")})
    fake_falkor.FalkorDB = lambda **kw: types.SimpleNamespace(connection=types.SimpleNamespace(ping=lambda: True))
    sys.modules["boto3"], sys.modules["falkordb"] = fake_boto3, fake_falkor
    try:
        ns = {}
        exec(code, ns)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return ns["handler"]


HANDLER = real_handler()


def evidence_lines(text):
    """The documents the handler wrote: GRAPH_EVIDENCE lines joined by run id and sequence."""
    chunks = {}
    for line in text.splitlines():
        if line.startswith("GRAPH_EVIDENCE "):
            c = json.loads(line[len("GRAPH_EVIDENCE "):])
            chunks.setdefault(c["run_id"], []).append(c)
    docs = {}
    for rid, cs in chunks.items():
        cs.sort(key=lambda c: c["seq"])
        docs[rid] = json.loads("".join(c["doc"] for c in cs))
    return docs


def function(cls=ops.GraphFunction, graph="rehearsal-20261225"):
    fn = cls("gamma", graph, invoke=lambda payload: HANDLER(payload, None))
    fn.health = lambda: None            # the health op needs the engine; the evidence op is the one under test
    return fn


class RealHandlerAcceptsEveryDocument(unittest.TestCase):
    def run_main(self, argv, patches, parity=False):
        out, err = io.StringIO(), io.StringIO()
        made = []
        cls = ops.SafeGraphFunction if parity else ops.GraphFunction

        def factory(plane, graph):
            made.append(function(cls, graph))
            return made[0]

        name = "SafeGraphFunction" if parity else "GraphFunction"
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(ops, name, side_effect=factory))
            for target, kw in patches.items():
                stack.enter_context(mock.patch.object(ops, target, **kw))
            stack.enter_context(mock.patch.dict(sys.modules, {"boto3": mock.MagicMock()}))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            code = ops.main(argv)
        return code, out.getvalue(), err.getvalue()

    V2_OK = {"prove_v2": {"side_effect": lambda fn, export, run_id, *a, **k: {"command": "compare-graphs", "part": "v2", "run_id": run_id, "passed": True}}}
    COMMON = {"compare_graphs": {"return_value": {"command": "compare-graphs", "passed": True}}, "read_export": {"return_value": ({}, b"", b"")},
              "find_keyword_reference": {"return_value": (None, {})}, "_neo4j_digest": {"side_effect": RuntimeError("no digest")}}
    COMPARE = ["compare-graphs", "--plane", "gamma", "--graph", "rehearsal-20261225", "--run-ts", "20261225T032049Z", "--evidence-sink", "function"]

    def test_the_early_comparison_document(self):
        fn = function()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            res = ops.early_comparison_emit("read-compare", "a" * 32, {"command": "read-compare", "passed": True}, None, "read-compare/1", "function", fn)
        self.assertTrue(res["ok"], res)
        docs = evidence_lines(out.getvalue())
        self.assertEqual(list(docs), [res["run_id"]])
        self.assertRegex(res["run_id"], HEX32)
        self.assertEqual(docs[res["run_id"]]["parent_run_id"], "a" * 32)

    def test_the_comparison_and_the_v2_document_each_with_an_id_of_its_own(self):
        code, out, err = self.run_main(self.COMPARE, dict(self.COMMON, **self.V2_OK))
        self.assertEqual(code, 0, err)
        docs = evidence_lines(out)
        self.assertEqual(len(docs), 2, list(docs))
        for rid in docs:
            self.assertRegex(rid, HEX32)
        v2 = next(d for d in docs.values() if d.get("part") == "v2")
        comparison = next(d for d in docs.values() if d.get("part") != "v2")
        self.assertEqual(v2["run_id"], next(r for r, d in docs.items() if d is v2))
        self.assertNotEqual(v2["run_id"], v2["parent_run_id"])
        self.assertIn(f"parent_run_id={v2['parent_run_id']} v2_run_id={v2['run_id']}", out)       # the one printed line names both ids
        self.assertEqual(comparison["passed"], True)

    def test_the_v2_document_written_when_v2_raises(self):
        code, out, err = self.run_main(self.COMPARE, dict(self.COMMON, prove_v2={"side_effect": ValueError("boom")}))
        self.assertEqual(code, 1)
        self.assertNotIn("bad evidence chunk", out + err)
        docs = evidence_lines(out)
        self.assertEqual(len(docs), 2)
        v2 = next(d for d in docs.values() if d.get("part") == "v2")
        self.assertFalse(v2["passed"])
        self.assertEqual(v2["error_type"], "ValueError")
        self.assertRegex(v2["run_id"], HEX32)
        self.assertRegex(v2["parent_run_id"], HEX32)
        self.assertIn("v2_run_id=" + v2["run_id"], out)

    def test_the_parity_documents_both_commands(self):
        load = {"command": "export-load", "run_id": "x", "graph": ops.PARITY_KEY, "passed": None, "dry_run": True, "export_rows": {"nodes": 1, "relationships": 0},
                "not_loaded": [{"start": "4:a:1"}]}
        kw = {"command": "compare-graphs", "part": "keyword-parity", "graph": ops.PARITY_KEY, "passed": None, "rows_read": 3, "anchors": {"A": {"top20": ["B"]}}}
        for argv, patch, evidence in (
                (["export-load", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS, "--dry-run", "--evidence-sink", "function"], "export_load", load),
                (["compare-graphs", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS, "--evidence-sink", "function"], "keyword_parity_prod", kw)):
            code, out, err = self.run_main(argv, {patch: {"return_value": dict(evidence)}}, parity=True)
            self.assertEqual(code, 0, err)
            self.assertNotIn("bad evidence chunk", out + err)
            docs = evidence_lines(out)
            self.assertEqual(len(docs), 1, patch)                      # the full document, through the real handler
            rid, doc = next(iter(docs.items()))
            self.assertRegex(rid, HEX32)
            self.assertEqual(doc["graph"], ops.PARITY_KEY)
            self.assertIn("4:a:1" if patch == "export_load" else "top20", json.dumps(doc))   # the lists are in the sink, not on stdout
            stdout_only = "\n".join(l for l in out.splitlines() if not l.startswith("GRAPH_EVIDENCE "))
            self.assertNotIn("4:a:1", stdout_only)
            self.assertNotIn("top20", stdout_only)

    def test_the_error_document(self):
        code, out, err = self.run_main(["export-load", "--plane", "gamma", "--graph", "rehearsal-20261225", "--vectors", "skip", "--evidence-sink", "function"],
                                       {"export_load": {"side_effect": RuntimeError("boom")}})
        self.assertEqual(code, 2)
        docs = evidence_lines(out)
        self.assertEqual(len(docs), 1)
        rid, doc = next(iter(docs.items()))
        self.assertRegex(rid, HEX32)
        self.assertTrue(doc["could_not_run"])
        self.assertNotIn("bad evidence chunk", out + err)

    def test_error_text_of_v2_goes_to_the_function_sink_cut_to_300_and_never_to_the_job_log(self):
        text = "LONG-ERROR-" + "x" * 500
        code, out, err = self.run_main(self.COMPARE, dict(self.COMMON, prove_v2={"side_effect": ValueError(text)}))
        self.assertEqual(code, 1)
        docs = evidence_lines(out)
        v2 = next(d for d in docs.values() if d.get("part") == "v2")
        self.assertEqual(v2["error_type"], "ValueError")
        self.assertEqual(v2["error"], text[:300])                       # in the evidence sink, cut to 300 characters
        self.assertEqual(len(v2["error"]), 300)
        stdout_only = "\n".join(l for l in (out + err).splitlines() if not l.startswith("GRAPH_EVIDENCE "))
        self.assertNotIn("LONG-ERROR", stdout_only)                     # never in the public job log
        self.assertIn('"error_type": "ValueError"', stdout_only)         # the type is
        self.assertIn("withheld from the job log", stdout_only)

    def test_with_the_stdout_sink_the_error_text_is_written_nowhere(self):
        argv = [a for a in self.COMPARE]
        argv[argv.index("function")] = "stdout"
        code, out, err = self.run_main(argv, dict(self.COMMON, prove_v2={"side_effect": ValueError("SECRET-TEXT")}))
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET-TEXT", out + err)
        self.assertIn('"error_type": "ValueError"', out)

    def test_in_parity_mode_every_error_document_is_type_only_in_the_sink_too(self):
        code, out, err = self.run_main(["export-load", "--plane", "gamma", "--graph", ops.PARITY_KEY, "--run-ts", ops.PARITY_RUN_TS, "--vectors", "skip",
                                        "--evidence-sink", "function"], {"export_load": {"side_effect": ValueError("PARITY-SECRET")}}, parity=True)
        self.assertEqual(code, 2)
        docs = evidence_lines(out)
        self.assertEqual(len(docs), 1)
        doc = next(iter(docs.values()))
        self.assertEqual(doc["error_type"], "ValueError")
        self.assertNotIn("PARITY-SECRET", json.dumps(doc))              # not in the sink document
        self.assertNotIn("PARITY-SECRET", out + err)                     # and not in the job log

    def test_a_suffixed_id_is_refused_by_the_real_handler_so_the_old_form_could_not_have_passed(self):
        with self.assertRaises(ValueError):
            HANDLER({"op": "evidence", "doc": "{}", "seq": 0, "total": 1, "run_id": "a" * 32 + "-v2", "command": "compare-graphs"}, None)

    def test_no_run_id_is_built_by_appending_to_another(self):
        src = open(ops.__file__, encoding="utf-8").read()
        self.assertNotRegex(src, r'run_id \+ "-')
        self.assertNotRegex(src, r'run_id\} ?-v2|f"\{run_id\}-')


if __name__ == "__main__":
    unittest.main()
