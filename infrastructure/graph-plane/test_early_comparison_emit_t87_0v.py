"""ENC-TSK-T87-0V: the digest comparison is emitted as its own document right after read_compare returns; the budgets are 600 s and 1000 s."""
import io
import sys
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

import graph_plane_ops as ops


class Helper(unittest.TestCase):
    PARENT = "a" * 32
    EARLY = "b" * 32

    def test_the_early_document_has_an_id_of_its_own_names_the_run_and_both_ids_are_printed_in_one_line(self):
        calls = []

        def emitter(command, run_id, evidence, log_group, stream=None, sink="stdout", fn=None):
            calls.append((command, run_id, evidence, log_group, stream, sink, fn))
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = ops.early_comparison_emit("read-compare", self.PARENT, {"passed": True, "statements": [1]}, "lg", "read-compare/" + self.PARENT, "log-group", "FN",
                                            emitter=emitter, new_id=lambda: self.EARLY)
        self.assertEqual(res, {"ok": True, "run_id": self.EARLY, "parent_run_id": self.PARENT})
        command, rid, doc, lg, stream, sink, fn = calls[0]
        self.assertEqual((command, rid, lg, sink, fn), ("read-compare", self.EARLY, "lg", "log-group", "FN"))
        self.assertTrue(stream.endswith("-comparison"))                                         # only the stream keeps the suffix
        self.assertTrue(doc["early_comparison_document"] and doc["passed"] is True)
        self.assertEqual((doc["parent_run_id"], doc["run_id"]), (self.PARENT, self.EARLY))
        line = [x for x in buf.getvalue().splitlines() if x.startswith("[EARLY-COMPARISON]")]
        self.assertEqual(len(line), 1)
        self.assertIn(f"parent_run_id={self.PARENT}", line[0])
        self.assertIn(f"early_run_id={self.EARLY}", line[0])
        self.assertEqual(len(rid), 32)

    def test_the_default_id_is_32_lowercase_hex(self):
        got = []
        with redirect_stdout(io.StringIO()):
            ops.early_comparison_emit("read-compare", self.PARENT, {}, None, None, "stdout", None, emitter=lambda *a, **k: got.append(a[1]))
        self.assertRegex(got[0], r"^[0-9a-f]{32}$")
        self.assertNotEqual(got[0], self.PARENT)

    def test_a_failing_emit_is_returned_and_never_raised(self):
        def emitter(*a, **k):
            raise RuntimeError("the sink said no")
        with redirect_stdout(io.StringIO()):
            res = ops.early_comparison_emit("read-compare", self.PARENT, {"passed": True}, None, None, "function", object(), emitter=emitter,
                                            new_id=lambda: self.EARLY)
        self.assertEqual((res["ok"], res["run_id"], res["parent_run_id"]), (False, self.EARLY, self.PARENT))
        self.assertIn("the sink said no", res["error"])

    def test_the_budgets_are_600_and_1000_seconds(self):
        self.assertEqual(ops.LARGEST_TOTAL_SECONDS, 600.0)
        self.assertEqual(ops.PAIR_BUDGET_SECONDS, 1000.0)


class Wiring(unittest.TestCase):
    """main() for read-compare with every engine part replaced: the order of the emits and what a failed early emit does."""

    def run_main(self, early_fails=False, comparison_raises=False):
        order = []

        class Fn:
            def __init__(self, *a, **k):
                self.name, self.graph = "f", "enceladus"

            def health(self):
                order.append("health")

        def fake_read_compare(fn, s3, bucket, prefix, run_id):
            order.append("read_compare")
            if comparison_raises:
                raise RuntimeError("no digest")
            return {"command": "read-compare", "run_id": run_id, "passed": True, "statements": [{"id": "R01"}]}

        def fake_emit(command, run_id, evidence, log_group, stream=None, sink="stdout", fn=None, **kw):
            order.append("emit:" + run_id)
            if early_fails and evidence.get("early_comparison_document"):
                raise RuntimeError("sink down")
            fake_emit.docs[run_id] = evidence
        fake_emit.docs = {}
        fake_boto = types.SimpleNamespace(client=lambda *a, **k: object())
        patches = [mock.patch.object(ops, "GraphFunction", Fn), mock.patch.object(ops, "read_compare", fake_read_compare), mock.patch.object(ops, "emit", fake_emit),
                   mock.patch.object(ops, "read_label_nodes", lambda *a, **k: order.append("read_label_nodes") or ([], {}, 0)),
                   mock.patch.object(ops, "vector_top_k_evidence", lambda *a, **k: order.append("vector_top_k") or {"ok": 1}),
                   mock.patch.object(ops, "export_vectors_for", lambda *a, **k: {}),
                   mock.patch.object(ops, "export_label_nodes", lambda *a, **k: {}),
                   mock.patch.object(ops, "pair_set_evidence", lambda *a, **k: order.append("pair_set") or {"union": {}}),
                   mock.patch.object(ops, "largest_answer_evidence", lambda *a, **k: order.append("largest") or {"reads": []}),
                   mock.patch.dict(sys.modules, {"boto3": fake_boto})]
        for p in patches:
            p.start()
        try:
            with redirect_stdout(io.StringIO()):
                code = ops.main(["read-compare", "--plane", "gamma", "--graph", "enceladus", "--evidence-sink", "function", "--evidence-stream", "read-compare/777"])
        finally:
            for p in reversed(patches):
                p.stop()
        return code, order, fake_emit.docs

    def test_the_comparison_is_emitted_before_the_informative_checks_and_the_full_document_at_the_end(self):
        code, order, docs = self.run_main()
        self.assertEqual(code, 0)
        early = [r for r, d in docs.items() if d.get("early_comparison_document")][0]
        i_early = order.index("emit:" + early)
        self.assertLess(order.index("read_compare"), i_early)
        for later in ("read_label_nodes", "vector_top_k", "pair_set", "largest"):
            self.assertLess(i_early, order.index(later), later)
        self.assertEqual(order[-1].startswith("emit:"), True)
        full = [r for r, d in docs.items() if not d.get("early_comparison_document")][0]
        self.assertEqual(docs[full]["early_comparison_emit"]["ok"], True)
        self.assertEqual(docs[full]["early_comparison_emit"]["run_id"], early)
        self.assertRegex(early, r"^[0-9a-f]{32}$")
        self.assertNotEqual(early, full)
        self.assertEqual(docs[early]["parent_run_id"], full)
        self.assertIn("vector_top_k", docs[full])
        self.assertNotIn("vector_top_k", docs[early])

    def test_a_failing_early_emit_is_recorded_and_the_run_goes_on(self):
        code, order, docs = self.run_main(early_fails=True)
        self.assertEqual(code, 0)
        full = [r for r, d in docs.items() if not d.get("early_comparison_document")][0]
        self.assertEqual(docs[full]["early_comparison_emit"]["ok"], False)
        self.assertIn("sink down", docs[full]["early_comparison_emit"]["error"])
        for later in ("vector_top_k", "pair_set", "largest"):
            self.assertIn(later, order)

    def test_when_the_comparison_itself_fails_nothing_early_is_emitted(self):
        code, order, docs = self.run_main(comparison_raises=True)
        self.assertEqual(code, 2)
        self.assertFalse([r for r, d in docs.items() if d.get("early_comparison_document")])

class EngineRefusalText(unittest.TestCase):
    """ENC-TSK-T87-0W: the function's error payload is read as a structure (errorType, errorMessage as they are) and a refusal is decided on the engine's
    message BEFORE ', errCtx:'. The old text path cut the payload at 300 bytes and escaped each single quote (found by the local rehearsal and by the lead)."""

    # the four engine refusals of the DIALECT statements, each with a real-length errCtx (ids of 14 characters) that also holds the words connect and timeout
    REFUSALS = {
        "R02": "Type mismatch: expected List, String, or Null but was Path",
        "R03": "FalkorDB currently only supports shortestPaths in WITH or RETURN clauses",
        "R12": "Type mismatch: expected List, String, or Null but was VecF32",
        "R51": "Unknown function 'elementId'",
    }

    @staticmethod
    def payload(message, error_type="ResponseError"):
        import json as _json
        return _json.dumps({"errorMessage": message, "errorType": error_type, "requestId": "8f3c2d1e-5b7a-4c9d-9e0f-1a2b3c4d5e6f",
                            "stackTrace": ["  File \"/var/task/lambda_function.py\", line 291, in handler\n    out = _result(run(event[\"cypher\"]))\n"]}).encode()

    @staticmethod
    def ctx(i):
        return (", errCtx: MATCH path = shortestPath((a {record_id: 'ENC-TSK-0123456'})-[:RELATES_TO*1..5]-(b {record_id: 'ENC-TSK-6543210'})) "
                "WHERE a.project_id = $project_id AND (connect OR timeout) RETURN path, errCtx2: %s" % ("x" * 120))

    def test_all_four_refusal_messages_with_a_real_length_errctx_are_refusals_through_the_structured_error(self):
        for sid, msg in self.REFUSALS.items():
            exc = ops.function_error_from_payload(self.payload(msg + self.ctx(sid)))
            self.assertIsInstance(exc, ops.GraphFunctionPayloadError)
            self.assertEqual((exc.error_type, exc.error_message), ("ResponseError", msg + self.ctx(sid)))       # as they are: not cut, not escaped
            self.assertTrue(str(exc).startswith("graph function error: ResponseError: "))
            self.assertNotIn("stackTrace", str(exc))
            self.assertTrue(ops.is_engine_refusal(exc.error_message, exc.error_type), sid)
            self.assertTrue(ops.is_engine_refusal(str(exc)), sid)                      # the text path too (no errorType): ResponseError is in the text

    def test_the_message_is_not_cut_at_300_bytes_and_the_refusal_still_reads(self):
        exc = ops.function_error_from_payload(self.payload(self.REFUSALS["R03"] + ", errCtx: " + "y" * 1000))
        self.assertEqual(len(exc.error_message), len(self.REFUSALS["R03"]) + len(", errCtx: ") + 1000)
        self.assertTrue(ops.is_engine_refusal(exc.error_message, exc.error_type))

    def test_a_word_in_the_errctx_decides_nothing(self):
        for word in ("connect", "timeout", "Connection refused", "Query timed out", "throttle"):
            msg = self.REFUSALS["R51"] + ", errCtx: RETURN elementId(n) AS x -- " + word
            exc = ops.function_error_from_payload(self.payload(msg))
            self.assertTrue(ops.is_engine_refusal(exc.error_message, exc.error_type), word)
        # and a refusal marker in the errCtx of a NON-refusal does not make it one
        exc = ops.function_error_from_payload(self.payload("Query timed out, errCtx: Unknown function 'elementId'"))
        self.assertFalse(ops.is_engine_refusal(exc.error_message, exc.error_type))

    def test_a_real_query_timeout_a_down_engine_and_a_lambda_task_timeout_are_not_refusals(self):
        for message, etype in (("Query timed out", "ResponseError"), ("Connection refused", "ConnectionError"),
                               ("Max pending queries exceeded", "ResponseError"), ("2026-12-25T09:00:00Z Task timed out after 25.00 seconds", "Sandbox.Timedout"),
                               ("Unknown function 'elementId'", "ConnectionError")):
            exc = ops.function_error_from_payload(self.payload(message, etype))
            self.assertFalse(ops.is_engine_refusal(exc.error_message, exc.error_type), (message, etype))

    def test_an_error_that_is_not_json_is_the_decoded_text_and_the_head_cut_reads_the_message_only(self):
        exc = ops.function_error_from_payload(b"plain text, not json")
        self.assertNotIsInstance(exc, ops.GraphFunctionPayloadError)
        self.assertEqual(str(exc), "graph function error: plain text, not json")
        self.assertEqual(ops.error_head(ops.function_error_from_payload(self.payload("Index already exists, errCtx: CREATE INDEX"))), "Index already exists")

    def test_the_real_boto_path_raises_the_structured_error(self):
        import sys
        import types

        class Lam:
            def invoke(self, **kw):
                return {"FunctionError": "Unhandled", "Payload": io.BytesIO(EngineRefusalText.payload(EngineRefusalText.REFUSALS["R51"] + EngineRefusalText.ctx("R51")))}
        fake = types.ModuleType("boto3")
        fake.client = lambda *a, **k: Lam()
        saved = sys.modules.get("boto3")
        sys.modules["boto3"] = fake
        try:
            fn = ops.GraphFunction("gamma", "enceladus")
            with self.assertRaises(ops.GraphFunctionPayloadError) as ctx:
                fn._invoke({"op": "query"})
        finally:
            if saved is None:
                sys.modules.pop("boto3", None)
            else:
                sys.modules["boto3"] = saved
        self.assertTrue(ops.is_engine_refusal(ctx.exception.error_message, ctx.exception.error_type))

    def test_the_dialect_check_decides_on_the_structured_error(self):
        class Fn:
            graph = "enceladus"

            def __init__(self, message, etype="ResponseError"):
                self.message, self.etype = message, etype

            def _invoke(self, payload):
                raise ops.function_error_from_payload(EngineRefusalText.payload(self.message, self.etype))
        canon = ops._canon_module()
        listed = ops.read_statements()
        sid = next(i for i, st in listed.items() if st["class"] == "DIALECT")
        good = ops._dialect_rejection(Fn(self.REFUSALS["R03"] + self.ctx("R03")), sid, listed[sid], canon)
        self.assertEqual(good["result"], "rejected_as_expected")
        bad = ops._dialect_rejection(Fn("Query timed out" + self.ctx("R03")), sid, listed[sid], canon)
        self.assertEqual(bad["result"], "not_an_engine_refusal")

    def test_the_other_readers_of_a_function_error_text_look_at_the_head_only(self):
        timeout = ops.function_error_from_payload(self.payload("Query timed out, errCtx: MATCH (n) RETURN n"))
        self.assertTrue(ops._is_engine_timeout(timeout))
        self.assertFalse(ops._is_engine_timeout(ops.function_error_from_payload(self.payload("Unknown function, errCtx: -- Query timed out"))))



if __name__ == "__main__":
    unittest.main()
