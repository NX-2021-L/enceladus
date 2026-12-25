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
    """Found by the local rehearsal of read-compare: GraphFunction puts the function's error payload into the message as the repr of BYTES, which writes
    each single quote as backslash-quote, so the refusal of elementId (R51, R52) was read as 'not an engine refusal' and the run could not pass."""

    def test_the_refusal_text_as_the_real_invoke_path_writes_it_is_an_engine_refusal(self):
        raw = b'{"errorMessage": "ResponseError: Unknown function \'elementId\'", "errorType": "ResponseError"}'
        text = f"RuntimeError: {RuntimeError(f'graph function error: {raw[:300]!r}')}"
        self.assertIn("\\'elementId\\'", text)                                   # the quotes really are escaped in this text
        self.assertTrue(ops.is_engine_refusal(text))

    def test_a_timeout_or_a_down_engine_is_still_not_a_refusal(self):
        raw = b'{"errorMessage": "ResponseError: Unknown function \'elementId\' Query timed out"}'
        self.assertFalse(ops.is_engine_refusal(f"RuntimeError: graph function error: {raw!r}"))
        self.assertFalse(ops.is_engine_refusal("RuntimeError: graph function error: b'{\"errorMessage\": \"Connection refused\"}'"))



if __name__ == "__main__":
    unittest.main()
