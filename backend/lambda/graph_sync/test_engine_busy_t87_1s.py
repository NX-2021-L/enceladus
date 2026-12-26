"""ENC-TSK-T87-1S: GraphEngineBusy (the engine's "Max pending queries exceeded") is a GraphFunctionError, so every path that already
absorbs a failed FalkorDB write keeps its rule: a failed secondary write never fails the primary."""
import io
import json
import unittest

import graph_repo
from test_dual_write_t85_0c import ON, _Sink, _rel_img, _run
from test_batched_graph_tx_s47_0c import _Store, _img, _rec


class _BusySink(_Sink):
    def __call__(self, statements, deadline=None):
        self.calls.append(list(statements))
        raise graph_repo.GraphEngineBusy("the engine refused the statement, its queue is full")


class _Client:
    def __init__(self, mode):
        self.mode = mode
        self.invokes = 0

    def invoke(self, FunctionName, InvocationType, Payload):
        self.invokes += 1
        text = json.dumps({"errorMessage": "Max pending queries exceeded", "errorType": "ResponseError"})
        if self.mode == "function_error":
            return {"FunctionError": "Unhandled", "Payload": io.BytesIO(text.encode())}
        return {"Payload": io.BytesIO(json.dumps({"error": "Max pending queries exceeded"}).encode())}


class EngineBusyDualWriteTests(unittest.TestCase):
    def test_a_busy_secondary_never_changes_the_primary_result(self):
        base_out, base_mark, _ = _run([_rec("1", _img(1))], _Store(), env={})
        out, mark, smark = _run([_rec("1", _img(1))], _Store(), env=ON, sink=_BusySink())
        self.assertEqual(out, base_out)
        self.assertEqual(mark.call_count, base_mark.call_count)
        args = smark.call_args_list[0].args
        self.assertFalse(args[2])
        self.assertIn("queue is full", args[3])

    def test_a_busy_secondary_on_a_relationship_record_never_fails_the_primary(self):
        base, _, _ = _run([_rec("1", _rel_img())], _Store(), env={})
        out, _, _ = _run([_rec("1", _rel_img())], _Store(), env=ON, sink=_BusySink())
        self.assertEqual(out, base)

    def test_the_refusal_is_a_graph_function_error_for_every_caller_that_catches_that_class(self):
        for mode in ("function_error", "body"):
            with self.subTest(mode=mode):
                client = _Client(mode)
                engine = graph_repo.FunctionEngine("fn", "g", client=client)
                with self.assertRaises(graph_repo.GraphFunctionError) as caught:
                    engine.execute("MERGE (n:X {k: 1})")                 # a write: the same class, never a retry here
                self.assertIsInstance(caught.exception, graph_repo.GraphEngineBusy)
                self.assertEqual(client.invokes, 1)                       # one invoke, no retry here (the retry is the function's)

    def test_other_engine_errors_keep_their_classes(self):
        class _Other(_Client):
            def invoke(self, FunctionName, InvocationType, Payload):
                return {"Payload": io.BytesIO(json.dumps({"error": "Query timed out"}).encode())}

        engine = graph_repo.FunctionEngine("fn", "g", client=_Other("body"))
        with self.assertRaises(graph_repo.GraphQueryTimeLimit):
            engine.execute("MATCH (n) RETURN n")


if __name__ == "__main__":
    unittest.main()
