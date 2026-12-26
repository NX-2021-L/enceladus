"""ENC-TSK-T87-2A: node reads whose answer drops the embedding anyway (_node_to_dict) ask the graph function to leave it out of the reply.

Through the FULL request handler over a FunctionEngine with a fake invoke client, stand-in layer always and the layer's real source where
IOKIT_LAYER_SRC names it:
  * the field omit_properties is sent ONLY by those reads (traversal and keyword node chunks, neighbors), never by the others (hybrid reads the
    vectors for corroboration; ids, edges, laplacian, sheaf and the health call send none);
  * the answer is the SAME whether the function honours the field (new function), ignores it (an old function) or the field is never sent;
  * both release orders are safe (the old-function class below is a new caller against an old function; a function without the field is the other order);
  * a FunctionEngine sends the field only when names are given: otherwise the request is byte for byte what it was."""
import copy
import io
import json
import unittest

import test_layer_refusals_t87_1p as base
from test_layer_refusals_t87_1p import _FakeClient, _HandlerMixin, CASES

import graph_repo as gr
import lambda_function as lf


def _strip(v, names, omitted):
    """What the new function does: node values lose the named properties and say which they had."""
    if isinstance(v, list):
        return [_strip(x, names, omitted) for x in v]
    if isinstance(v, dict):
        if v.get("$graph") == "node":
            props = v.get("properties") or {}
            gone = sorted(k for k in props if k in names)
            out = dict(v, properties={k: x for k, x in props.items() if k not in names})
            if gone:
                out["omitted"] = gone
            return out
        return {k: _strip(x, names, omitted) for k, x in v.items()}
    return v


class OmitClient(_FakeClient):
    """mode "honor": a new function; "ignore": an old function (the field is unknown and unused); the payloads are all kept."""

    def __init__(self, mode):
        super().__init__()
        self.mode = mode

    def invoke(self, FunctionName, InvocationType, Payload):
        resp = super().invoke(FunctionName, InvocationType, Payload)
        p = json.loads(Payload)
        if self.mode == "honor" and p.get("omit_properties"):
            body = json.loads(resp["Payload"].read())
            body["rows"] = _strip(body.get("rows"), set(p["omit_properties"]), None)
            return {"Payload": io.BytesIO(json.dumps(body).encode())}
        return resp


def _without_time(body):
    body = copy.deepcopy(body)
    body.pop("duration_ms", None)
    return body


class _Cases(_HandlerMixin):
    mode = "honor"

    def setUp(self):
        super().setUp()
        self.client = OmitClient(self.mode)
        from unittest import mock
        p = mock.patch.object(gr.FunctionEngine, "_lambda", lambda s: self.client)
        p.start()
        self.addCleanup(p.stop)

    def sent_with_field(self):
        return [p for p in self.client.calls if p.get("omit_properties")]

    def test_only_the_node_reads_whose_embedding_is_dropped_send_the_field(self):
        wanted = {"traversal": "id(n) IN $ids RETURN id(n) AS nid, n", "keyword": "id(n) IN $ids RETURN id(n) AS nid, n", "neighbors": "path_lists"}
        for name, (path, qs) in CASES.items():
            self.client.calls.clear()
            status, body = self.call(path, qs)
            self.assertEqual(status, 200, (name, body))
            sent = self.sent_with_field()
            if name in wanted:
                self.assertTrue(sent, name)
                for p in sent:
                    self.assertEqual(p["omit_properties"], ["embedding"])
                    self.assertIn(wanted[name], p["cypher"], (name, p["cypher"]))
                    if name != "neighbors":                                      # neighbors reads through a session, as it always did
                        self.assertTrue(p.get("read_only"))
            else:
                self.assertEqual(sent, [], f"{name}: a read that may use the vector sent the field")

    def test_the_answer_is_the_same_whether_the_function_honours_ignores_or_is_never_asked(self):
        answers = {}
        for name in ("traversal", "keyword", "neighbors"):
            status, body = self.call(*CASES[name])
            self.assertEqual(status, 200, body)
            answers[name] = _without_time(body)
            for node in body["nodes"]:
                self.assertNotIn("embedding", node)                              # as before: the answer never carried it
        other = "ignore" if self.mode == "honor" else "honor"
        self.client = OmitClient(other)
        for name in ("traversal", "keyword", "neighbors"):
            status, body = self.call(*CASES[name])
            self.assertEqual(_without_time(body), answers[name], name)
        # the field never sent: the engine outside the block (a plain read) asks nothing of the function
        self.client = OmitClient("honor")
        fe = gr.function_engine_from_env()
        fe.query("MATCH (n) RETURN n", {}, read_only=True)
        self.assertEqual([c for c in self.client.calls if c.get("op") == "query" and "omit_properties" in c], [])
        with fe.omitting("embedding"):
            fe.query("MATCH (n) RETURN n", {}, read_only=True)
        fe.query("MATCH (n) RETURN n", {}, read_only=True)                         # the block ended: back to nothing
        sent = [("omit_properties" in c) for c in self.client.calls if c.get("op") == "query"]
        self.assertEqual(sent, [False, True, False])
        fe.query("MATCH (n) RETURN n", {}, read_only=True, omit_properties=["embedding"])
        self.assertTrue(self.client.calls[-1].get("omit_properties") == ["embedding"])

    def test_a_node_that_lost_a_property_keeps_that_fact_on_its_value(self):
        if self.mode == "ignore":
            self.skipTest("an old function never omits")
        fe = gr.function_engine_from_env()
        with fe.omitting("embedding"):
            rows = fe.query("MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, n", {"ids": [1, 2]}, read_only=True)
        by = {r["nid"]: r["n"] for r in rows}
        self.assertNotIn("embedding", by[1])
        self.assertEqual(getattr(by[1], "omitted_properties", None), ["embedding"])


class StandInOmitTests(_Cases, unittest.TestCase):
    def _attach_layer(self):
        base.sys.modules.update(base._stand_in_layer())


class OldFunctionStandInTests(StandInOmitTests):
    mode = "ignore"


class RealLayerOmitTests(_Cases, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (base.REAL_SRC and base.os.path.isdir(base.os.path.join(base.REAL_SRC, "iokit_graph"))):
            raise unittest.SkipTest("IOKIT_LAYER_SRC does not name io-kit's layer source")

    def _attach_layer(self):
        base.sys.path.insert(0, base.REAL_SRC)


if __name__ == "__main__":
    unittest.main()
