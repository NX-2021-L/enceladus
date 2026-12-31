"""ENC-TSK-V41-0B: a hybrid signal that FAILED is named in the reply (degraded, degraded_signals), and a failed request with nothing to
show answers 503, never a 200 with an empty list. A signal that ran and found nothing is not a failure. The full request handler runs
over the function-backed engine with a fake invoke client."""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402
import test_layer_refusals_t87_1p as base  # noqa: E402

HYBRID = base.CASES["hybrid_with_anchor"]

GRAPH_WALK = "AS path_score"
NODE_FETCH = "n.record_id IN $rids RETURN n"
VECTOR_QUERY = "queryNodes("
KEYWORD_LOAD = "AND id(n) >= $after"


class _Client(base._FakeClient):
    """``fail`` holds statement substrings the engine answers with an error; ``unreachable`` fails every invoke."""

    def __init__(self):
        super().__init__()
        self.fail = set()
        self.unreachable = False

    def invoke(self, FunctionName, InvocationType, Payload):
        if self.unreachable:
            raise ConnectionError("connection refused")
        p = json.loads(Payload)
        cy = p.get("cypher", "")
        if any(needle in cy for needle in self.fail):
            self.calls.append(p)
            return {"Payload": io.BytesIO(json.dumps({"error": "connection to the engine lost"}).encode())}
        return super().invoke(FunctionName, InvocationType, Payload)


class SignalFailures(base._HandlerMixin, unittest.TestCase):

    def _attach_layer(self):
        sys.modules.update(base._stand_in_layer())

    def setUp(self):
        super().setUp()
        self.client = _Client()
        p = mock.patch.object(gr.FunctionEngine, "_lambda", lambda s: self.client)
        p.start()
        self.addCleanup(p.stop)
        saved = dict(lf._KW_STATE)
        lf._KW_STATE.update({"index": None, "checked_at": 0.0})
        self.addCleanup(lf._KW_STATE.update, saved)

    def unavailable(self, status, body):
        self.assertEqual(status, 503, body)
        envelope = body.get("error_envelope") or {}
        self.assertEqual(envelope.get("code"), "GRAPH_UNAVAILABLE", body)
        self.assertTrue(envelope.get("retryable"), body)
        self.assertNotIn("nodes", body)

    def test_a_healthy_search_carries_no_marker(self):
        status, body = self.call(*HYBRID)
        self.assertEqual(status, 200, body)
        self.assertNotIn("degraded", body)
        self.assertNotIn("degraded_signals", body)

    def test_an_unreachable_engine_is_a_503(self):
        self.client.unreachable = True
        self.unavailable(*self.call(*HYBRID))

    def test_nodes_that_cannot_be_read_are_a_503_not_an_empty_list(self):
        self.client.fail = {NODE_FETCH}
        self.unavailable(*self.call(*HYBRID))

    def test_every_signal_failed_is_a_503(self):
        self.client.fail = {GRAPH_WALK, VECTOR_QUERY, KEYWORD_LOAD}
        with mock.patch.object(lf, "_hybrid_keyword_ranks", side_effect=RuntimeError("engine gone")):
            self.unavailable(*self.call(*HYBRID))

    def test_a_failed_graph_signal_is_named(self):
        self.client.fail = {GRAPH_WALK}
        status, body = self.call(*HYBRID)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["nodes"], body)
        self.assertEqual((body.get("degraded"), body.get("degraded_signals")), (True, ["graph"]), body)
        self.assertFalse(body["signal_availability"]["graph"])

    def test_a_failed_vector_signal_is_named_and_unavailable(self):
        self.client.fail = {VECTOR_QUERY}
        status, body = self.call(*HYBRID)
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("degraded_signals"), ["vector"], body)
        self.assertFalse(body["signal_availability"]["vector"])

    def test_one_failed_vector_label_is_named_and_the_others_still_rank(self):
        self.client.fail = {"queryNodes('Plan'"}
        status, body = self.call(*HYBRID)
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("degraded_signals"), ["vector"], body)
        self.assertTrue(body["signal_availability"]["vector"])

    def test_a_missing_vector_index_is_not_a_failure(self):
        def missing(*_a, **_k):
            raise ValueError("no vector index on Task.embedding")

        with mock.patch.object(gr._FunctionRepositoryMixin, "vector_search", missing):
            status, body = self.call(*HYBRID)
        self.assertEqual(status, 200, body)
        self.assertNotIn("degraded", body)

    def test_an_embedding_that_cannot_be_computed_is_named(self):
        with mock.patch.object(lf, "_compute_query_embedding", return_value=None):
            status, body = self.call(*base.CASES["hybrid"])
        self.assertIn(status, (200, 503), body)
        if status == 200:
            self.assertIn("vector", body.get("degraded_signals", []), body)

    def test_the_graph_deadline_is_named(self):
        def slow(*_a, **_k):
            import time
            time.sleep(0.5)
            return []

        with mock.patch.object(lf, "_GRAPH_SIGNAL_DEADLINE_S", 0.05), \
                mock.patch.object(lf, "_hybrid_graph_ranks_cypher_fallback", side_effect=slow):
            status, body = self.call(*HYBRID)
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("degraded_signals"), ["graph"], body)

    def test_a_driver_that_cannot_be_rebuilt_is_a_503_not_a_bad_request(self):
        with mock.patch.object(lf, "_ensure_live_driver", return_value=None):
            self.unavailable(*self.call(*HYBRID))


# The mixin's own handler tests are covered in their own module.
for _name in [n for n in dir(base._HandlerMixin) if n.startswith("test_")]:
    setattr(SignalFailures, _name, None)

if __name__ == "__main__":
    unittest.main()
