"""ENC-TSK-T87-1S: a busy graph engine must fail honestly. On gamma the engine refused statements with "Max pending queries exceeded" and
the searches came back as 200 with success true but short (no nodes, no graph signal, a silently changed query vector). Here the full
request handler runs over a FunctionEngine with a fake invoke client that refuses chosen statements, with a stand-in of io-kit's layer
(always runs) and with the layer's real source when IOKIT_LAYER_SRC names it. The module version and the vector index list are kept per
container (at most 5 minutes), which the invoke counts of a first and a second call show."""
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

BUSY_TEXT = "Max pending queries exceeded"
HYBRID = base.CASES["hybrid_with_anchor"]
PLAIN = base.CASES["hybrid"]


class _BusyClient(base._FakeClient):
    """The fake graph function, refusing the statements a test names: ``refuse`` maps a statement substring to the way the refusal
    arrives ("function_error": FunctionError text as on gamma; "body": an error body) and, with ``times``, how often."""

    def __init__(self):
        super().__init__()
        self.refuse = {}
        self.health_refuse = 0
        self.broken_index = set()        # labels whose index the engine reports as missing in queryNodes
        self.indexed = set(base.LABELS)  # labels listed by db.indexes()

    def _answer(self, p):
        cy = p.get("cypher", "")
        if p.get("op") == "health":
            if self.health_refuse:
                self.health_refuse -= 1
                return self._refusal("function_error")
            return None
        for needle, rule in list(self.refuse.items()):
            if needle in cy:
                mode, times = rule
                if times is not None:
                    if times <= 0:
                        continue
                    self.refuse[needle] = (mode, times - 1)
                return self._refusal(mode)
        if "queryNodes" in cy:
            label = cy.split("queryNodes('", 1)[1].split("'", 1)[0]
            if label in self.broken_index:
                return {"Payload": io.BytesIO(json.dumps({"error": f"Unable to find an index for label {label}"}).encode())}
        return None

    @staticmethod
    def _refusal(mode):
        if mode == "body":
            return {"Payload": io.BytesIO(json.dumps({"error": BUSY_TEXT}).encode())}
        text = json.dumps({"errorMessage": BUSY_TEXT, "errorType": "ResponseError"})
        return {"FunctionError": "Unhandled", "Payload": io.BytesIO(text.encode())}

    def _rows(self, cy, params):
        if "db.indexes()" in cy:
            return [{"label": lb, "properties": ["embedding"], "types": {"embedding": ["VECTOR"]}} for lb in sorted(self.indexed)]
        return super()._rows(cy, params)

    def invoke(self, FunctionName, InvocationType, Payload):
        p = json.loads(Payload)
        answer = self._answer(p)
        if answer is not None:
            self.calls.append(p)
            return answer
        return super().invoke(FunctionName, InvocationType, Payload)


SITES = {
    "bulk node fetch": "n.record_id IN $rids RETURN n",
    "anchor degree": "count(r) AS degree",
    "anchor embedding": "a.embedding AS embedding",
    "vector arm query": "queryNodes('Task'",
    "vector index list": "db.indexes()",
    "cypher fallback": "AS path_score",
    "keyword index load": "AND id(n) >= $after",
    "pathway walk": "shortestPath((anchor)",
}


class _Mixin(base._HandlerMixin):
    def setUp(self):
        super().setUp()
        self.client = _BusyClient()               # replaces the base fake before the first request; patched in by the base setUp
        for p in (mock.patch.object(gr.FunctionEngine, "_lambda", lambda s: self.client),):
            p.start()
            self.addCleanup(p.stop)

    def invokes(self, case):
        before = len(self.client.calls)
        status, body = self.call(*case)
        self.assertEqual(status, 200, body)
        return [p for p in self.client.calls[before:]]

    @staticmethod
    def kinds(calls):
        out = {}
        for p in calls:
            cy = p.get("cypher", "") if p.get("op") != "health" else "HEALTH"
            k = ("health" if cy == "HEALTH" else "index list" if "db.indexes()" in cy else "vector query" if "queryNodes" in cy
                 else "keyword page" if "id(n) >= $after" in cy else "statement")
            out[k] = out.get(k, 0) + 1
        return out

    # ---- the refusal at every site ----
    def test_a_refusal_at_each_site_answers_503_graph_busy_never_a_200(self):
        for site, needle in SITES.items():
            for mode in ("function_error", "body"):
                with self.subTest(site=site, mode=mode):
                    self.client.refuse = {needle: (mode, None)}
                    base_kw = dict(lf._KW_STATE)
                    lf._KW_STATE.update({"index": None, "checked_at": 0.0})
                    lf._PATH_ALLOWLIST_CACHE.clear()
                    gr_driver = lf._neo4j_driver
                    if gr_driver is not None:                       # a fresh container for each site
                        lf._neo4j_driver = None
                    status, body = self.call(*HYBRID)
                    self.assertEqual(status, 503, f"{site}: {status} {body}")
                    env = body.get("error_envelope") or {}
                    self.assertEqual(env.get("code"), "GRAPH_BUSY", body)
                    self.assertTrue(env.get("retryable"), body)
                    self.assertNotIn("nodes", {k for k, v in body.items() if v})
                    lf._KW_STATE.update(base_kw)

    def test_the_graph_task_of_the_signal_pool_passes_the_refusal(self):
        with mock.patch.object(lf, "_hybrid_graph_ranks_cypher_fallback", side_effect=gr.GraphEngineBusy("queue full")):
            status, body = self.call(*HYBRID)
        self.assertEqual((status, (body.get("error_envelope") or {}).get("code")), (503, "GRAPH_BUSY"), body)

    def test_a_value_error_raised_from_the_refusal_still_answers_graph_busy(self):
        # the layer words a refused vector query as ValueError("no vector index on X.embedding: ...") from the refusal
        def worded(*_a, **_k):
            try:
                raise gr.GraphEngineBusy("the engine's queue is full")
            except gr.GraphEngineBusy as busy:
                raise ValueError("no vector index on Task.embedding: queue full") from busy

        with mock.patch.object(gr._FunctionRepositoryMixin, "vector_search", worded):
            status, body = self.call(*HYBRID)
        self.assertEqual((status, (body.get("error_envelope") or {}).get("code")), (503, "GRAPH_BUSY"), body)
        self.assertTrue(body["error_envelope"]["retryable"])
        # a ValueError that was NOT raised from the refusal stays a swallowed missing label (as before)
        def plain(*_a, **_k):
            raise ValueError("no vector index on Task.embedding")

        with mock.patch.object(gr._FunctionRepositoryMixin, "vector_search", plain):
            self.assertEqual(self.call(*HYBRID)[0], 200)

    def test_neighbors_path_traversal_and_keyword_answer_503_graph_busy_too(self):
        for name, needle in (("neighbors", "path_lists"), ("path", "db.relationshipTypes"), ("traversal", "RETURN DISTINCT id(n) AS nid"),
                             ("keyword", "nbrs")):
            with self.subTest(search=name):
                lf._PATH_ALLOWLIST_CACHE.clear()
                self.client.refuse = {needle: ("function_error", None)}
                status, body = self.call(*base.CASES[name])
                self.assertEqual((status, (body.get("error_envelope") or {}).get("code")), (503, "GRAPH_BUSY"), f"{name}: {body}")

    def test_every_other_error_is_not_graph_busy(self):
        # A different engine error at the bulk node fetch is not the busy refusal. ENC-TSK-V41-0B: it is no longer swallowed into a 200 either.
        self.client.refuse = {SITES["bulk node fetch"]: ("body", None)}
        with mock.patch.object(gr, "ENGINE_BUSY_TEXT", "a text no reply contains"):
            status, body = self.call(*HYBRID)
        self.assertEqual((status, (body.get("error_envelope") or {}).get("code")), (503, "GRAPH_UNAVAILABLE"), body)

    def test_the_refusal_is_recognised_through_the_layers_wording(self):
        busy = gr.GraphEngineBusy("queue full")
        wrapped = ValueError("no vector index on Task.embedding: ...")
        wrapped.__cause__ = busy
        self.assertTrue(gr.is_engine_busy(busy) and gr.is_engine_busy(wrapped))
        self.assertFalse(gr.is_engine_busy(ValueError("no vector index on Task.embedding")))
        self.assertTrue(issubclass(gr.GraphEngineBusy, gr.GraphFunctionError))
        self.assertTrue(gr.engine_busy('{"errorMessage": "Max pending queries exceeded"}') and not gr.engine_busy("Query timed out"))

    # ---- the module version and the index list are kept per container ----
    def test_the_invokes_of_a_first_and_a_second_call(self):
        first_anchored = self.kinds(self.invokes(HYBRID))
        second_anchored = self.kinds(self.invokes(HYBRID))
        first_plain = self.kinds(self.invokes(PLAIN))
        second_plain = self.kinds(self.invokes(PLAIN))
        # first call of the container: one health, ONE index list (not one per label), 6 vector queries; second call: none of the two
        self.assertEqual(first_anchored, {"health": 1, "index list": 1, "vector query": 6, "keyword page": 1, "statement": 5}, first_anchored)
        self.assertEqual(second_anchored, {"vector query": 6, "statement": 5}, second_anchored)
        self.assertEqual(first_plain, {"vector query": 6, "statement": 1}, first_plain)           # the container is warm from above
        self.assertEqual(second_plain, {"vector query": 6, "statement": 1}, second_plain)

    def test_the_invokes_of_a_plain_search_on_a_cold_container(self):
        self.assertEqual(self.kinds(self.invokes(PLAIN)), {"health": 1, "index list": 1, "vector query": 6, "keyword page": 1, "statement": 1})

    def test_ranks_are_unchanged_by_what_is_kept(self):
        first = self.call(*HYBRID)[1]
        second = self.call(*HYBRID)[1]
        strip = lambda b: [(n["record_id"], n.get("_final_rank"), n.get("_fused_score")) for n in b["nodes"]]  # noqa: E731
        self.assertEqual(strip(first), strip(second))
        self.assertTrue(first["nodes"])

    def test_the_kept_values_are_read_again_after_five_minutes(self):
        self.invokes(HYBRID)
        clock = [gr.time.monotonic()]
        with mock.patch.object(gr.time, "monotonic", lambda: clock[0]):
            self.client.calls.clear()
            clock[0] += 100
            self.assertNotIn("index list", self.kinds(self.invokes(HYBRID)))
            clock[0] += 250                                                          # 350 s since the read, past the 300 s
            kinds = self.kinds(self.invokes(HYBRID))
        self.assertEqual((kinds.get("index list"), kinds.get("health")), (1, 1), kinds)

    def test_an_index_rebuilt_within_the_five_minutes_is_seen(self):
        self.invokes(HYBRID)
        # the engine drops and rebuilds the Task index: its query says there is no index; the kept list is forgotten
        self.client.broken_index = {"Task"}
        with_error = self.kinds(self.invokes(HYBRID))
        self.client.broken_index = set()
        after = self.kinds(self.invokes(HYBRID))
        # the list is read again ONCE after the error (by the label queries that follow it in the same call, or by the next call), then kept
        self.assertEqual(with_error.get("index list", 0) + after.get("index list", 0), 1, (with_error, after))
        body = self.call(*HYBRID)[1]
        self.assertTrue(body["signal_availability"]["vector"])
        self.assertIn("Task", {lb for n in body["nodes"] for lb in n.get("_labels", [])})   # the rebuilt Task index answers again
        # an index created after the kept list was read: the pair is absent from it, ONE fresh read finds it
        self.client.indexed = set(base.LABELS) - {"Plan"}
        clock = [gr.time.monotonic() + 400]                                           # the kept list is past 5 minutes: read without Plan
        with mock.patch.object(gr.time, "monotonic", lambda: clock[0]):
            self.invokes(HYBRID)
            self.client.indexed = set(base.LABELS)
            clock[0] += 10
            kinds = self.kinds(self.invokes(HYBRID))
        self.assertEqual(kinds.get("index list"), 1, kinds)
        self.assertEqual(self.kinds(self.invokes(HYBRID)).get("index list"), None)    # and Plan is in the kept list now

    def test_a_failed_or_refused_read_is_never_kept(self):
        engine = gr.open_repository({}).driver
        self.client.health_refuse = 1
        with self.assertRaises(gr.GraphEngineBusy):
            engine.module_version()
        self.assertEqual(engine.module_version(), 60003)                              # read again, not kept
        self.client.refuse = {"db.indexes()": ("function_error", 1)}
        with self.assertRaises(gr.GraphEngineBusy):
            engine.vector_index_pairs()
        pairs, read_now = engine.vector_index_pairs()
        self.assertTrue(read_now and ("Task", "embedding") in pairs)
        pairs, read_now = engine.vector_index_pairs()
        self.assertFalse(read_now)


class StandInLayerBusyTests(_Mixin, unittest.TestCase):
    def _attach_layer(self):
        sys.modules.update(base._stand_in_layer())


class RealLayerBusyTests(_Mixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (base.REAL_SRC and os.path.isdir(os.path.join(base.REAL_SRC, "iokit_graph"))):
            raise unittest.SkipTest("IOKIT_LAYER_SRC does not name io-kit's layer source (the stand-in tests always run)")

    def _attach_layer(self):
        sys.path.insert(0, base.REAL_SRC)


if __name__ == "__main__":
    unittest.main()
