"""ENC-TSK-T85-0R: before the second engine is tried, the time the invocation has left is compared with the worst case of the
secondary plus a margin; with less left the secondary is skipped and the record carries the failed marker with its own reason."""
import contextlib
import io
import unittest
from unittest.mock import patch

import graph_repo
import lambda_function as lf
from test_batched_graph_tx_s47_0c import _Store, _img, _rec
from test_dual_write_t85_0c import _Sink

ENV = {"GRAPH_DUAL_WRITE": "on", "GRAPH_DUAL_WRITE_WAIT_S": "5.0"}


class _Context:
    memory_limit_in_mb = "1024"

    def __init__(self, left_ms):
        self.left_ms = left_ms

    def get_remaining_time_in_millis(self):
        if isinstance(self.left_ms, Exception):
            raise self.left_ms
        return self.left_ms


class _NoClockContext:
    memory_limit_in_mb = "1024"


def _run(context, env=ENV):
    sink = _Sink()
    with patch.object(lf, "_get_neo4j_driver", return_value=_Store()), \
            patch.object(lf, "_mark_source_projected", return_value=True), \
            patch.object(lf, "_mark_source_secondary", return_value=True) as smark, \
            patch.object(lf, "compute_embedding_for_record", return_value=None), \
            patch.dict("os.environ", env), \
            patch.object(graph_repo, "sink_from_env", return_value=sink), \
            contextlib.redirect_stdout(io.StringIO()):
        out = lf.handler({"Records": [_rec("1", _img(1))]}, context)
    return out, sink, smark


class TimeGuardTests(unittest.TestCase):
    def test_the_guard_is_worst_case_plus_the_margin(self):
        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=_Sink(), wait_s=5.0)
        self.assertEqual(repo.secondary_guard_ms, 15000.0)  # 5.0 budget + 5.0 read + 2.0 connect + 3.0 margin
        self.assertEqual(graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=_Sink(), wait_s=2.0).secondary_guard_ms, 9000.0)

    def test_with_less_than_the_guard_left_the_second_engine_is_not_called_and_the_record_carries_its_own_reason(self):
        out, sink, smark = _run(_Context(14999))
        self.assertEqual(sink.calls, [])
        self.assertNotIn("batchItemFailures", out)  # the primary outcome is untouched
        self.assertEqual(smark.call_count, 1)
        args = smark.call_args[0]
        self.assertFalse(args[2])  # ok False: the failed marker
        self.assertEqual(args[3], "skipped, no time left")
        self.assertEqual(graph_repo.SKIPPED_NO_TIME, "skipped, no time left")

    def test_with_more_than_the_guard_left_it_behaves_as_before(self):
        out, sink, smark = _run(_Context(15001))
        self.assertTrue(sink.calls)
        self.assertTrue(smark.call_args[0][2])

    def test_a_context_without_a_clock_or_one_that_fails_does_not_stop_the_secondary(self):
        for ctx in (_NoClockContext(), _Context(RuntimeError("no clock"))):
            out, sink, smark = _run(ctx)
            self.assertTrue(sink.calls)
            self.assertNotIn("batchItemFailures", out)

    def test_direct_session_writes_are_guarded_too(self):
        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=_Sink(), wait_s=5.0, time_left_ms=lambda: 1000.0)
        outcomes = []
        repo._on_secondary = outcomes.extend
        repo._replay_session([("MERGE (n:Task {record_id: $r})", {"r": "x"})], "typed relationship record")
        self.assertEqual(repo._sink.calls if hasattr(repo._sink, "calls") else [], [])
        self.assertFalse(outcomes[0].ok)
        self.assertEqual(outcomes[0].error, "skipped, no time left")

    def test_the_falkordb_engine_path_and_the_plain_path_ignore_the_option(self):
        repo = graph_repo.bind_repository(_Store(), time_left_ms=lambda: 1.0)  # plain neo4j: no dual-write, no error
        self.assertIs(type(repo), graph_repo.Neo4jRepository)


if __name__ == "__main__":
    unittest.main()
