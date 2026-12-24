"""ENC-TSK-T85-0C: dual-write behind a setting; the secondary never changes the primary outcome.

Run: python3 -m pytest test_dual_write_t85_0c.py -q
"""
import contextlib
import os
import io
import json
import time
import unittest
from unittest.mock import MagicMock, patch

import graph_repo
import lambda_function as lf
from test_batched_graph_tx_s47_0c import _Ctx, _Store, _img, _rec


class _Sink:
    def __init__(self, fail=False, delay=0.0):
        self.calls = []
        self.fail = fail
        self.delay = delay

    def __call__(self, statements, deadline=None):
        self.calls.append(list(statements))
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise RuntimeError("secondary down")


def _run(records, store, env=None, sink=None):
    buf = io.StringIO()
    env = env or {}
    with patch.object(lf, "_get_neo4j_driver", return_value=store), \
            patch.object(lf, "_mark_source_projected", return_value=True) as mark, \
            patch.object(lf, "_mark_source_secondary", return_value=True) as smark, \
            patch.object(lf, "compute_embedding_for_record", return_value=None), \
            patch.dict("os.environ", env), \
            patch.object(graph_repo, "sink_from_env", return_value=sink), \
            contextlib.redirect_stdout(buf):
        out = lf.handler({"Records": records}, _Ctx())
    return out, mark, smark


ON = {"GRAPH_DUAL_WRITE": "on"}


class DualWriteTests(unittest.TestCase):
    def test_off_by_default_no_secondary_and_plain_repository(self):
        sink = _Sink()
        out, mark, smark = _run([_rec("1", _img(1))], _Store(), env={}, sink=sink)
        self.assertNotIn("batchItemFailures", out)
        self.assertEqual(sink.calls, [])
        smark.assert_not_called()
        repo = graph_repo.bind_repository(_Store())
        self.assertIs(type(repo), graph_repo.Neo4jRepository)

    def test_the_template_stage_dual_write_means_neo4j_primary_with_the_replay_on(self):
        env = {"GRAPH_ENGINE": "dual-write", "FALKORDB_FUNCTION_NAME": "enceladus-graph-gamma-fn",
               "GRAPH_DUAL_WRITE_GRAPH": "g"}
        with patch.dict("os.environ", env):
            os.environ.pop("GRAPH_DUAL_WRITE", None)
            self.assertTrue(graph_repo.dual_write_enabled())
            graph_repo.require_driver()  # the stage must not be refused as an unknown engine
            repo = graph_repo.bind_repository(_Store())
            self.assertIs(type(repo), graph_repo.DualWriteNeo4jRepository)
            self.assertEqual(repo.engine_name, "neo4j")
            self.assertIsNotNone(graph_repo.sink_from_env())  # the function name comes from FALKORDB_FUNCTION_NAME

    def test_stage_dual_write_without_a_graph_name_is_off_not_an_error(self):
        env = {"GRAPH_ENGINE": "dual-write", "FALKORDB_FUNCTION_NAME": "fn"}
        with patch.dict("os.environ", env):
            os.environ.pop("GRAPH_DUAL_WRITE_GRAPH", None)
            self.assertIs(type(graph_repo.bind_repository(_Store())), graph_repo.Neo4jRepository)

    def test_stage_neo4j_and_unset_stay_plain(self):
        for v in ("neo4j", ""):
            with patch.dict("os.environ", {"GRAPH_ENGINE": v}):
                os.environ.pop("GRAPH_DUAL_WRITE", None)
                self.assertFalse(graph_repo.dual_write_enabled())
                self.assertIs(type(graph_repo.bind_repository(_Store())), graph_repo.Neo4jRepository)

    def test_explicit_off_values(self):
        for v in ("off", "", "no", "0"):
            with patch.dict("os.environ", {"GRAPH_DUAL_WRITE": v}):
                self.assertFalse(graph_repo.dual_write_enabled())

    def test_on_without_a_function_stays_plain(self):
        with patch.dict("os.environ", ON), patch.object(graph_repo, "sink_from_env", return_value=None):
            self.assertIs(type(graph_repo.bind_repository(_Store())), graph_repo.Neo4jRepository)

    def test_on_replays_each_committed_record_after_the_primary(self):
        sink = _Sink()
        store = _Store()
        out, mark, smark = _run([_rec(str(i), _img(i)) for i in (1, 2)], store, env=ON, sink=sink)
        self.assertNotIn("batchItemFailures", out)
        self.assertEqual(len(sink.calls), 2)
        self.assertTrue(all(len(c) >= 1 for c in sink.calls))
        self.assertEqual(mark.call_count, 2)  # primary marker unchanged
        self.assertEqual([c.args[2] for c in smark.call_args_list], [True, True])
        primary_queries = [q for q, _ in store.queries]
        self.assertTrue(primary_queries)

    def test_secondary_failure_never_changes_the_primary_result(self):
        base_out, base_mark, _ = _run([_rec("1", _img(1))], _Store(), env={})
        sink = _Sink(fail=True)
        out, mark, smark = _run([_rec("1", _img(1))], _Store(), env=ON, sink=sink)
        self.assertEqual(out, base_out)
        self.assertEqual(mark.call_count, base_mark.call_count)
        self.assertEqual(len(sink.calls), 1)
        args = smark.call_args_list[0].args
        self.assertFalse(args[2])
        self.assertIn("secondary down", args[3])

    def test_failed_primary_record_is_not_replayed(self):
        sink = _Sink()
        store = _Store(fail_batch=True, fail_rid="ENC-TSK-2")
        out, _, smark = _run([_rec("1", _img(1)), _rec("2", _img(2))], store, env=ON, sink=sink)
        self.assertEqual(len(out.get("batchItemFailures", [])), 1)
        self.assertEqual(len(sink.calls), 1)
        self.assertEqual(smark.call_count, 1)

    def test_wait_is_bounded_and_overflow_is_a_failed_marker(self):
        outcomes = []
        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=_Sink(delay=0.05), wait_s=0.01,
                                                   on_secondary=outcomes.extend)
        recs = []
        for i in range(3):
            r = repo.begin_record(("Task", f"ENC-TSK-{i}"))
            r.capture().run("RETURN 1")
            recs.append(r)
            repo.stage(r)
        repo.flush()
        self.assertEqual([o.ok for o in outcomes], [True, False, False])
        self.assertEqual(outcomes[1].error, "secondary wait exceeded")

    def test_marker_callback_failure_is_swallowed(self):
        def boom(_):
            raise RuntimeError("cb")

        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=_Sink(), on_secondary=boom)
        r = repo.begin_record(("Task", "ENC-TSK-1"))
        r.capture().run("RETURN 1")
        repo.stage(r)
        repo.flush()  # must not raise

    def test_no_secondary_marker_attrs_re_trigger_the_consumer(self):
        old = {"project_id": {"S": "p"}, "record_id": {"S": "task#X"}, "status": {"S": "open"}}
        new = dict(old, secondary_projection_status={"S": "projected"},
                   secondary_projected_version_seq={"N": "5"}, t_secondary_projected={"N": "9"},
                   write_kind={"S": "marker"})
        self.assertTrue(lf._projection_only_diff(old, new))
        new2 = dict(new, status={"S": "closed"})
        self.assertFalse(lf._projection_only_diff(old, new2))

    def test_secondary_marker_conditional_update_shapes(self):
        ddb = MagicMock()
        img = {"project_id": {"S": "enceladus"}, "record_id": {"S": "task#ENC-TSK-1"}}
        self.assertTrue(lf._mark_source_secondary(img, 7, True, ddb=ddb))
        kw = ddb.update_item.call_args.kwargs
        self.assertIn("secondary_projected_version_seq = :v", kw["UpdateExpression"])
        self.assertNotIn("projection_status = ", kw["UpdateExpression"].replace("secondary_projection_status", ""))
        self.assertNotIn("projected_version_seq = :v",
                         kw["UpdateExpression"].replace("secondary_projected_version_seq", ""))
        self.assertTrue(lf._mark_source_secondary(img, 7, False, "boom", ddb=ddb))
        kw = ddb.update_item.call_args.kwargs
        self.assertEqual(kw["ExpressionAttributeValues"][":p"], {"S": "failed"})
        self.assertNotIn("secondary_projected_version_seq = :v", kw["UpdateExpression"])
        ddb.update_item.side_effect = RuntimeError("ddb")
        self.assertFalse(lf._mark_source_secondary(img, 7, True, ddb=ddb))  # never raises

    def test_embedding_set_is_rewritten_to_vecf32_for_the_secondary_only(self):
        q = "MATCH (n:Task {record_id: $rid}) SET n.embedding = $embedding,     n.embedding_text_hash = $hash"
        out = graph_repo.to_secondary_dialect(q)
        self.assertIn("n.embedding = vecf32($embedding)", out)
        self.assertIn("n.embedding_text_hash = $hash", out)
        plain = "MERGE (n:Task {record_id: $rid}) SET n += $props"
        self.assertEqual(graph_repo.to_secondary_dialect(plain), plain)
        client = MagicMock()
        client.invoke.return_value = {"StatusCode": 200}
        graph_repo.lambda_invoke_sink("fn", "g", client=client)([(q, {"rid": "X", "embedding": [0.1], "hash": "h"})])
        sent = json.loads(client.invoke.call_args.kwargs["Payload"])
        self.assertIn("vecf32($embedding)", sent["cypher"])

    def test_a_slow_sink_with_three_statements_stops_at_the_budget(self):
        class _SlowClient:
            def __init__(self):
                self.n = 0

            def invoke(self, **kw):
                self.n += 1
                time.sleep(0.06)
                return {"StatusCode": 200}

        c = _SlowClient()
        sink = graph_repo.lambda_invoke_sink("fn", "g", client=c)
        stmts = [("MERGE (a)", {}), ("MERGE (b)", {}), ("MERGE (c)", {})]
        with self.assertRaises(graph_repo.SecondaryBudgetExceeded):
            sink(stmts, time.perf_counter() + 0.08)
        self.assertEqual(c.n, 2)  # the third statement was never sent: budget plus one call, not three calls

    def test_a_record_cut_off_midway_is_marked_failed_and_later_records_are_not_sent(self):
        class _Client:
            n = 0

            def invoke(self, **kw):
                _Client.n += 1
                time.sleep(0.05)
                return {"StatusCode": 200}

        outs = []
        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=graph_repo.lambda_invoke_sink(
            "fn", "g", client=_Client()), wait_s=0.07, on_secondary=outs.extend)
        for i in range(3):
            r = repo.begin_record(("Task", f"ENC-TSK-{i}"))
            for q in ("RETURN 1", "RETURN 2", "RETURN 3"):
                r.capture().run(q)
            repo.stage(r)
        repo.flush()
        self.assertEqual([o.ok for o in outs], [False, False, False])
        self.assertIn("inside a record", outs[0].error)
        self.assertEqual(outs[1].error, "secondary wait exceeded")
        self.assertLessEqual(_Client.n, 3)

    def test_the_sink_never_retries_and_its_read_timeout_is_the_wait(self):
        seen = {}

        class _Cfg:
            pass

        def fake_client(service, config=None, **kw):
            seen["config"] = config
            return MagicMock(invoke=MagicMock(return_value={"StatusCode": 200}))

        with patch("boto3.client", fake_client):
            graph_repo.lambda_invoke_sink("fn", "g", call_timeout_s=1.5)([("RETURN 1", {})])
        cfg = seen["config"]
        self.assertEqual(cfg.retries, {"total_max_attempts": 1})
        self.assertEqual(cfg.read_timeout, 1.5)
        self.assertLessEqual(cfg.connect_timeout, 2.0)

    def test_the_env_sink_takes_its_read_timeout_from_the_wait_setting(self):
        env = {"GRAPH_DUAL_WRITE_FUNCTION": "fn", "GRAPH_DUAL_WRITE_GRAPH": "g", "GRAPH_DUAL_WRITE_WAIT_S": "1.0"}
        with patch.dict("os.environ", env), patch.object(graph_repo, "lambda_invoke_sink") as mk:
            graph_repo.sink_from_env()
        self.assertEqual(mk.call_args.kwargs["call_timeout_s"], 1.0)

    def test_the_deadline_handed_to_the_sink_is_the_remaining_budget(self):
        got = {}

        def sink(statements, deadline=None):
            got["d"] = deadline

        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=sink, wait_s=2.0)
        t0 = time.perf_counter()
        r = repo.begin_record(("Task", "ENC-TSK-1"))
        r.capture().run("RETURN 1")
        repo.stage(r)
        repo.flush()
        self.assertTrue(t0 < got["d"] <= time.perf_counter() + 2.0)

    def test_lambda_invoke_sink_payload_and_function_error(self):
        client = MagicMock()
        client.invoke.return_value = {"StatusCode": 200}
        sink = graph_repo.lambda_invoke_sink("enceladus-graph-gamma-fn", "enc", client=client)
        sink([("MERGE (n:Task {record_id: $r})", {"r": "X"})])
        kw = client.invoke.call_args.kwargs
        self.assertEqual(kw["FunctionName"], "enceladus-graph-gamma-fn")
        self.assertEqual(kw["InvocationType"], "RequestResponse")
        body = json.loads(kw["Payload"])
        self.assertEqual((body["op"], body["graph"], body["params"]), ("query", "enc", {"r": "X"}))
        client.invoke.return_value = {"FunctionError": "Unhandled", "Payload": io.BytesIO(b'{"errorMessage":"x"}')}
        with self.assertRaises(RuntimeError):
            sink([("RETURN 1", {})])


def _rel_img(status="archived", vseq=3):
    return {"project_id": {"S": "enceladus"}, "record_id": {"S": "rel#ENC-TSK-1#related_to#ENC-TSK-2"},
            "record_type": {"S": "relationship"}, "status": {"S": status}, "version_seq": {"N": str(vseq)},
            "relationship_type": {"S": "related_to"}, "source_id": {"S": "ENC-TSK-1"},
            "target_id": {"S": "ENC-TSK-2"}}


class SessionWriteReplayTests(unittest.TestCase):
    """Direct-session writes (relationship records, archive deletes, recipes, agents) replay too."""

    def test_archived_relationship_record_replays_its_delete(self):
        sink = _Sink()
        out, mark, smark = _run([_rec("1", _rel_img())], _Store(), env=ON, sink=sink)
        self.assertNotIn("batchItemFailures", out)
        flat = [q for call in sink.calls for q, _ in call]
        self.assertTrue(any("DELETE" in q for q in flat), flat)

    def test_relationship_record_replay_failure_never_fails_the_primary(self):
        base, _, _ = _run([_rec("1", _rel_img())], _Store(), env={})
        out, _, _ = _run([_rec("1", _rel_img())], _Store(), env=ON, sink=_Sink(fail=True))
        self.assertEqual(out, base)

    def test_off_replays_nothing_for_sessions(self):
        sink = _Sink()
        _run([_rec("1", _rel_img())], _Store(), env={}, sink=sink)
        self.assertEqual(sink.calls, [])

    def _repo(self, sink, store=None):
        outs = []
        repo = graph_repo.DualWriteNeo4jRepository(store or _Store(), secondary_sink=sink, on_secondary=outs.extend)
        return repo, outs

    def test_only_a_committed_write_is_replayed_and_reads_are_not(self):
        sink = _Sink()
        repo, outs = self._repo(sink)
        with repo.session() as s:
            s.execute_read(lambda tx: tx.run("MATCH (n) RETURN n"))
            s.execute_write(lambda tx: tx.run("MERGE (n:X {k: $k})", k=1))
        self.assertEqual(sink.calls, [[("MERGE (n:X {k: $k})", {"k": 1})]])
        self.assertTrue(outs[0].ok and outs[0].record is None)

    def test_a_write_that_raises_is_not_replayed(self):
        sink = _Sink()
        repo, outs = self._repo(sink)

        def boom(tx):
            tx.run("MERGE (n:X)")
            raise RuntimeError("primary failed")

        with self.assertRaises(RuntimeError):
            with repo.session() as s:
                s.execute_write(boom)
        self.assertEqual(sink.calls, [])

    def test_a_retried_transaction_function_is_replayed_once(self):
        store = _Store()
        sink = _Sink()
        repo, _ = self._repo(sink, store)
        with repo.session() as s:
            inner = s._s  # the driver retries the function: run it twice, as the driver would
            orig = inner.execute_write

            def twice(fn, *a, **k):
                orig(fn, *a, **k)
                return orig(fn, *a, **k)

            inner.execute_write = twice
            s.execute_write(lambda tx: tx.run("MERGE (n:X {k: $k})", k=2))
        self.assertEqual(len(sink.calls), 1)
        self.assertEqual(len(sink.calls[0]), 1)

    def test_one_budget_covers_staged_and_session_replays(self):
        sink = _Sink(delay=0.05)
        outs = []
        repo = graph_repo.DualWriteNeo4jRepository(_Store(), secondary_sink=sink, wait_s=0.01,
                                                   on_secondary=outs.extend)
        for i in range(2):
            with repo.session() as s:
                s.execute_write(lambda tx: tx.run("MERGE (n:X)"))
        self.assertEqual([o.ok for o in outs], [True, False])
        self.assertEqual(outs[1].error, "secondary wait exceeded")

    def test_session_failure_is_a_failed_outcome_not_an_exception(self):
        repo, outs = self._repo(_Sink(fail=True))
        with repo.session() as s:
            s.execute_write(lambda tx: tx.run("MERGE (n:X)"))
        self.assertFalse(outs[0].ok)
        self.assertEqual(outs[0].what, "session write")


if __name__ == "__main__":
    unittest.main()
