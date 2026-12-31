"""ENC-TSK-V41-0F: a node's version_seq is stored after its edges, so a redelivered partly applied write completes instead of being skipped
as stale; agent and relationship rows are not overwritten by an older delivery (ENC-ISS-984)."""
import contextlib
import unittest
from unittest.mock import patch

import graph_repo as gr
import lambda_function as lf


class _Result:
    def __init__(self, row):
        self.row = row

    def single(self):
        return self.row

    def consume(self):
        return None

    def __iter__(self):
        return iter([] if self.row is None else [self.row])


class _Graph:
    """A driver that answers the two reads the guards make and keeps what the writes set."""

    def __init__(self):
        self.versions, self.order, self.written = {}, {}, []

    def session(self):
        return contextlib.nullcontext(self)

    def execute_read(self, fn):
        return fn(self)

    def execute_write(self, fn):
        return fn(self)

    def run(self, cypher, **kw):
        key = kw.get("record_id") or (kw.get("source_id"), kw.get("target_id"))
        if "RETURN n.version_seq" in cypher:
            return _Result({"v": self.versions.get(key)})
        if "src_time AS t" in cypher:
            return _Result(self.order.get(key))
        self.written.append(cypher)
        if "SET n.version_seq" in cypher:
            self.versions[key] = kw["version_seq"]
        props = kw.get("props") or {}
        if "src_seq" in props:
            self.order[key] = {"t": props["src_time"], "s": props["src_seq"]}
        return _Result({"n": 1})


def _task(vseq):
    return {"eventName": "MODIFY", "dynamodb": {"SequenceNumber": str(vseq), "ApproximateCreationDateTime": 100 + vseq, "NewImage": {
        "project_id": {"S": "enceladus"}, "record_id": {"S": "task#ENC-TSK-1"}, "record_type": {"S": "task"},
        "title": {"S": "t"}, "version_seq": {"N": str(vseq)}}}}


def _agent(seq, when, status):
    return {"eventName": "MODIFY", "dynamodb": {"SequenceNumber": seq, "ApproximateCreationDateTime": when, "NewImage": {
        "record_id": {"S": "ENC-SES-001"}, "record_type": {"S": "agent_session"}, "status": {"S": status}}}}


def _relation(seq, when, weight):
    return {"eventName": "MODIFY", "dynamodb": {"SequenceNumber": seq, "ApproximateCreationDateTime": when, "NewImage": {
        "record_id": {"S": "rel#ENC-TSK-1#relates-to#ENC-TSK-2"}, "record_type": {"S": "relationship"},
        "relationship_type": {"S": "relates-to"}, "source_id": {"S": "ENC-TSK-1"}, "target_id": {"S": "ENC-TSK-2"},
        "weight": {"N": weight}}}}


class VersionAfterEdges(unittest.TestCase):
    def setUp(self):
        self.graph = _Graph()
        for name in ("_mark_source_projected", "compute_embedding_for_record"):
            p = patch.object(lf, name, return_value=None)
            p.start()
            self.addCleanup(p.stop)

    def test_a_redelivered_partly_applied_write_completes(self):
        with patch.object(lf, "_reconcile_edges", side_effect=[RuntimeError("engine lost"), None]) as edges:
            with self.assertRaises(RuntimeError):
                lf._process_record(self.graph, _task(7))
            self.assertEqual(self.graph.versions, {})
            lf._process_record(self.graph, _task(7))
        self.assertEqual(edges.call_count, 2)
        self.assertEqual(self.graph.versions, {"ENC-TSK-1": 7})

    def test_a_complete_write_is_still_skipped_the_second_time(self):
        lf._process_record(self.graph, _task(7))
        before = len(self.graph.written)
        lf._process_record(self.graph, _task(7))
        lf._process_record(self.graph, _task(5))
        self.assertEqual(len(self.graph.written), before)

    def test_the_version_is_the_last_statement(self):
        lf._process_record(self.graph, _task(7))
        self.assertIn("SET n.version_seq", self.graph.written[-1])

    def test_the_batched_path_stages_the_version_last(self):
        staged = []

        class Repo:
            def node_state(self, label, rid):
                return {"v": None, "h": ""}

            def begin_record(self, key):
                return gr.StagedRecord(key)

            def stage(self, record, **kw):
                staged.append(record)

        image = _task(7)["dynamodb"]["NewImage"]
        record = lf._normalize_record_for_graph(lf._deser_image(image))
        lf._stage_entity_record(Repo(), record, "task", record["record_id"], image, 7, set(), "MODIFY")
        required = [st for st in staged[0].statements if not st.optional]
        self.assertIn("SET n.version_seq", required[-1].query)
        self.assertEqual(sum("version_seq" in (st.params.get("props") or {}) for st in required), 0)


class SourceOrder(unittest.TestCase):
    def setUp(self):
        self.graph = _Graph()
        for name in ("_reconcile_agent_edges", "_project_mutated_edge", "_merge_placeholder"):
            p = patch.object(lf, name)
            p.start()
            self.addCleanup(p.stop)

    def writes(self, event):
        before = len(self.graph.written)
        lf._process_record(self.graph, event)
        return len(self.graph.written) - before

    def test_an_older_agent_row_never_replaces_a_newer_one(self):
        self.assertTrue(self.writes(_agent("900", 50, "ended")))
        self.assertEqual(self.writes(_agent("800", 40, "active")), 0)
        self.assertEqual(self.writes(_agent("800", 50, "active")), 0)

    def test_the_same_delivery_and_a_newer_one_apply(self):
        self.writes(_agent("900", 50, "active"))
        self.assertTrue(self.writes(_agent("900", 50, "active")))
        self.assertTrue(self.writes(_agent("1000", 50, "ended")))
        self.assertTrue(self.writes(_agent("5", 60, "ended")))  # a later time wins over a restarted stream's smaller number

    def test_an_older_relationship_row_never_replaces_a_newer_one(self):
        self.assertTrue(self.writes(_relation("900", 50, "0.9")))
        self.assertEqual(self.writes(_relation("800", 40, "0.1")), 0)
        self.assertTrue(self.writes(_relation("950", 51, "0.5")))

    def test_a_delivery_without_stream_order_applies_as_before(self):
        self.writes(_agent("900", 50, "ended"))
        event = _agent("1", 1, "active")
        del event["dynamodb"]["SequenceNumber"], event["dynamodb"]["ApproximateCreationDateTime"]
        self.assertTrue(self.writes(event))


if __name__ == "__main__":
    unittest.main()
