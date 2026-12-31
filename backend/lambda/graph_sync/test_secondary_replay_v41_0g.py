"""ENC-TSK-V41-0G: a write the second engine did not take is queued and replayed from the current source item, never lost."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import graph_repo as gr
import lambda_function as lf
import replay
from test_write_path_v41_0f import _Graph, _task

ARN = "arn:aws:dynamodb:us-west-2:000000000000:table/devops-project-tracker-gamma/stream/x"
QUEUE = "https://sqs.invalid/replay"


def _stream(vseq=3):
    rec = _task(vseq)
    rec["eventSourceARN"] = ARN
    rec["dynamodb"]["Keys"] = {"project_id": {"S": "enceladus"}, "record_id": {"S": "task#ENC-TSK-1"}}
    return rec


class _Sqs:
    def __init__(self, messages=()):
        self.sent, self.deleted = [], []
        self.pending = [{"Body": json.dumps(m), "ReceiptHandle": str(i)} for i, m in enumerate(messages)]

    def send_message(self, QueueUrl, MessageBody):
        self.sent.append(json.loads(MessageBody))

    def receive_message(self, **kw):
        batch, self.pending = self.pending[:10], self.pending[10:]
        return {"Messages": batch} if batch else {}

    def delete_message(self, QueueUrl, ReceiptHandle):
        self.deleted.append(ReceiptHandle)


class _Ddb:
    def __init__(self, item):
        self.item, self.asked = item, []

    def get_item(self, **kw):
        self.asked.append(kw)
        return {"Item": self.item} if self.item else {}


class Message(unittest.TestCase):
    def test_carries_the_source_keys_and_the_order_never_the_item(self):
        sqs = _Sqs()
        replay.enqueue(_stream(), "secondary wait exceeded", sqs=sqs, queue_url=QUEUE)
        (msg,) = sqs.sent
        self.assertEqual("devops-project-tracker-gamma", msg["table"])
        self.assertEqual(_stream()["dynamodb"]["Keys"], msg["keys"])
        self.assertEqual(["103", "3"], [str(msg["at"]), msg["seq"]])
        self.assertNotIn("NewImage", json.dumps(msg))

    def test_without_a_queue_nothing_is_sent_and_a_failed_send_never_raises(self):
        sqs = _Sqs()
        replay.enqueue(_stream(), "x", sqs=sqs, queue_url="")
        self.assertEqual([], sqs.sent)
        sqs.send_message = lambda **kw: (_ for _ in ()).throw(RuntimeError("down"))
        replay.enqueue(_stream(), "x", sqs=sqs, queue_url=QUEUE)


def _message():
    return {"table": "devops-project-tracker-gamma", "keys": _stream()["dynamodb"]["Keys"], "at": 103, "seq": "3"}


class Drain(unittest.TestCase):
    def test_the_current_item_is_written_not_the_failed_one(self):
        seen, sqs, ddb = [], _Sqs([_message()]), _Ddb(_stream(9)["dynamodb"]["NewImage"])
        out = replay.drain(seen.append, sqs=sqs, ddb=ddb, queue_url=QUEUE)
        self.assertEqual("9", seen[0]["dynamodb"]["NewImage"]["version_seq"]["N"])
        self.assertTrue(ddb.asked[0]["ConsistentRead"])
        self.assertEqual((["0"], {"replayed": 1, "failed": 0}), (sqs.deleted, out))

    def test_a_deleted_item_replays_as_a_removal(self):
        seen = []
        replay.drain(seen.append, sqs=_Sqs([_message()]), ddb=_Ddb(None), queue_url=QUEUE)
        self.assertEqual("REMOVE", seen[0]["eventName"])

    def test_a_replay_that_fails_stays_on_the_queue(self):
        sqs = _Sqs([_message()])

        def boom(_):
            raise RuntimeError("engine down")

        out = replay.drain(boom, sqs=sqs, ddb=_Ddb(_stream()["dynamodb"]["NewImage"]), queue_url=QUEUE)
        self.assertEqual(([], {"replayed": 0, "failed": 1}), (sqs.deleted, out))


class Replay(unittest.TestCase):
    def test_writes_the_second_engine_under_its_own_version_guard_and_no_primary_marker(self):
        second = _Graph()
        with patch.object(lf, "_mark_source_projected") as primary, patch.object(lf, "_mark_source_secondary") as marker:
            with patch.object(lf, "compute_embedding_for_record", return_value=None):
                lf._replay_record(second, _stream(5))
                writes = len(second.written)
                lf._replay_record(second, _stream(5))
        self.assertEqual(5, second.versions["ENC-TSK-1"])
        self.assertEqual(writes, len(second.written), "the second engine already holds version 5")
        primary.assert_not_called()
        self.assertTrue(marker.call_args_list[0].args[2])


class Enqueued(unittest.TestCase):
    def test_a_version_the_primary_already_holds_is_still_sent_to_the_second_engine(self):
        primary = _Graph()
        primary.versions["ENC-TSK-1"] = 3
        repo = gr.DualWriteNeo4jRepository(primary, secondary_sink=lambda *a: None, batching=False)
        with patch.object(replay, "enqueue") as enqueue:
            lf._process_record(repo, _stream(3))
        enqueue.assert_called_once()

    def test_a_single_engine_stale_skip_sends_nothing(self):
        primary = _Graph()
        primary.versions["ENC-TSK-1"] = 3
        with patch.object(replay, "enqueue") as enqueue:
            lf._process_record(primary, _stream(3))
        enqueue.assert_not_called()

    def test_the_handler_queues_a_failed_direct_session_write(self):
        def fail(*a):
            raise RuntimeError("second engine down")

        primary = _Graph()
        event = {"Records": [{"eventName": "REMOVE", "eventSourceARN": ARN, "dynamodb": {"SequenceNumber": "7", "ApproximateCreationDateTime": 1,
                              "Keys": {"record_id": {"S": "task#ENC-TSK-1"}}}}]}
        repo = gr.DualWriteNeo4jRepository(primary, secondary_sink=fail, batching=False)
        with patch.object(lf, "_get_neo4j_driver", return_value=primary), patch.object(gr, "bind_repository") as bind, \
                patch.object(replay, "enqueue") as enqueue:
            bind.side_effect = lambda handle, **kw: (setattr(repo, "_on_secondary", kw["on_secondary"]), repo)[1]
            lf.handler(event, SimpleNamespace())
        self.assertTrue(enqueue.called)
        self.assertEqual("7", enqueue.call_args.args[0]["dynamodb"]["SequenceNumber"])

    def test_the_schedule_event_drains(self):
        with patch.object(lf, "_drain_replay_queue", return_value={"replayed": 0, "failed": 0}) as drain:
            self.assertEqual({"replayed": 0, "failed": 0}, lf.handler({"graph_replay": True}, SimpleNamespace()))
        drain.assert_called_once()


if __name__ == "__main__":
    unittest.main()
