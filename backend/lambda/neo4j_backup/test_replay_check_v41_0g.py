"""ENC-TSK-V41-0G: the nightly run reports the second engine's writes that are still not replayed."""
import unittest
from unittest.mock import patch

import lambda_function as lf


class _Sqs:
    def __init__(self, depths):
        self.depths = depths

    def get_queue_attributes(self, QueueUrl, AttributeNames):
        n, hidden = self.depths[QueueUrl]
        return {"Attributes": {"ApproximateNumberOfMessages": str(n), "ApproximateNumberOfMessagesNotVisible": str(hidden)}}


class ReplayCheck(unittest.TestCase):
    def test_counts_queued_and_dead_writes(self):
        env = {"GRAPH_REPLAY_QUEUE_URL": "q", "GRAPH_REPLAY_DLQ_URL": "d"}
        with patch.dict("os.environ", env):
            self.assertEqual({"status": "unreplayed", "queued": 3, "dead": 1}, lf._replay_check(_Sqs({"q": (2, 1), "d": (1, 0)})))
            self.assertEqual({"status": "ok", "queued": 0, "dead": 0}, lf._replay_check(_Sqs({"q": (0, 0), "d": (0, 0)})))

    def test_no_queue_means_no_report_and_a_failed_read_is_said(self):
        with patch.dict("os.environ", {"GRAPH_REPLAY_QUEUE_URL": "", "GRAPH_REPLAY_DLQ_URL": ""}):
            self.assertIsNone(lf._replay_check(_Sqs({})))
        with patch.dict("os.environ", {"GRAPH_REPLAY_QUEUE_URL": "q", "GRAPH_REPLAY_DLQ_URL": "d"}):
            self.assertEqual("could_not_run", lf._replay_check(_Sqs({}))["status"])


if __name__ == "__main__":
    unittest.main()
