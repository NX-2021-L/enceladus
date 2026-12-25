import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import baseline as b


def day(n, hour=0, minute=0):
    return datetime(2026, 12, n, hour, minute, tzinfo=timezone.utc)


def iso(n, hour=0, minute=0):
    return day(n, hour, minute).strftime("%Y-%m-%dT%H:%M:%SZ")


class BaselineTest(unittest.TestCase):
    def test_work_unit_needs_every_criterion_accepted(self):
        ok = {"status": "closed", "acceptance_criteria": [{"evidence_acceptance": True}]}
        self.assertTrue(b.is_work_unit(ok))
        self.assertFalse(b.is_work_unit({**ok, "acceptance_criteria": []}))
        self.assertFalse(b.is_work_unit({**ok, "status": "open"}))

    def test_decisions_and_throughput(self):
        escalations = [
            {"created_at": iso(1, 9), "applied_at": iso(1, 10), "approved_by": {"sub": "x"}},
            {"created_at": iso(1, 9), "status": "pending", "updated_at": iso(3)},
        ]
        decisions = b.decisions_from_escalations(escalations)
        self.assertEqual(decisions[1][1], None)
        task = {"status": "closed", "closed_at": iso(2), "acceptance_criteria": [{"evidence_acceptance": True}]}
        out = b.throughput([task, task], decisions, day(1), day(5))
        self.assertEqual((out["work_units"], out["active_days"], out["theta"]), (2, 1, 2.0))

    def test_backlog_slope(self):
        decisions = [(day(1, 1), None), (day(2, 1), None), (day(3, 1), None)]
        out = b.backlog(decisions, day(1), day(4))
        self.assertAlmostEqual(out["slope_per_day"], 1.0)
        self.assertAlmostEqual(out["mean_pending"], 2.0)

    def test_service_time_skips_absences(self):
        decisions = [
            (day(1, 9), day(1, 10, 0)),
            (day(1, 9), day(1, 10, 5)),
            (day(1, 9), day(1, 12, 0)),
        ]
        self.assertEqual(b.service_times(decisions, day(1), day(2)), {"n": 1, "median_seconds": 300.0})

    def test_orphan_share(self):
        records = [
            {"record_type": "task", "created_at": iso(1), "parent": "ENC-TSK-1"},
            {"record_type": "task", "created_at": iso(1)},
            {"record_type": "task", "created_at": iso(19)},  # younger than 7 days
        ]
        self.assertEqual(b.orphan_share(records, day(1), day(20)), {"eligible": 2, "orphans": 1, "share": 0.5})

    def test_reduced_record_gives_the_same_answers_and_drops_the_rest(self):
        task = {"record_type": "task", "status": "closed", "closed_at": iso(2), "created_at": iso(1), "parent": "ENC-TSK-1",
                "history": ["x" * 1000], "acceptance_criteria": [{"evidence_acceptance": True, "evidence": "long"}]}
        small = b.reduce_record(task)
        self.assertNotIn("history", small)
        self.assertTrue(b.is_work_unit(small))
        self.assertEqual(b.orphan_share([small], day(1), day(20))["orphans"], 0)

    def test_a_plan_that_names_its_objectives_or_feature_is_not_an_orphan(self):
        for field, value in (("objectives_set", ["ENC-TSK-1"]), ("related_feature_id", "ENC-FTR-1"),
                             ("attached_documents", ["DOC-1"]), ("related_document_ids", ["DOC-1"])):
            plan = {"record_type": "plan", "created_at": "2026-12-02T00:00:00Z", field: value}
            self.assertEqual(b.orphan_share([b.reduce_record(plan)], day(1), day(20))["orphans"], 0, field)

    def test_fetch_saves_each_part_and_resumes(self):
        client = Pages([{"records": [{"record_type": "task", "record_id": "a"}]}])
        with tempfile.TemporaryDirectory() as d:
            first = b.fetch(["p"], ("task",), Path(d), client)
            again = b.fetch(["p"], ("task",), Path(d), client)
        self.assertEqual((first, again, client.calls), ({"task": [{"record_type": "task"}]},) * 2 + (1,))

    def test_fetch_sends_the_cursor_as_next_cursor(self):
        client = Pages([{"records": [], "next_cursor": "c"}, {"records": []}])
        with tempfile.TemporaryDirectory() as d:
            b.fetch(["p"], ("task",), Path(d), client)
        self.assertEqual(client.query["next_cursor"], "c")

    def test_fetch_stops_when_the_cursor_does_not_move(self):
        for pages in ([{"records": [], "next_cursor": "c"}] * 3,
                      [{"records": [{"record_type": "task", "record_id": "a"}], "next_cursor": str(i)} for i in range(3)]):
            with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
                b.fetch(["p"], ("task",), Path(d), Pages(pages))


class Pages:
    def __init__(self, bodies):
        self.bodies, self.calls = list(bodies), 0

    def request(self, *args, query=None):
        self.query = query
        self.calls += 1
        return 200, self.bodies[self.calls - 1]


if __name__ == "__main__":
    unittest.main()
