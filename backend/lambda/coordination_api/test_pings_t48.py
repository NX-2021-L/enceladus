"""ENC-TSK-T48 (ENC-FTR-154): governed ping rows, checker and sender.

Covers DOC-419261DC0870 section 10 unit 1: fires once, at-or-past, terminal by any route,
overdue then late fire, expiry, stale-claim retry, dead endpoint, and isolation from the batch poll.
"""
import datetime as dt
import json
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_notifications_a23 import APPROVER, _UA  # noqa: E402
from test_escalation_decision_j70 import coordination_lambda as lf  # noqa: E402
import notify_v2  # noqa: E402
import pings  # noqa: E402

T0 = dt.datetime(2026, 12, 22, 18, 0, 0, tzinfo=dt.timezone.utc)


class _CondFailed(Exception):
    def __init__(self):
        super().__init__("ConditionalCheckFailedException")
        self.response = {"Error": {"Code": "ConditionalCheckFailedException"}}


def _plain(v):
    return next(iter(v.values())) if isinstance(v, dict) and len(v) == 1 else v


class FakeDdb:
    """In-memory push table + tracker table with the expression subset pings.py and notify_v2 use."""

    def __init__(self):
        self.push = {}      # (pk, sk) -> typed item
        self.tracker = {}   # (project_id, record_id) -> typed item
        self.fail_tracker = False
        self.update_calls = []

    def _tbl(self, name):
        return self.tracker if name == lf.TRACKER_TABLE else self.push

    def _key(self, name, key):
        if name == lf.TRACKER_TABLE:
            return (_plain(key["project_id"]), _plain(key["record_id"]))
        return (_plain(key["pk"]), _plain(key["sk"]))

    @staticmethod
    def _cond(expr, item, names, vals):
        if not expr:
            return True
        for k, v in (names or {}).items():
            expr = expr.replace(k, v)
        g = lambda a: _plain(item.get(a)) if item and a in item else None  # noqa: E731
        expr = re.sub(r"attribute_not_exists\((\w+)\)", lambda m: f"(g('{m.group(1)}') is None)", expr)
        expr = re.sub(r"(\w+) = (:\w+)", lambda m: f"(g('{m.group(1)}') == V['{m.group(2)}'])", expr)
        expr = re.sub(r"(\w+) < (:\w+)",
                      lambda m: f"(g('{m.group(1)}') is not None and g('{m.group(1)}') < V['{m.group(2)}'])", expr)
        expr = expr.replace(" AND ", " and ").replace(" OR ", " or ")
        return eval(expr, {"g": g, "V": {k: _plain(v) for k, v in (vals or {}).items()}})  # noqa: S307

    def get_item(self, TableName, Key, **kw):
        item = self._tbl(TableName).get(self._key(TableName, Key))
        return {"Item": dict(item)} if item else {}

    def put_item(self, TableName, Item, ConditionExpression=None, **kw):
        key = (_plain(Item["pk"]), _plain(Item["sk"]))
        if not self._cond(ConditionExpression, self.push.get(key), {}, {}):
            raise _CondFailed()
        self.push[key] = dict(Item)

    def delete_item(self, TableName, Key, **kw):
        self._tbl(TableName).pop(self._key(TableName, Key), None)

    def query(self, TableName, KeyConditionExpression, ExpressionAttributeValues, **kw):
        if TableName == lf.TRACKER_TABLE:
            if self.fail_tracker:
                raise RuntimeError("tracker down")
            return {"Items": [], "Count": 0}
        pk = _plain(ExpressionAttributeValues[":pk"])
        return {"Items": [dict(v) for (p, _s), v in sorted(self.push.items()) if p == pk]}

    def update_item(self, TableName, Key, UpdateExpression, ExpressionAttributeValues=None,
                    ConditionExpression=None, ExpressionAttributeNames=None, **kw):
        self.update_calls.append(UpdateExpression)
        key = self._key(TableName, Key)
        item = self._tbl(TableName).get(key)
        names = ExpressionAttributeNames or {}
        vals = ExpressionAttributeValues or {}
        # DynamoDB rejects a declared name or value that no expression uses (ValidationException);
        # The overdue finish once declared #s unused and failed on gamma (ping UAT, ENC-FTR-154).
        used = f"{UpdateExpression} {ConditionExpression or ''}"
        unused = [k for k in list(names) + list(vals) if not re.search(re.escape(k) + r"(?![A-Za-z0-9_])", used)]
        if unused:
            raise ValueError(f"ValidationException: unused in expressions: {unused}")
        if item is None or not self._cond(ConditionExpression, item, names, vals):
            raise _CondFailed()
        set_part, _, remove_part = UpdateExpression.partition(" REMOVE ")
        set_part = set_part[len("SET "):] if set_part.startswith("SET ") else ""
        for clause in filter(None, (c.strip() for c in set_part.split(","))):
            field, val = (s.strip() for s in clause.split("=", 1))
            item[names.get(field, field)] = vals[val]
        for field in filter(None, (c.strip() for c in remove_part.split(","))):
            item.pop(names.get(field, field), None)


class Base(unittest.TestCase):
    def setUp(self):
        self.ddb = FakeDdb()
        self.now = T0
        self.sent = []
        self.status = {}
        patches = [
            mock.patch.object(lf, "_get_ddb", return_value=self.ddb),
            mock.patch.object(lf, "_gate_now", side_effect=lambda: self.now),
            mock.patch.object(lf, "_load_escalation_approver_allowlist", return_value={APPROVER}),
            mock.patch.object(lf._webpush, "http_send", side_effect=self._http_send),
            mock.patch.dict(os.environ, {"COORDINATION_INTERNAL_API_KEY": "t48-key"}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        pings._bind(lf)

    def _http_send(self, endpoint, body, headers):
        self.sent.append((endpoint, headers))
        return self.status.get(endpoint, 201)

    # -- fixtures
    def device(self, device_id="dev-aaaaaaaa", ping_on=True, detail="detailed", n=None):
        ua = _UA()
        endpoint = f"https://fcm.googleapis.com/fcm/send/{n or device_id}"
        types = {"ping": {"enabled": ping_on, "min_risk": "low"}} if ping_on is not None else {}
        self.ddb.push[(f"PUSHDEV#{APPROVER}", device_id)] = {
            "pk": {"S": f"PUSHDEV#{APPROVER}"}, "sk": {"S": device_id}, "device_id": {"S": device_id},
            "label": {"S": "iPhone"}, "platform": {"S": "ios"}, "created_at": {"S": "2026-12-01T00:00:00Z"},
            "endpoint": {"S": endpoint}, "endpoint_hash": {"S": endpoint},
            "keys": {"M": {"p256dh": {"S": ua.keys[0]}, "auth": {"S": ua.keys[1]}}},
            "prefs": {"S": json.dumps({"types": types, "detail": detail})}}
        return endpoint

    def record(self, record_id, status, project="enceladus", criteria=None):
        rtype = pings.record_type_of(record_id)
        item = {"project_id": project, "record_id": f"{rtype}#{record_id}", "status": status}
        if criteria is not None:
            item["acceptance_criteria"] = criteria
        self.ddb.tracker[(project, f"{rtype}#{record_id}")] = {k: lf._serialize(v) for k, v in item.items()}

    def arm(self, trigger, label="ship it", deadline=None):
        trig, why = pings.validate_trigger(trigger)
        self.assertIsNotNone(trig, why)
        row = pings.new_row("enceladus", trig, label, "ENC-SES-TST", self.now, deadline)
        pings.put_new(row)
        return row["ping_id"]

    def row(self, ping_id):
        return pings.get_row(ping_id)

    def check(self):
        return pings.check(lf, now=self.now)


class RowContract(Base):
    def test_trigger_validation(self):
        ok, _ = pings.validate_trigger({"kind": "status", "record_id": "enc-tsk-t48", "status": "closed"})
        self.assertEqual({"kind": "status", "record_id": "ENC-TSK-T48", "record_type": "task",
                          "target_status": "closed"}, ok)
        self.assertIsNone(pings.validate_trigger({"kind": "status", "record_id": "ENC-TSK-T48",
                                                  "status": "shipped"})[0])
        self.assertIsNone(pings.validate_trigger({"kind": "plan_complete", "record_id": "ENC-TSK-T48"})[0])
        self.assertIsNone(pings.validate_trigger({"kind": "criterion", "record_id": "ENC-TSK-T48"})[0])
        self.assertIsNone(pings.validate_trigger({"kind": "status"})[0])
        self.assertIsNone(pings.validate_trigger({"kind": "nope"})[0])
        self.assertEqual("judgment", pings.validate_trigger({"kind": "judgment"})[0]["kind"])
        child, _ = pings.validate_trigger({"kind": "status", "record_id": "INT-TSK-811-0E", "status": "closed"})
        self.assertEqual("task", child["record_type"])

    def test_default_deadline_is_8h_and_expiry_7d(self):
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        row = self.row(pid)
        self.assertEqual("2026-12-23T02:00:00Z", row["deadline_at"])
        self.assertEqual("2026-12-29T18:00:00Z", row["expires_at"])
        self.assertEqual("armed", row["state"])
        self.assertRegex(pid, r"^PING-[0-9a-f]{12}$")

    def test_ping_creates_no_tracker_or_feed_rows(self):
        self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.assertEqual({}, self.ddb.tracker)
        self.assertEqual([("PING",)], sorted({(k[0],) for k in self.ddb.push}))


class Fire(Base):
    def test_fires_exactly_once_at_or_past_status(self):
        ep = self.device()
        self.record("ENC-TSK-T48", "merged-main")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "pr"})
        out = self.check()
        self.assertEqual(1, out["fired"])
        self.assertEqual(1, len(self.sent))
        row = self.row(pid)
        self.assertEqual(("fired", "merged-main", "condition", 1), (row["state"], row["fired_status"],
                                                                   row["fired_reason"], row["delivered"]))
        self.assertNotIn("claimed_at", row)
        self.now += dt.timedelta(minutes=1)
        self.record("ENC-TSK-T48", "closed")
        self.assertEqual(0, self.check()["fired"])
        self.assertEqual(1, len(self.sent), "a repeat of the event sends nothing")
        self.assertEqual(ep, self.sent[0][0])

    def test_not_yet_does_not_fire(self):
        self.device()
        self.record("ENC-TSK-T48", "in-progress")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.assertEqual(0, self.check()["fired"])
        self.assertEqual("armed", self.row(pid)["state"])
        self.assertEqual([], self.sent)

    def test_criterion_stamped_fires(self):
        self.device()
        crit = [{"description": "a", "evidence_acceptance": False}, {"description": "b", "evidence_acceptance": False}]
        self.record("ENC-TSK-T48", "in-progress", criteria=crit)
        pid = self.arm({"kind": "criterion", "record_id": "ENC-TSK-T48", "criterion_index": 1})
        self.assertEqual(0, self.check()["fired"])
        crit[1]["evidence_acceptance"] = True
        self.record("ENC-TSK-T48", "in-progress", criteria=crit)
        self.assertEqual(1, self.check()["fired"])
        self.assertEqual("condition", self.row(pid)["fired_reason"])

    def test_plan_complete_fires(self):
        self.device()
        self.record("ENC-PLN-110", "started")
        pid = self.arm({"kind": "plan_complete", "record_id": "ENC-PLN-110"})
        self.assertEqual(0, self.check()["fired"])
        self.record("ENC-PLN-110", "complete")
        self.assertEqual(1, self.check()["fired"])
        self.assertEqual("fired", self.row(pid)["state"])

    def test_terminal_by_any_route_fires_with_actual_status(self):
        self.device()
        self.record("ENC-TSK-T48", "in-progress", criteria=[{"description": "a", "evidence_acceptance": False}])
        pid = self.arm({"kind": "criterion", "record_id": "ENC-TSK-T48", "criterion_index": 0}, label="cards")
        self.record("ENC-TSK-T48", "closed", criteria=[{"description": "a", "evidence_acceptance": False}])
        self.assertEqual(1, self.check()["fired"])
        row = self.row(pid)
        self.assertEqual(("closed", "terminal"), (row["fired_status"], row["fired_reason"]))
        # Feature deprecated and plan incomplete are terminal too.
        self.record("ENC-FTR-154", "deprecated")
        fid = self.arm({"kind": "status", "record_id": "ENC-FTR-154", "status": "production"})
        self.record("ENC-PLN-110", "incomplete")
        plid = self.arm({"kind": "plan_complete", "record_id": "ENC-PLN-110"})
        self.check()
        self.assertEqual("deprecated", self.row(fid)["fired_status"])
        self.assertEqual("incomplete", self.row(plid)["fired_status"])

    def test_rendered_text_generic_and_detailed(self):
        row = {"ping_id": "PING-000000000000", "project_id": "enceladus", "trigger_kind": "status",
               "record_id": "ENC-TSK-T48", "label": "ship it"}
        g = pings.render(row, "fire", 0, "closed")["notification"]
        self.assertEqual("A ping you set has fired.", g["body"])
        self.assertEqual("https://enceladus.jreese.net/enceladus/task/ENC-TSK-T48", g["navigate"])
        det = pings.render(row, "fire", 1, "closed")["notification"]
        self.assertEqual("ENC-TSK-T48 closed: ship it", det["body"])
        self.assertEqual("A ping you set is overdue.", pings.render(row, "overdue", 0)["notification"]["body"])
        jrow = dict(row, trigger_kind="judgment", record_id="")
        j = pings.render(jrow, "fire", 1, evidence_id="DOC-419261DC0870")["notification"]
        self.assertEqual("https://enceladus.jreese.net/document/DOC-419261DC0870", j["navigate"])
        self.assertIn("evidence DOC-419261DC0870", j["body"])
        self.assertNotIn("verified", j["body"].lower())
        self.assertEqual({"title", "body", "navigate"}, set(g))

    def test_generic_device_gets_generic_text(self):
        self.device(detail="generic")
        self.record("ENC-TSK-T48", "closed")
        self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        with mock.patch.object(pings, "render", wraps=pings.render) as spy:
            self.check()
        self.assertEqual(0, spy.call_args.args[2])


class Overdue(Base):
    def test_one_overdue_push_then_late_fire_then_nothing(self):
        self.device()
        self.record("ENC-TSK-T48", "in-progress")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"},
                       deadline=T0 + dt.timedelta(hours=1))
        self.now = T0 + dt.timedelta(hours=1, minutes=1)
        self.assertEqual(1, self.check()["overdue"])
        row = self.row(pid)
        self.assertEqual("armed", row["state"])
        self.assertTrue(pings.public_view(row)["overdue"])
        self.now += dt.timedelta(minutes=5)
        self.assertEqual(0, self.check()["overdue"])
        self.assertEqual(1, len(self.sent), "one overdue push only")
        self.record("ENC-TSK-T48", "closed")
        self.now += dt.timedelta(hours=2)
        self.assertEqual(1, self.check()["fired"])
        self.assertEqual(2, len(self.sent), "a ping sends at most two pushes")
        self.assertEqual("fired", self.row(pid)["state"])

    def test_judgment_ping_gets_overdue_but_never_self_fires(self):
        self.device()
        pid = self.arm({"kind": "judgment"}, label="three cards played")
        self.now = T0 + dt.timedelta(hours=9)
        out = self.check()
        self.assertEqual((0, 1), (out["fired"], out["overdue"]))
        self.assertEqual("armed", self.row(pid)["state"])

    def test_expires_silently_after_7_days(self):
        self.device()
        self.record("ENC-TSK-T48", "in-progress")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.now = T0 + dt.timedelta(hours=9)
        self.check()
        sent_before = len(self.sent)
        self.now = T0 + dt.timedelta(days=7, minutes=1)
        out = self.check()
        self.assertEqual(1, out["expired"])
        self.assertEqual(sent_before, len(self.sent))
        self.assertEqual("expired", self.row(pid)["state"])
        self.record("ENC-TSK-T48", "closed")
        self.now += dt.timedelta(minutes=1)
        self.check()
        self.assertEqual(sent_before, len(self.sent), "an expired ping never fires")

    def test_finished_rows_are_pruned_after_retention(self):
        self.device()
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.check()
        self.now = T0 + dt.timedelta(days=pings.RETAIN_FINISHED_DAYS, minutes=1)
        self.assertEqual(1, self.check()["pruned"])
        self.assertIsNone(self.row(pid))


class Claims(Base):
    def test_live_claim_blocks_and_stale_claim_is_retried(self):
        self.device()
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        row = self.row(pid)
        # A send claimed the row, then the process died before finishing.
        self.assertIsNotNone(pings.claim(row, "fire", self.now))
        self.assertIsNone(pings.claim(row, "fire", self.now), "a live claim is exclusive")
        self.now += dt.timedelta(minutes=1)
        self.assertEqual(0, self.check()["fired"], "the in-flight claim is respected")
        self.assertEqual([], self.sent)
        self.now += dt.timedelta(seconds=pings.CLAIM_STALE_S)
        self.assertEqual(1, self.check()["fired"], "the stale claim is retried")
        self.assertEqual(1, len(self.sent))
        self.assertEqual("fired", self.row(pid)["state"])

    def test_two_checkers_send_once(self):
        self.device()
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        row = self.row(pid)
        first = pings.deliver(row, "fire", self.now, "closed", "condition")
        second = pings.deliver(row, "fire", self.now, "closed", "condition")
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual(1, len(self.sent))


class Topic(Base):
    """ENC-TSK-T56: Apple refuses a Topic it cannot decode as base64url (BadWebPushTopic)."""

    def test_sent_topic_is_valid_base64url(self):
        self.device()
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.check()
        topic = self.sent[0][1]["Topic"]
        self.assertRegex(topic, r"^[A-Za-z0-9_-]{1,32}$")
        self.assertNotEqual(1, len(topic) % 4, topic)
        self.assertEqual(pid.replace("-", ""), topic)

    def test_push_topic_shape(self):
        for raw in ("PING-47affb1fe274", "PING-a", "x" * 40, "PING-ab.cd!", ""):
            topic = pings.push_topic(raw)
            self.assertRegex(topic, r"^[A-Za-z0-9_-]{1,32}$", raw)
            self.assertNotEqual(1, len(topic) % 4, raw)


class Devices(Base):
    def test_device_with_type_off_or_absent_receives_nothing(self):
        self.device("dev-off-aaaa", ping_on=False)
        self.device("dev-none-bbbb", ping_on=None)
        on = self.device("dev-on-cccc", ping_on=True)
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.check()
        self.assertEqual([on], [s[0] for s in self.sent])
        self.assertEqual(1, self.row(pid)["delivered"])
        self.assertEqual(1, notify_v2.count_enabled_devices(lf, "ping"))

    def test_dead_endpoint_is_pruned_and_ping_still_finishes(self):
        dead = self.device("dev-dead-aaaa")
        self.status[dead] = 410
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.check()
        self.assertNotIn((f"PUSHDEV#{APPROVER}", "dev-dead-aaaa"), self.ddb.push)
        row = self.row(pid)
        self.assertEqual(("fired", 0), (row["state"], row["delivered"]))

    def test_one_push_per_physical_endpoint(self):
        self.device("dev-one-aaaa", n="same")
        self.device("dev-two-bbbb", n="same")
        self.record("ENC-TSK-T48", "closed")
        self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.check()
        self.assertEqual(1, len(self.sent))
        self.assertEqual(1, notify_v2.count_enabled_devices(lf, "ping"))


class Isolation(Base):
    def setUp(self):
        super().setUp()
        # ENC-TSK-U46: lambda_handler binds pings to sys.modules[__name__]; when another test file
        # had registered its own copy of lambda_function there, the ping check ran on that copy and
        # its real DynamoDB client. Pin the module under test.
        patch_modules = mock.patch.dict(sys.modules, {lf.__name__: lf})
        patch_modules.start()
        self.addCleanup(patch_modules.stop)

    def test_ping_failure_does_not_affect_batch_poll(self):
        with mock.patch.object(pings, "check", side_effect=RuntimeError("ddb down")), \
                mock.patch.object(lf, "_find_pending_batch_requests", return_value=[]):
            resp = lf.lambda_handler({"action": "coordination_batch_poll"}, None)
        self.assertEqual(200, resp["statusCode"])
        self.assertEqual({"success": True, "polled_count": 0, "outcomes": []}, json.loads(resp["body"]))

    def test_one_bad_row_does_not_stop_the_rest(self):
        self.device()
        self.record("ENC-TSK-T48", "closed")
        self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.arm({"kind": "status", "record_id": "ENC-TSK-T49", "status": "closed"})
        real = pings.read_record

        def flaky(project_id, record_id):
            if record_id == "ENC-TSK-T49":
                raise RuntimeError("boom")
            return real(project_id, record_id)

        with mock.patch.object(pings, "read_record", side_effect=flaky):
            out = self.check()
        self.assertEqual((1, 1), (out["fired"], out["errors"]))

    def test_batch_poll_failure_after_ping_check(self):
        self.device()
        self.record("ENC-TSK-T48", "closed")
        pid = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        with mock.patch.object(lf, "_find_pending_batch_requests", side_effect=RuntimeError("batch down")):
            with self.assertRaises(RuntimeError):
                lf.lambda_handler({"action": "coordination_batch_poll"}, None)
        self.assertEqual("fired", self.row(pid)["state"], "the pings were checked before the poll failed")

    def test_no_rows_costs_one_query(self):
        with mock.patch.object(self.ddb, "query", wraps=self.ddb.query) as q:
            out = self.check()
        self.assertEqual(1, q.call_count)
        self.assertEqual(0, out["rows"])

    def test_disabled_switch(self):
        with mock.patch.dict(os.environ, {"PINGS_DISABLED": "true"}):
            self.assertEqual({"skipped": "disabled"}, pings.run_isolated(lf))


if __name__ == "__main__":
    unittest.main()
