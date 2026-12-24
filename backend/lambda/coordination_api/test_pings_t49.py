"""ENC-TSK-T49 (ENC-FTR-154): the ping routes behind ping.arm, ping.fire, ping.cancel and ping.list."""
import datetime as dt
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_notifications_a23 import APPROVER, _claims  # noqa: E402
from test_escalation_decision_j70 import coordination_lambda as lf  # noqa: E402
from test_pings_t48 import Base, FakeDdb, T0  # noqa: E402
import pings  # noqa: E402

SERVICE = {"auth_mode": "internal-key"}


class DocsDdb(FakeDdb):
    def __init__(self):
        super().__init__()
        self.docs = {}

    def get_item(self, TableName, Key, **kw):
        if TableName == lf.DOCUMENTS_TABLE:
            doc_id = Key["document_id"]["S"]
            return {"Item": {"document_id": {"S": doc_id}}} if doc_id in self.docs else {}
        return super().get_item(TableName, Key, **kw)


class Routes(Base):
    def setUp(self):
        super().setUp()
        self.ddb.__class__ = DocsDdb
        self.ddb.docs = {}
        p = mock.patch.object(lf, "_get_tracker_record", return_value=None)
        p.start()
        self.addCleanup(p.stop)
        # ENC-TSK-U46: lambda_handler resolves its own module through sys.modules; another test file
        # may have registered a different copy of lambda_function there (and its real DynamoDB
        # client). Pin the module under test.
        pm = mock.patch.dict(sys.modules, {lf.__name__: lf})
        pm.start()
        self.addCleanup(pm.stop)

    def call(self, method, rest="", body=None, claims=SERVICE, query=None):
        path = pings.PATH_PREFIX + rest
        event = {"body": json.dumps(body) if body is not None else None, "headers": {},
                 "queryStringParameters": query}
        resp = pings.handle(lf, method, path, event, claims)
        return resp["statusCode"], json.loads(resp["body"])

    def arm(self, trigger, label="ship it", **extra):
        return self.call("POST", body={"project_id": "enceladus", "trigger": trigger, "label": label,
                                       "armed_by": "ENC-SES-1DX", **extra})

    # -- ping.arm
    def test_arm_defaults_to_8h_and_reports_enabled_devices(self):
        self.device("dev-on-aaaa")
        self.device("dev-off-bbbb", ping_on=False)
        self.record("ENC-TSK-T48", "pr")
        code, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.assertEqual(201, code, out)
        self.assertTrue(out["armed"])
        self.assertEqual(1, out["devices_enabled"])
        self.assertEqual("2026-12-23T02:00:00Z", out["ping"]["deadline_at"])
        self.assertEqual("ENC-SES-1DX", out["ping"]["armed_by"])

    def test_arm_with_zero_devices_still_arms_and_says_so(self):
        self.record("ENC-TSK-T48", "pr")
        code, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.assertEqual((201, 0), (code, out["devices_enabled"]))

    def test_arm_with_explicit_deadline(self):
        self.record("ENC-TSK-T48", "pr")
        code, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"}, deadline_hours=2)
        self.assertEqual("2026-12-22T20:00:00Z", out["ping"]["deadline_at"])
        code, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"},
                             deadline_at="2026-12-22T17:00:00Z")
        self.assertEqual(400, code)
        code, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"}, deadline_hours=500)
        self.assertEqual(400, code)

    def test_arm_does_not_arm_when_condition_already_true(self):
        self.record("ENC-TSK-T48", "merged-main")
        code, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "pr"})
        self.assertEqual(200, code)
        self.assertEqual((False, True, "merged-main"), (out["armed"], out["already_true"], out["actual_status"]))
        self.assertEqual([], [k for k in self.ddb.push if k[0] == "PING"])
        self.record("ENC-TSK-T50", "closed", criteria=[{"description": "a", "evidence_acceptance": False}])
        code, out = self.arm({"kind": "criterion", "record_id": "ENC-TSK-T50", "criterion_index": 0})
        self.assertEqual(("terminal", False), (out["reason"], out["armed"]))

    def test_arm_refuses_unknown_record_and_bad_input(self):
        code, _ = self.arm({"kind": "status", "record_id": "ENC-TSK-ZZZ", "status": "closed"})
        self.assertEqual(404, code)
        self.record("ENC-TSK-T48", "pr", criteria=[{"description": "a"}])
        self.assertEqual(400, self.arm({"kind": "criterion", "record_id": "ENC-TSK-T48", "criterion_index": 3})[0])
        self.assertEqual(400, self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"}, label="")[0])
        self.assertEqual(400, self.call("POST", body={"trigger": {"kind": "judgment"}, "label": "x"})[0])

    def test_arm_caps_live_pings(self):
        self.record("ENC-TSK-T48", "pr")
        with mock.patch.object(pings, "MAX_LIVE_PINGS", 2):
            self.assertEqual(201, self.arm({"kind": "judgment"})[0])
            self.assertEqual(201, self.arm({"kind": "judgment"})[0])
            self.assertEqual(429, self.arm({"kind": "judgment"})[0])

    # -- ping.fire
    def test_fire_refused_for_record_trigger(self):
        self.record("ENC-TSK-T48", "pr")
        _, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        self.ddb.docs["DOC-419261DC0870"] = True
        code, err = self.call("POST", f"/{out['ping_id']}/fire", {"evidence_id": "DOC-419261DC0870"})
        self.assertEqual(409, code)
        self.assertIn("record triggers are fired by the server", err["error"])

    def test_fire_refused_for_missing_or_unknown_evidence(self):
        self.device()
        _, out = self.arm({"kind": "judgment"}, label="three cards played")
        pid = out["ping_id"]
        self.assertEqual(400, self.call("POST", f"/{pid}/fire", {})[0])
        self.assertEqual(400, self.call("POST", f"/{pid}/fire", {"evidence_id": "DOC-000000000000"})[0])
        self.assertEqual(400, self.call("POST", f"/{pid}/fire", {"evidence_id": "ENC-TSK-NOPE"})[0])
        self.assertEqual(400, self.call("POST", f"/{pid}/fire", {"evidence_id": "not-an-id"})[0])
        self.assertEqual([], self.sent)
        self.assertEqual("armed", pings.get_row(pid)["state"])

    def test_fire_with_existing_evidence_sends_once(self):
        self.device()
        self.ddb.docs["DOC-419261DC0870"] = True
        _, out = self.arm({"kind": "judgment"}, label="three cards played")
        pid = out["ping_id"]
        code, fired = self.call("POST", f"/{pid}/fire", {"evidence_id": "doc-419261dc0870"})
        self.assertEqual(200, code, fired)
        self.assertEqual((1, "DOC-419261DC0870"), (fired["delivered"], fired["evidence_id"]))
        row = pings.get_row(pid)
        self.assertEqual(("fired", "judgment", "DOC-419261DC0870"),
                         (row["state"], row["fired_reason"], row["evidence_id"]))
        self.assertEqual(409, self.call("POST", f"/{pid}/fire", {"evidence_id": "DOC-419261DC0870"})[0])
        self.assertEqual(1, len(self.sent))

    def test_fire_accepts_record_evidence(self):
        self.device()
        self.record("ENC-TSK-T48", "in-progress")
        _, out = self.arm({"kind": "judgment"})
        self.assertEqual(200, self.call("POST", f"/{out['ping_id']}/fire", {"evidence_id": "ENC-TSK-T48"})[0])

    # -- ping.cancel / ping.list
    def test_cancel_then_nothing_fires(self):
        self.device()
        self.record("ENC-TSK-T48", "pr")
        _, out = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"})
        pid = out["ping_id"]
        code, c = self.call("POST", f"/{pid}/cancel")
        self.assertEqual((200, "cancelled"), (code, c["ping"]["state"]))
        self.assertEqual(409, self.call("POST", f"/{pid}/cancel")[0])
        self.record("ENC-TSK-T48", "closed")
        pings.check(lf, now=self.now)
        self.assertEqual([], self.sent)

    def test_list_filters_and_shows_overdue(self):
        self.record("ENC-TSK-T48", "pr")
        _, a = self.arm({"kind": "status", "record_id": "ENC-TSK-T48", "status": "closed"}, deadline_hours=1)
        _, b = self.arm({"kind": "judgment"})
        self.call("POST", f"/{b['ping_id']}/cancel")
        self.now = T0 + dt.timedelta(hours=2)
        pings.check(lf, now=self.now)
        code, out = self.call("GET")
        self.assertEqual((200, 2), (code, out["count"]))
        code, out = self.call("GET", query={"state": "armed", "project_id": "enceladus"})
        self.assertEqual(1, out["count"])
        self.assertTrue(out["pings"][0]["overdue"])
        self.assertEqual(400, self.call("GET", query={"state": "bogus"})[0])

    # -- access and routing
    def test_access(self):
        self.assertEqual(403, self.call("GET", claims={"auth_mode": "cognito", "email": "x@example.com"})[0])
        with mock.patch.object(lf, "_is_cognito_session", return_value=True), \
                mock.patch.object(lf, "_is_human_cognito_principal", return_value=True):
            self.assertEqual(200, self.call("GET", claims=_claims(APPROVER))[0])
        self.assertEqual(404, self.call("POST", "/PING-zzz/fire")[0])
        self.assertEqual(405, self.call("DELETE")[0])

    def test_router_hook(self):
        event = {"requestContext": {"http": {"method": "GET", "path": "/api/v1/coordination/pings"}},
                 "rawPath": "/api/v1/coordination/pings", "headers": {}}
        with mock.patch.object(lf, "_authenticate", return_value=(SERVICE, None)):
            resp = lf.lambda_handler(event, None)
        self.assertEqual(200, resp["statusCode"], resp["body"])
        self.assertIn("pings", json.loads(resp["body"]))


if __name__ == "__main__":
    unittest.main()
