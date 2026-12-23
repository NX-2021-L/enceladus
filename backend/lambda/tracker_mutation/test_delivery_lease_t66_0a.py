"""ENC-TSK-T66-0A: the delivery_lease mutation type in the ENC-FTR-121 approval queue.

A session ASKS by filing a card; only io's approval, through escalation apply, writes a lease.
No AWS, no network.
"""
import copy
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared_layer", "python"))

from enceladus_shared import delivery_lease as dl  # noqa: E402

REPO = "NX-2021-L/enceladus"
SESSION = "ENC-SES-1FI"
PAYLOAD = {"repo": REPO, "session_id": SESSION}


def _card(status="approved", payload=None, requested_session=SESSION, approver="io@example.test", mutation_type="delivery_lease"):
    item = {
        "project_id": {"S": "enceladus"},
        "record_id": {"S": "escalation#ENC-ESC-900"},
        "item_id": {"S": "ENC-ESC-900"},
        "record_type": {"S": "escalation"},
        "status": {"S": status},
        "mutation_type": {"S": mutation_type},
        "target_record_id": {"S": "ENC-TSK-T66-0A"},
        "payload": {"S": json.dumps(PAYLOAD if payload is None else payload)},
        "justification": {"S": "delivering"},
        "requested_by": {"M": {"session_id": {"S": requested_session}, "agent_type_id": {"S": "ENC-AGT-00Y"}, "sci_present": {"BOOL": True}}},
        "events": {"L": []},
        "created_at": {"S": "2026-12-23T04:00:00Z"},
        "updated_at": {"S": "2026-12-23T04:00:00Z"},
    }
    if approver:
        item["approved_by"] = {"M": {"email": {"S": approver}, "sub": {"S": "sub-1"}}}
    return item


TASK = {
    "project_id": {"S": "enceladus"}, "record_id": {"S": "task#ENC-TSK-T66-0A"}, "item_id": {"S": "ENC-TSK-T66-0A"},
    "record_type": {"S": "task"}, "status": {"S": "in-progress"}, "title": {"S": "t"},
}


class _Ddb:
    def __init__(self, escalation):
        self.escalation = escalation
        self.items = {}
        self.puts = []
        self.updates = []

    def get_item(self, TableName=None, Key=None, **kw):
        rid = (Key or {}).get("record_id", {}).get("S", "")
        if rid.startswith("escalation#"):
            return {"Item": self.escalation}
        if rid.startswith("task#"):
            return {"Item": TASK}
        if rid.startswith("delivery-lease#"):
            item = self.items.get(rid)
            return {"Item": copy.deepcopy(item)} if item else {}
        return {}

    def put_item(self, **kw):
        item = kw["Item"]
        self.items[item["record_id"]["S"]] = copy.deepcopy(item)
        self.puts.append(kw)

    def update_item(self, **kw):
        self.updates.append(kw)
        return {}


class _Base(unittest.TestCase):
    def setUp(self):
        import lambda_function as lf

        self.lf = lf
        self.live = {"session_id": SESSION, "status": "claimed", "created_at": ""}
        self.entries = [{"repo": REPO, "read_class": "readable", "write": True}]
        self._patches = [
            mock.patch.object(lf, "ENABLE_ESCALATION_PRIMITIVE", True),
            mock.patch.object(lf, "_get_events", return_value=mock.MagicMock()),
            mock.patch.object(lf, "_gate_now", return_value=__import__("datetime").datetime(2026, 12, 23, 5, 0, tzinfo=__import__("datetime").timezone.utc)),
            mock.patch.object(lf, "_get_agent_session", side_effect=lambda sid: self.live if sid == SESSION else None),
            mock.patch.object(lf, "_delivery_lease_registry_entries", side_effect=lambda pid: self.entries),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _apply(self, escalation, ddb=None):
        ddb = ddb or _Ddb(escalation)
        with mock.patch.object(self.lf, "_get_ddb", return_value=ddb):
            resp = self.lf._handle_escalation_apply("enceladus", "ENC-ESC-900", {"write_source": {"provider": "io:test"}})
        return resp, ddb


class RegistryTests(unittest.TestCase):
    def test_delivery_lease_is_a_registered_mutation_type_with_validate_and_apply(self):
        import lambda_function as lf

        handler = lf._ESCALATION_MUTATION_HANDLERS["delivery_lease"]
        self.assertTrue(callable(handler["validate_payload"]) and callable(handler["apply"]))
        # the two legacy types are untouched
        self.assertIn("deploy_arc_change", lf._ESCALATION_MUTATION_HANDLERS)
        self.assertIn("direct_state_override", lf._ESCALATION_MUTATION_HANDLERS)

    def test_request_validation_accepts_a_good_ask_and_refuses_bad_ones(self):
        import lambda_function as lf

        v = lf._validate_delivery_lease_payload
        self.assertEqual(v(dict(PAYLOAD), "task"), "")
        self.assertNotEqual(v(dict(PAYLOAD), "issue"), "")      # the task being delivered
        self.assertNotEqual(v(dict(PAYLOAD), "feature"), "")
        self.assertNotEqual(v({"repo": REPO}, "task"), "")
        self.assertNotEqual(v({"repo": REPO, "session_id": "root"}, "task"), "")
        self.assertNotEqual(v({"repo": REPO, "session_id": SESSION, "principal_kind": "human"}, "task"), "")

    def test_filing_a_card_writes_no_lease(self):
        """The request path writes an escalation item and nothing else."""
        import lambda_function as lf

        ddb = mock.MagicMock()
        ddb.get_item.return_value = {"Item": TASK}
        body = {"mutation_type": "delivery_lease", "target_record_id": "ENC-TSK-T66-0A", "payload": dict(PAYLOAD),
                "justification": "I deliver this task", "requested_by": {"session_id": SESSION, "agent_type_id": "ENC-AGT-00Y", "sci_present": True}}
        with mock.patch.object(lf, "ENABLE_ESCALATION_PRIMITIVE", True), mock.patch.object(lf, "_get_ddb", return_value=ddb), \
             mock.patch.object(lf, "_get_project_prefix", return_value="ENC"), \
             mock.patch.object(lf, "_next_record_id", return_value="ENC-ESC-901"), \
             mock.patch.object(lf, "_notify_escalation_event"):
            resp = lf._handle_escalation_request("enceladus", body)
        self.assertEqual(resp["statusCode"], 201)
        written = [c.kwargs["Item"]["record_id"]["S"] for c in ddb.put_item.call_args_list]
        self.assertEqual(written, ["escalation#ENC-ESC-901"])
        self.assertFalse(any(r.startswith("delivery-lease#") for r in written))


class ApplyTests(_Base):
    def test_an_approved_card_writes_the_lease(self):
        resp, ddb = self._apply(_card())
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "applied")
        item = ddb.items["delivery-lease#nx-2021-l/enceladus"]
        self.assertEqual(item["session_id"], {"S": SESSION})
        self.assertEqual(item["granted_by"], {"S": "io@example.test"})
        self.assertEqual(item["escalation_id"], {"S": "ENC-ESC-900"})
        self.assertEqual(item["principal_kind"], {"S": ""})
        self.assertEqual(body["result"]["lease"]["session_id"], SESSION)

    def test_a_card_that_is_not_approved_writes_nothing(self):
        for status in ("requested", "denied", "denied_with_guidance", "expired"):
            resp, ddb = self._apply(_card(status=status))
            self.assertEqual(resp["statusCode"], 409, status)
            self.assertEqual(ddb.puts, [], status)

    def test_an_applied_card_is_not_applied_twice(self):
        card = _card()
        card["applied_at"] = {"S": "2026-12-23T04:30:00Z"}
        resp, ddb = self._apply(card)
        self.assertEqual(json.loads(resp["body"]).get("no_op"), True)
        self.assertEqual(ddb.puts, [])

    def test_the_lease_must_name_the_session_that_filed_the_card(self):
        resp, ddb = self._apply(_card(requested_session="ENC-SES-OTHER"))
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("other than the one that filed", resp["body"])
        self.assertEqual(ddb.puts, [])

    def test_a_retired_session_is_never_granted_a_lease(self):
        self.live = {"session_id": SESSION, "status": "retired"}
        resp, ddb = self._apply(_card())
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("not live", resp["body"])
        self.assertEqual(ddb.puts, [])

    def test_an_approval_with_no_recorded_approver_grants_nothing(self):
        resp, ddb = self._apply(_card(approver=""))
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("no approver", resp["body"])
        self.assertEqual(ddb.puts, [])

    def test_a_repo_that_is_not_writable_on_this_project_grants_nothing(self):
        for entries in ([], [{"repo": REPO, "read_class": "readable", "write": False}],
                        [{"repo": "NX-2021-L/finance", "read_class": "readable", "write": True}]):
            self.entries = entries
            resp, ddb = self._apply(_card())
            self.assertEqual(resp["statusCode"], 409, entries)
            self.assertIn("not a writable repo", resp["body"])
            self.assertEqual(ddb.puts, [], entries)

    def test_a_malformed_stored_payload_grants_nothing(self):
        resp, ddb = self._apply(_card(payload={"repo": REPO, "session_id": SESSION, "ttl_days": 99}))
        self.assertEqual(resp["statusCode"], 409)
        self.assertEqual(ddb.puts, [])

    def test_a_second_approved_grant_replaces_the_first(self):
        resp, ddb = self._apply(_card())
        self.assertEqual(resp["statusCode"], 200)
        first_deadline = ddb.items["delivery-lease#nx-2021-l/enceladus"]["deadline"]["S"]
        # a later approved card from a different session on the same repo, same table
        self.live = {"session_id": "ENC-SES-2ND", "status": "claimed"}
        with mock.patch.object(self.lf, "_get_agent_session", side_effect=lambda sid: self.live):
            second = _card(payload={"repo": REPO, "session_id": "ENC-SES-2ND", "ttl_days": 3}, requested_session="ENC-SES-2ND")
            second["item_id"] = {"S": "ENC-ESC-901"}
            second["record_id"] = {"S": "escalation#ENC-ESC-901"}
            ddb.escalation = second
            with mock.patch.object(self.lf, "_get_ddb", return_value=ddb):
                resp2 = self.lf._handle_escalation_apply("enceladus", "ENC-ESC-901", {"write_source": {"provider": "io:test"}})
        self.assertEqual(resp2["statusCode"], 200, resp2["body"])
        item = ddb.items["delivery-lease#nx-2021-l/enceladus"]
        self.assertEqual(item["session_id"], {"S": "ENC-SES-2ND"})
        self.assertEqual(item["lease_seq"], {"N": "2"})
        self.assertEqual(len([k for k in ddb.items if k.startswith("delivery-lease#")]), 1)
        self.assertNotEqual(item["deadline"]["S"], first_deadline)

    def test_a_build_without_the_module_fails_closed(self):
        with mock.patch.object(self.lf, "_delivery_lease", None):
            self.assertNotEqual(self.lf._validate_delivery_lease_payload(dict(PAYLOAD), "task"), "")
            resp, ddb = self._apply(_card())
        self.assertEqual(resp["statusCode"], 409)
        self.assertEqual(ddb.puts, [])


if __name__ == "__main__":
    unittest.main()
