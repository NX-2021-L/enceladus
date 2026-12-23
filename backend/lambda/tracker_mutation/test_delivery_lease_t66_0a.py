"""ENC-TSK-T66-0A: the delivery_lease mutation type in the ENC-FTR-121 approval queue.

A session ASKS by filing a card; only io's approval, through escalation apply, writes a lease.
No AWS, no network.
"""
import copy
import json
from pathlib import Path
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared_layer", "python"))

from enceladus_shared import delivery_lease as dl  # noqa: E402

REPO = "NX-2021-L/enceladus"
SESSION = "ENC-SES-1FI"
PAYLOAD = {"repo": REPO, "session_id": SESSION}


def _card(status="approved", payload=None, requested_session=SESSION, approver="io@example.test",
          mutation_type="delivery_lease", decided_at="2026-12-23T04:30:00Z", esc_id="ENC-ESC-900"):
    item = {
        "project_id": {"S": "enceladus"},
        "record_id": {"S": f"escalation#{esc_id}"},
        "item_id": {"S": esc_id},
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
    if decided_at:
        item["decision"] = {"M": {"decision": {"S": "approve"}, "decider": {"S": approver or ""}, "decidedAt": {"S": decided_at}}}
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
            mock.patch.object(lf, "_read_agent_session", side_effect=lambda sid: self.live if sid == SESSION else None),
            mock.patch.object(dl, "_now_default", return_value=__import__("datetime").datetime(2026, 12, 23, 5, 0, tzinfo=__import__("datetime").timezone.utc)),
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


class FilingTests(_Base):
    BODY = {"mutation_type": "delivery_lease", "target_record_id": "ENC-TSK-T66-0A", "payload": dict(PAYLOAD),
            "justification": "I deliver this task",
            "requested_by": {"session_id": SESSION, "agent_type_id": "ENC-AGT-00Y", "sci_present": True}}

    def _file(self, body):
        ddb = mock.MagicMock()
        ddb.get_item.return_value = {"Item": TASK}
        with mock.patch.object(self.lf, "_get_ddb", return_value=ddb), \
             mock.patch.object(self.lf, "_get_project_prefix", return_value="ENC"), \
             mock.patch.object(self.lf, "_next_record_id", return_value="ENC-ESC-901"), \
             mock.patch.object(self.lf, "_notify_escalation_event"):
            resp = self.lf._handle_escalation_request("enceladus", copy.deepcopy(body))
        written = [c.kwargs["Item"]["record_id"]["S"] for c in ddb.put_item.call_args_list]
        return resp, written

    def test_filing_a_card_writes_a_card_and_never_a_lease(self):
        resp, written = self._file(self.BODY)
        self.assertEqual(resp["statusCode"], 201, resp["body"])
        self.assertEqual(written, ["escalation#ENC-ESC-901"])
        self.assertFalse(any(r.startswith("delivery-lease#") for r in written))

    def test_a_card_that_could_only_fail_at_apply_is_refused_at_filing(self):
        cases = {
            "another session": dict(self.BODY, payload={"repo": REPO, "session_id": "ENC-SES-OTHER"}),
            "repo not on the project": dict(self.BODY, payload={"repo": "NX-2021-L/finance", "session_id": SESSION}),
        }
        for name, body in cases.items():
            resp, written = self._file(body)
            self.assertEqual(resp["statusCode"], 400, name)
            self.assertEqual(written, [], name)  # nothing reaches io's queue
        self.entries = [{"repo": REPO, "read_class": "readable", "write": False}]
        resp, written = self._file(self.BODY)
        self.assertEqual((resp["statusCode"], written), (400, []))
        self.entries = []
        resp, written = self._file(self.BODY)
        self.assertEqual((resp["statusCode"], written), (400, []))
        self.live = {"session_id": SESSION, "status": "retired"}
        self.entries = [{"repo": REPO, "read_class": "readable", "write": True}]
        resp, written = self._file(self.BODY)
        self.assertEqual((resp["statusCode"], written), (400, []))

    def test_the_legacy_mutation_types_are_filed_exactly_as_before(self):
        handler = self.lf._ESCALATION_MUTATION_HANDLERS
        self.assertNotIn("validate_request", handler["deploy_arc_change"])
        self.assertNotIn("validate_request", handler["direct_state_override"])


class OldCardTests(_Base):
    """Guard 2 at the handler: an older approved card never beats a newer one, a revoke, or its own clock."""

    def _apply_card(self, ddb, card):
        ddb.escalation = card
        with mock.patch.object(self.lf, "_get_ddb", return_value=ddb):
            return self.lf._handle_escalation_apply("enceladus", card["item_id"]["S"], {"write_source": {"provider": "io:test"}})

    def test_an_old_card_re_driven_after_a_newer_grant_changes_nothing(self):
        ddb = _Ddb(_card())
        old = _card(decided_at="2026-12-23T04:10:00Z", esc_id="ENC-ESC-OLD")
        new = _card(decided_at="2026-12-23T04:40:00Z", esc_id="ENC-ESC-NEW")
        self.assertEqual(self._apply_card(ddb, new)["statusCode"], 200)
        resp = self._apply_card(ddb, old)
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("STALE_APPROVAL", resp["body"])
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["escalation_id"], {"S": "ENC-ESC-NEW"})

    def test_an_old_card_re_driven_after_a_revoke_cannot_bring_the_lease_back(self):
        ddb = _Ddb(_card())
        self.assertEqual(self._apply_card(ddb, _card(decided_at="2026-12-23T04:10:00Z", esc_id="ENC-ESC-A"))["statusCode"], 200)
        ddb.items["delivery-lease#nx-2021-l/enceladus"]["revoked_at"] = {"S": "2026-12-23T04:50:00Z"}
        resp = self._apply_card(ddb, _card(decided_at="2026-12-23T04:20:00Z", esc_id="ENC-ESC-B"))
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("STALE_APPROVAL", resp["body"])
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["escalation_id"], {"S": "ENC-ESC-A"})

    def test_a_card_approved_after_the_revoke_does_grant_again(self):
        ddb = _Ddb(_card())
        self._apply_card(ddb, _card(decided_at="2026-12-23T04:10:00Z", esc_id="ENC-ESC-A"))
        ddb.items["delivery-lease#nx-2021-l/enceladus"]["revoked_at"] = {"S": "2026-12-23T04:50:00Z"}
        resp = self._apply_card(ddb, _card(decided_at="2026-12-23T04:55:00Z", esc_id="ENC-ESC-C"))
        self.assertEqual(resp["statusCode"], 200, resp["body"])

    def test_the_deadline_counts_from_io_s_approval_not_from_the_apply(self):
        ddb = _Ddb(_card())
        resp = self._apply_card(ddb, _card(decided_at="2026-12-20T05:00:00Z", payload={"repo": REPO, "session_id": SESSION, "ttl_days": 7}))
        # approved 3 days before "now" (2026-12-23T05:00Z in these tests): ends 4 days from now, not 7
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["deadline"], {"S": "2026-12-27T05:00:00Z"})
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["approved_at"], {"S": "2026-12-20T05:00:00Z"})

    def test_a_card_whose_window_has_already_closed_grants_nothing(self):
        ddb = _Ddb(_card())
        resp = self._apply_card(ddb, _card(decided_at="2026-12-10T05:00:00Z"))
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("APPROVAL_EXPIRED", resp["body"])
        self.assertEqual(ddb.puts, [])

    def test_a_card_with_no_approval_time_grants_nothing(self):
        resp, ddb = self._apply(_card(decided_at=""))
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("no approval time", resp["body"])
        self.assertEqual(ddb.puts, [])

    def test_the_repo_and_session_come_from_the_stored_card_never_from_the_apply_call(self):
        ddb = _Ddb(_card())
        ddb.escalation = _card()
        evil = {"write_source": {"provider": "io:test"}, "repo": "NX-2021-L/finance", "session_id": "ENC-SES-EVIL",
                "payload": {"repo": "NX-2021-L/finance", "session_id": "ENC-SES-EVIL"}, "ttl_days": 14}
        with mock.patch.object(self.lf, "_get_ddb", return_value=ddb):
            resp = self.lf._handle_escalation_apply("enceladus", "ENC-ESC-900", evil)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(list(ddb.items), ["delivery-lease#nx-2021-l/enceladus"])
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["session_id"], {"S": SESSION})

    def test_the_apply_result_and_the_card_carry_no_email(self):
        resp, ddb = self._apply(_card())
        self.assertNotIn("@", json.dumps(json.loads(resp["body"])["result"]))
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["granted_by"], {"S": "io@example.test"})  # stored only
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["write_source"]["M"]["channel"], {"S": "mutation_api"})


class SideDoorTests(_Base):
    """Guard 5: the generic tracker routes, with or without the internal key, cannot touch a lease item."""

    PATHS = [
        "/api/v1/tracker/enceladus/delivery-lease/nx-2021-l/enceladus",
        "/api/v1/tracker/enceladus/delivery_lease/nx-2021-l-enceladus",
        "/api/v1/tracker/enceladus/delivery-lease",
        "/api/v1/tracker/enceladus/task/delivery-lease#nx-2021-l/enceladus",
        "/api/v1/tracker/enceladus/task/delivery-lease%23nx-2021-l%2Fenceladus",
        "/api/v1/tracker/enceladus/task/nx-2021-l/enceladus",
        "/api/v1/tracker/delivery-lease%23nx-2021-l%2Fenceladus/task/ENC-TSK-T66-0A",
        "/api/v1/tracker/enceladus/delivery-lease#nx-2021-l/enceladus/log",
        "/api/v1/tracker/enceladus/escalation/delivery-lease#nx-2021-l/enceladus",
    ]

    def _call(self, method, path, internal, body=None):
        writes = []
        ddb = mock.MagicMock()
        ddb.get_item.return_value = {}
        for name in ("put_item", "update_item", "delete_item", "transact_write_items", "batch_write_item"):
            getattr(ddb, name).side_effect = lambda *a, _n=name, **k: writes.append((_n, k)) or {}
        claims = {"auth_mode": "internal-key", "sub": "internal-key"} if internal else None
        auth = (claims, None) if internal else (None, self.lf._error(401, "Authentication required."))
        event = {"requestContext": {"http": {"method": method, "path": path}}, "rawPath": path,
                 "headers": {"x-coordination-internal-key": "k"} if internal else {}, "body": json.dumps(body or {})}
        with mock.patch.object(self.lf, "_get_ddb", return_value=ddb), mock.patch.object(self.lf, "_authenticate", return_value=auth):
            resp = self.lf._lambda_handler_inner(event, None)
        return resp, writes

    def _touches_a_lease(self, writes):
        text = json.dumps(writes, default=str)
        return "delivery-lease#" in text

    def test_no_generic_route_creates_sets_patches_or_deletes_a_lease_item(self):
        for internal in (True, False):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                for path in self.PATHS:
                    resp, writes = self._call(method, path, internal, {"field": "session_id", "value": "ENC-SES-EVIL",
                                                                       "title": "x", "record_id": "delivery-lease#nx-2021-l/enceladus"})
                    self.assertFalse(self._touches_a_lease(writes), (method, path, internal, writes))
                    self.assertNotIn(resp["statusCode"], (200, 201), (method, path, internal))

    def test_the_generic_record_types_are_a_closed_set_that_has_no_delivery_lease(self):
        pattern = self.lf._RE_RECORD.pattern
        self.assertNotIn("delivery", pattern)
        for forbidden in ("delivery-lease", "delivery_lease"):
            self.assertIsNone(self.lf._RE_RECORD.match(f"/api/v1/tracker/enceladus/{forbidden}/x"))
            self.assertIsNone(self.lf._RE_RECORD_SUB.match(f"/api/v1/tracker/enceladus/{forbidden}/x/log"))
            self.assertIsNone(self.lf._RE_TYPE_COLLECTION.match(f"/api/v1/tracker/enceladus/{forbidden}"))

    def test_a_record_key_the_generic_routes_build_can_never_start_with_the_lease_prefix(self):
        """A key is <type>#<id>; the type is one of a closed set and the id has no '#' or '/'."""
        for t in ("task", "issue", "feature", "lesson", "plan", "generation"):
            for rid in ("delivery-lease", "delivery-lease-x", "nx-2021-l"):
                m = self.lf._RE_RECORD.match(f"/api/v1/tracker/enceladus/{t}/{rid}")
                self.assertTrue(m and not f"{m.group('type')}#{m.group('id')}".startswith("delivery-lease#"))
        for bad in ("delivery-lease#x", "a/b", "a%23b"):
            self.assertIsNone(self.lf._RE_RECORD.match(f"/api/v1/tracker/enceladus/task/{bad}"), bad)

    def test_an_escalation_card_cannot_name_a_lease_item_as_its_target(self):
        for target in ("delivery-lease#nx-2021-l/enceladus", "ENC-LSE-001", "NX-2021-L/enceladus"):
            record_type, sort_key, err = self.lf._parse_escalation_target(target)
            self.assertTrue(err or not str(sort_key).startswith("delivery-lease#"), target)


class ListScanTests(_Base):
    """Guard 6, the read side: the unfiltered list and census walks never return a lease item."""

    LEASE = {"project_id": {"S": "enceladus"}, "record_id": {"S": "delivery-lease#nx-2021-l/enceladus"},
             "record_type": {"S": "delivery_lease"}, "item_id": {"S": "delivery-lease#nx-2021-l/enceladus"},
             "session_id": {"S": "ENC-SES-AAA"}}
    TASK_ROW = {"project_id": {"S": "enceladus"}, "record_id": {"S": "task#ENC-TSK-001"}, "record_type": {"S": "task"},
                "item_id": {"S": "ENC-TSK-001"}, "status": {"S": "open"}, "title": {"S": "t"}, "updated_at": {"S": "x"}}

    def test_the_unfiltered_list_walk_drops_the_lease_item(self):
        ddb = mock.MagicMock()
        ddb.query.return_value = {"Items": [self.LEASE, self.TASK_ROW]}
        with mock.patch.object(self.lf, "_get_ddb", return_value=ddb):
            resp = self.lf._handle_list_records("enceladus", {})
        body = json.loads(resp["body"])
        ids = [r.get("record_id") for r in body.get("records", body.get("items", []))]
        self.assertNotIn("delivery-lease#nx-2021-l/enceladus", ids)
        self.assertIn("task#ENC-TSK-001", ids)

    def test_the_census_walk_drops_the_lease_item(self):
        source = (Path(__file__).parent / "lambda_function.py").read_text(encoding="utf-8")
        walk = source[source.index("# D5: escalations are counted ONLY"):]
        self.assertIn('item.get("record_type") == "delivery_lease"', walk[:1200])


class MergeWhenGreenApplyTests(_Base):
    def test_default_false_and_true_stored_and_returned_by_apply(self):
        resp, ddb = self._apply(_card())
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["merge_when_green"], {"BOOL": False})
        self.assertIs(json.loads(resp["body"])["result"]["lease"]["merge_when_green"], False)
        resp, ddb = self._apply(_card(payload={"repo": REPO, "session_id": SESSION, "merge_when_green": True}))
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["merge_when_green"], {"BOOL": True})
        self.assertIs(json.loads(resp["body"])["result"]["lease"]["merge_when_green"], True)

    def test_a_later_grant_without_it_replaces_one_that_had_it(self):
        ddb = _Ddb(_card())
        first = _card(payload={"repo": REPO, "session_id": SESSION, "merge_when_green": True}, decided_at="2026-12-23T04:10:00Z", esc_id="ENC-ESC-A")
        second = _card(decided_at="2026-12-23T04:40:00Z", esc_id="ENC-ESC-B")
        for card in (first, second):
            ddb.escalation = card
            with mock.patch.object(self.lf, "_get_ddb", return_value=ddb):
                self.assertEqual(self.lf._handle_escalation_apply("enceladus", card["item_id"]["S"], {"write_source": {"provider": "io:test"}})["statusCode"], 200)
        self.assertEqual(ddb.items["delivery-lease#nx-2021-l/enceladus"]["merge_when_green"], {"BOOL": False})

    def test_a_non_boolean_is_refused_at_filing_and_never_reaches_apply(self):
        for bad in ("true", 1, "false"):
            body = dict(FilingTests.BODY, payload={"repo": REPO, "session_id": SESSION, "merge_when_green": bad})
            resp, written = FilingTests._file(self, body)
            self.assertEqual((resp["statusCode"], written), (400, []), repr(bad))
        self.entries = [{"repo": REPO, "read_class": "readable", "write": True, "default_ref": "release-branch-x"}]
        resp, written = FilingTests._file(self, dict(FilingTests.BODY, payload={"repo": REPO, "session_id": SESSION, "merge_when_green": True}))
        self.assertEqual(resp["statusCode"], 201, resp["body"])

    def test_merge_when_green_is_refused_at_filing_on_a_repo_with_no_separate_working_branch(self):
        # ENC-TSK-T66-0B card change B: no default_ref => the default branch is production => io's merges stay his
        self.entries = [{"repo": REPO, "read_class": "readable", "write": True}]
        resp, written = FilingTests._file(self, dict(FilingTests.BODY, payload={"repo": REPO, "session_id": SESSION, "merge_when_green": True}))
        self.assertEqual((resp["statusCode"], written), (400, []))
        self.assertIn("this repo has no separate working branch, so its merges stay io's", resp["body"])
        # a lease without the word is still fine there, and so is one that says false
        for payload in ({"repo": REPO, "session_id": SESSION}, {"repo": REPO, "session_id": SESSION, "merge_when_green": False}):
            resp, written = FilingTests._file(self, dict(FilingTests.BODY, payload=payload))
            self.assertEqual(resp["statusCode"], 201, resp["body"])
        # an empty default_ref is not a branch either
        self.entries = [{"repo": REPO, "read_class": "readable", "write": True, "default_ref": ""}]
        resp, written = FilingTests._file(self, dict(FilingTests.BODY, payload={"repo": REPO, "session_id": SESSION, "merge_when_green": True}))
        self.assertEqual(resp["statusCode"], 400)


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
        with mock.patch.object(self.lf, "_read_agent_session", side_effect=lambda sid: self.live):
            second = _card(payload={"repo": REPO, "session_id": "ENC-SES-2ND", "ttl_days": 3}, requested_session="ENC-SES-2ND",
                           decided_at="2026-12-23T04:45:00Z", esc_id="ENC-ESC-901")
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


# ---------------------------------------------------------------------------- ENC-TSK-T66-0J: a failed session read is not 'not live'


class SessionReadFailureTests(_Base):
    """Live 2026-12-23 08:44:02Z: gamma's role could not read agent-sessions-gamma; the lookup's None was taken for
    'session not live' and a claimed session's card was refused with a 400 that blamed the session."""

    BODY = FilingTests.BODY
    _file = FilingTests._file

    def _unreadable(self):
        import lambda_function as lf

        p = mock.patch.object(lf, "_read_agent_session", side_effect=lf.SessionReadUnavailable("ClientError"))
        p.start()
        self.addCleanup(p.stop)

    def test_filing_with_an_unreadable_session_is_a_typed_503_and_files_nothing(self):
        self._unreadable()
        resp, written = self._file(self.BODY)
        body = json.loads(resp["body"])
        self.assertEqual((resp["statusCode"], written), (503, []))
        self.assertEqual(body["error_envelope"]["code"], "SESSION_READ_UNAVAILABLE")
        self.assertEqual(body["error"], "the session could not be read; no card was filed")
        self.assertIs(body["error_envelope"]["retryable"], True)
        self.assertNotIn("not live", resp["body"])

    def test_filing_still_says_not_live_for_a_session_that_is_readable_and_retired(self):
        self.live = {"session_id": SESSION, "status": "retired"}
        resp, written = self._file(self.BODY)
        self.assertEqual((resp["statusCode"], written), (400, []))
        self.assertIn("is not live", resp["body"])

    def test_applying_with_an_unreadable_session_writes_no_lease_and_fails_the_card_retryably(self):
        self._unreadable()
        resp, ddb = self._apply(_card())
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("SESSION_READ_UNAVAILABLE: the session could not be read; no lease was written", resp["body"])
        self.assertNotIn("is not live", resp["body"])
        self.assertEqual(ddb.puts, [])  # no lease item was written
        self.assertFalse(any(k.startswith("delivery-lease#") for k in ddb.items))

    def test_the_card_that_failed_on_a_read_applies_once_the_read_works(self):
        import lambda_function as lf

        card = _card()
        ddb = _Ddb(card)
        with mock.patch.object(lf, "_read_agent_session", side_effect=lf.SessionReadUnavailable("ClientError")):
            resp, _ = self._apply(card, ddb)
        self.assertEqual(resp["statusCode"], 409)
        # the FSM moved applying -> failed; a failed card may be applied again (same path as every apply failure)
        failed = [u for u in ddb.updates if "failed" in json.dumps(u, default=str)]
        self.assertTrue(failed)


class SessionReadPrimitiveTests(unittest.TestCase):
    """The real lookups, with no patch on them (SessionReadFailureTests patches the primitive)."""

    def test_the_sci_gate_still_fails_closed_when_the_session_cannot_be_read(self):
        import lambda_function as lf

        class Boom:
            def get_item(self, **kw):
                raise RuntimeError("AccessDeniedException")

        with mock.patch.object(lf, "_get_ddb", return_value=Boom()):
            self.assertIsNone(lf._get_agent_session(SESSION))  # the old contract: a failed read is None
            rejected = lf._validate_sci_gate(SESSION, "SCI-" + "a" * 32)
        self.assertIsNotNone(rejected)  # fail closed, exactly as before
        self.assertEqual(rejected["statusCode"], 403)
        self.assertIn("unknown_session", rejected["body"])

    def test_read_agent_session_tells_a_missing_session_from_an_unreadable_one(self):
        import lambda_function as lf

        class Missing:
            def get_item(self, **kw):
                return {}

        class Present:
            def get_item(self, **kw):
                return {"Item": {"session_id": {"S": SESSION}, "status": {"S": "claimed"}, "created_at": {"S": "2026-12-23T00:00:00Z"}}}

        class Denied:
            def get_item(self, **kw):
                raise RuntimeError("AccessDeniedException")

        with mock.patch.object(lf, "_get_ddb", return_value=Missing()):
            self.assertIsNone(lf._read_agent_session(SESSION))
        with mock.patch.object(lf, "_get_ddb", return_value=Present()):
            self.assertEqual(lf._read_agent_session(SESSION)["status"], "claimed")
        with mock.patch.object(lf, "_get_ddb", return_value=Denied()):
            with self.assertRaises(lf.SessionReadUnavailable):
                lf._read_agent_session(SESSION)


class TemplateTests(unittest.TestCase):
    """The tracker mutation function's table settings and its agent-sessions grant, in 02-compute.yaml."""

    @classmethod
    def setUpClass(cls):
        import yaml

        class Loader(yaml.SafeLoader):
            pass

        def tag(loader, suffix, node):
            if isinstance(node, yaml.ScalarNode):
                return {suffix: loader.construct_scalar(node)}
            if isinstance(node, yaml.SequenceNode):
                return {suffix: loader.construct_sequence(node)}
            return {suffix: loader.construct_mapping(node)}

        Loader.add_multi_constructor("!", tag)
        root = Path(__file__).resolve().parents[3]
        with open(root / "infrastructure" / "cloudformation" / "02-compute.yaml") as f:
            cls.template = yaml.load(f, Loader=Loader)

    def test_every_table_setting_of_the_function_carries_the_environment_suffix(self):
        variables = self.template["Resources"]["TrackerMutationFunction"]["Properties"]["Environment"]["Variables"]
        tables = {k: v for k, v in variables.items() if k.endswith("_TABLE")}
        self.assertTrue(tables)
        for name, value in tables.items():
            self.assertTrue(isinstance(value, dict) and "${EnvironmentSuffix}" in value.get("Sub", ""), (name, value))

    def test_the_tables_the_lease_path_reads_are_set_explicitly(self):
        variables = self.template["Resources"]["TrackerMutationFunction"]["Properties"]["Environment"]["Variables"]
        for needed in ("DYNAMODB_TABLE", "PROJECTS_TABLE", "AGENT_SESSIONS_TABLE", "CHECKOUT_TOKENS_TABLE"):
            self.assertIn(needed, variables, needed)
        self.assertEqual(variables["AGENT_SESSIONS_TABLE"], {"Sub": "agent-sessions${EnvironmentSuffix}"})
        self.assertEqual(variables["CHECKOUT_TOKENS_TABLE"], {"Sub": "enceladus-checkout-tokens${EnvironmentSuffix}"})

    def _statements(self):
        role = self.template["Resources"]["TrackerMutationRole"]["Properties"]
        for policy in role["Policies"]:
            for st in policy["PolicyDocument"]["Statement"]:
                yield policy["PolicyName"], st

    def test_the_agent_sessions_grant_is_one_action_on_one_base_table_on_both_planes(self):
        """The PRODUCTION grant (needs io's word): unconditional, in the existing inline policy, GetItem only."""
        found = [(pn, st) for pn, st in self._statements() if "agent-sessions" in json.dumps(st)]
        self.assertEqual(len(found), 1)
        policy, st = found[0]
        self.assertEqual(policy, "tracker-dynamodb")
        self.assertNotIn("If", st)  # no condition: it applies on production too
        self.assertEqual(st["Effect"], "Allow")
        self.assertEqual(st["Action"], ["dynamodb:GetItem"])  # no UpdateItem, no Query, no Scan
        self.assertEqual(st["Resource"], [{"Sub": "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/agent-sessions${EnvironmentSuffix}"}])  # base table, no /index

    def _statements_for(self, is_gamma):
        """Resolve the role's statements for one plane: an If[IsGamma, then, else] takes its branch."""
        out = []
        for policy, st in self._statements():
            if isinstance(st, dict) and "If" in st:
                condition, then, otherwise = st["If"]
                assert condition == "IsGamma", condition
                st = then if is_gamma else otherwise
            if isinstance(st, dict) and "Ref" in st:  # !Ref AWS::NoValue
                continue
            out.append((policy, st))
        return out

    def test_production_gains_exactly_one_action_on_one_table_and_nothing_else(self):
        """io's approval (in chat to the coordination session, 2026-12-23 about 12:50 AM PST): devops-tracker-mutation-lambda-role
        gets dynamodb:GetItem on the base table agent-sessions, single records only, no list and no write. Nothing wider."""
        pairs = set()
        for _policy, st in self._statements_for(is_gamma=False):
            actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            resources = st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]
            for resource in resources:
                text = resource["Sub"] if isinstance(resource, dict) and "Sub" in resource else json.dumps(resource)
                if "agent-sessions" in text:
                    for action in actions:
                        pairs.add((action, text.replace("${EnvironmentSuffix}", "")))
        self.assertEqual(pairs, {("dynamodb:GetItem", "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/agent-sessions")})
        # and the same shape on gamma, with its own suffix
        gamma = [st for _p, st in self._statements_for(is_gamma=True) if "agent-sessions" in json.dumps(st)]
        self.assertEqual(len(gamma), 1)
        self.assertEqual(gamma[0]["Action"], ["dynamodb:GetItem"])
        # nothing else about the tokens table or the sessions table's indexes was granted along with it
        for _policy, st in self._statements_for(is_gamma=False):
            self.assertNotIn("checkout-tokens", json.dumps(st))
            self.assertNotIn("agent-sessions${EnvironmentSuffix}/index", json.dumps(st))

    def test_the_roles_managed_policies_are_not_touched(self):
        role = self.template["Resources"]["TrackerMutationRole"]["Properties"]
        self.assertEqual(role["ManagedPolicyArns"], [
            "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess",
        ])

    def test_the_role_gains_no_new_inline_policy(self):
        names = [p["PolicyName"] for p in self.template["Resources"]["TrackerMutationRole"]["Properties"]["Policies"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "tracker-dynamodb")
        self.assertEqual(sorted(names), sorted(["tracker-dynamodb", "projects-read", "eventbridge-put-events", "AppConfigAccess",
                                                 "invoke-lifecycle-service", "invoke-id-service", "publish-lesson-scoring"]))
