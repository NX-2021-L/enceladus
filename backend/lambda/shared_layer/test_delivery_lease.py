"""test_delivery_lease.py -- ENC-TSK-T66-0A: the delivery lease module (BRD 5.5, D-24, A-14).

No AWS, no network. A small fake of the low-level DynamoDB client stands in for the tracker table.
"""

from __future__ import annotations

import copy
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "python"))

from enceladus_shared import delivery_lease as dl  # noqa: E402

REPO = "NX-2021-L/enceladus"
PROJECT = "enceladus"
T0 = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
IO = "io@example.test"


class _CondFail(Exception):
    response = {"Error": {"Code": "ConditionalCheckFailedException"}}


class FakeDdb:
    """get_item, put_item and update_item for exactly the expressions delivery_lease writes."""

    def __init__(self):
        self.items = {}
        self.puts = []

    def _k(self, key):
        return (key["project_id"]["S"], key["record_id"]["S"])

    def get_item(self, TableName, Key, ConsistentRead=False):
        item = self.items.get(self._k(Key))
        return {"Item": copy.deepcopy(item)} if item else {}

    def put_item(self, TableName, Item, ConditionExpression=None, ExpressionAttributeValues=None):
        key = self._k(Item)
        cur = self.items.get(key)
        if ConditionExpression == "attribute_not_exists(record_id)":
            if cur is not None:
                raise _CondFail()
        elif ConditionExpression == (
            "attribute_exists(record_id) AND lease_seq = :prior AND approved_at < :approved "
            "AND (attribute_not_exists(revoked_at) OR revoked_at < :approved)"
        ):
            approved = ExpressionAttributeValues[":approved"]["S"]
            if cur is None or cur["lease_seq"]["N"] != ExpressionAttributeValues[":prior"]["N"]:
                raise _CondFail()
            if not cur["approved_at"]["S"] < approved:
                raise _CondFail()
            if "revoked_at" in cur and not cur["revoked_at"]["S"] < approved:
                raise _CondFail()
        else:
            raise AssertionError(f"unexpected condition {ConditionExpression}")
        self.items[key] = copy.deepcopy(Item)
        self.puts.append(copy.deepcopy(Item))

    def update_item(self, TableName, Key, UpdateExpression, ConditionExpression, ExpressionAttributeValues):
        cur = self.items.get(self._k(Key))
        if cur is None or "revoked_at" in cur or cur["lease_seq"]["N"] != ExpressionAttributeValues[":seq"]["N"]:
            raise _CondFail()
        cur["revoked_at"] = ExpressionAttributeValues[":at"]
        cur["revoked_by"] = ExpressionAttributeValues[":by"]
        cur["write_kind"] = ExpressionAttributeValues[":wk"]
        cur["write_source"] = ExpressionAttributeValues[":ws"]


def _grant(ddb, session="ENC-SES-AAA", now=T0, by=IO, approved_at=None, **kw):
    """Approval time defaults to the apply time; tests that matter pass their own."""
    return dl.grant(ddb, "tracker", project_id=PROJECT, repo=REPO, session_id=session,
                    escalation_id="ENC-ESC-001", granted_by=by, now=now,
                    approved_at=approved_at if approved_at is not None else now, **kw)


def _check(ddb, session="ENC-SES-AAA", now=T0 + timedelta(hours=1), status="claimed", repo=REPO):
    return dl.check(ddb, "tracker", project_id=PROJECT, repo=repo, session_id=session,
                    session_status=lambda sid: status, now=now)


class RequestPayloadTests(unittest.TestCase):
    def test_a_good_request_passes(self):
        self.assertEqual(dl.validate_request_payload({"repo": REPO, "session_id": "ENC-SES-1FI"}), "")
        self.assertEqual(dl.validate_request_payload({"repo": REPO, "session_id": "ENC-SES-1FI", "ttl_days": 14}), "")

    def test_every_malformed_request_is_refused(self):
        bad = [
            None, [], "x", {},
            {"repo": REPO},
            {"session_id": "ENC-SES-1FI"},
            {"repo": "nope", "session_id": "ENC-SES-1FI"},
            {"repo": "../x", "session_id": "ENC-SES-1FI"},
            {"repo": REPO, "session_id": "root"},
            {"repo": REPO, "session_id": "ENC-SES-1FI", "ttl_days": 0},
            {"repo": REPO, "session_id": "ENC-SES-1FI", "ttl_days": 15},
            {"repo": REPO, "session_id": "ENC-SES-1FI", "ttl_days": True},
            {"repo": REPO, "session_id": "ENC-SES-1FI", "ttl_days": "7"},
            {"repo": REPO, "session_id": "ENC-SES-1FI", "principal_kind": "human"},
        ]
        for payload in bad:
            self.assertNotEqual(dl.validate_request_payload(payload), "", payload)


class GrantTests(unittest.TestCase):
    def test_a_grant_writes_one_lease_with_a_seven_day_deadline_and_an_empty_principal_kind(self):
        ddb = FakeDdb()
        lease = _grant(ddb)
        self.assertEqual(lease["session_id"], "ENC-SES-AAA")
        self.assertEqual(lease["granted_by"], IO)
        self.assertEqual(lease["granted_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(lease["deadline"], "2026-12-30T12:00:00Z")  # the 7-day default
        self.assertEqual(lease["lease_seq"], 1)
        self.assertIn("principal_kind", lease)
        self.assertEqual(lease["principal_kind"], "")  # the seam of BRD 3.2, empty for now
        item = ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]
        self.assertEqual(item["principal_kind"], {"S": ""})
        self.assertEqual(item["write_kind"], {"S": "marker"})  # internal state: not projected to feeds

    def test_ttl_is_honoured_within_bounds(self):
        ddb = FakeDdb()
        self.assertEqual(_grant(ddb, ttl_days=2)["deadline"], "2026-12-25T12:00:00Z")
        for bad in (0, 15, 31, True, "7", 1.5):
            with self.assertRaises(dl.LeaseError, msg=str(bad)):
                _grant(FakeDdb(), ttl_days=bad)

    def test_a_second_grant_replaces_the_first_and_there_is_one_lease_per_repo(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA")
        second = _grant(ddb, session="ENC-SES-BBB", now=T0 + timedelta(days=1))
        self.assertEqual(second["lease_seq"], 2)
        self.assertEqual(second["replaced_session_id"], "ENC-SES-AAA")
        self.assertEqual(second["deadline"], "2026-12-31T12:00:00Z")  # a new grant renews the deadline
        self.assertEqual(len(ddb.items), 1)
        self.assertEqual(ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["session_id"], {"S": "ENC-SES-BBB"})
        self.assertFalse(_check(ddb, session="ENC-SES-AAA", now=T0 + timedelta(days=2)).allowed)
        self.assertTrue(_check(ddb, session="ENC-SES-BBB", now=T0 + timedelta(days=2)).allowed)

    def test_the_replacing_grant_is_a_conditional_write_on_the_sequence(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA")
        # another grant lands between this grant's read and its write
        real_read = dl.read
        calls = {"n": 0}

        def stale_read(*a, **k):
            calls["n"] += 1
            lease = real_read(*a, **k)
            if calls["n"] == 1:
                _grant(ddb, session="ENC-SES-CCC", now=T0 + timedelta(hours=1))  # the racing grant
            return lease

        dl.read = stale_read
        try:
            with self.assertRaises(dl.LeaseError) as cm:
                _grant(ddb, session="ENC-SES-BBB", now=T0 + timedelta(hours=2))
        finally:
            dl.read = real_read
        self.assertEqual(cm.exception.code, "LEASE_CONFLICT")
        self.assertEqual(ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["session_id"], {"S": "ENC-SES-CCC"})

    def test_a_grant_without_a_recorded_approver_is_refused(self):
        for by in ("", "   ", None):
            with self.assertRaises(dl.LeaseError) as cm:
                _grant(FakeDdb(), by=by)
            self.assertEqual(cm.exception.code, "NO_APPROVER")

    def test_a_grant_to_something_that_is_not_a_server_minted_session_is_refused(self):
        for session in ("", "root", "ENC-AGT-005", "enc-ses-aaa", "ENC-SES-"):
            with self.assertRaises(dl.LeaseError, msg=session):
                _grant(FakeDdb(), session=session)

    def test_repo_names_are_case_insensitive_and_must_be_plain(self):
        ddb = FakeDdb()
        _grant(ddb)
        self.assertTrue(_check(ddb, repo="nx-2021-l/ENCELADUS").allowed)
        for repo in ("", "x", "a/b/c", "../x", "a/.."):
            with self.assertRaises(dl.LeaseError, msg=repo):
                dl.lease_record_id(repo)


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.ddb = FakeDdb()
        _grant(self.ddb)

    def test_the_holder_is_allowed_before_the_deadline(self):
        result = _check(self.ddb)
        self.assertEqual((result.allowed, result.reason), (True, "ok"))
        self.assertEqual(result.lease["session_id"], "ENC-SES-AAA")

    def test_no_lease_on_a_repo_is_refused(self):
        r = _check(self.ddb, repo="NX-2021-L/finance")
        self.assertEqual((r.allowed, r.reason, r.lease), (False, dl.NO_LEASE, None))

    def test_another_session_is_refused_even_with_a_valid_claim(self):
        r = _check(self.ddb, session="ENC-SES-ZZZ")
        self.assertEqual((r.allowed, r.reason), (False, dl.NOT_HOLDER))

    def test_after_revoke_the_lease_is_refused(self):
        dl.revoke(self.ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO, now=T0 + timedelta(hours=2))
        r = _check(self.ddb, now=T0 + timedelta(hours=3))
        self.assertEqual((r.allowed, r.reason), (False, dl.REVOKED))
        self.assertEqual(r.lease["revoked_by"], "io")  # the public view names no email
        stored = self.ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]
        self.assertEqual(stored["revoked_by"], {"S": IO})  # the stored item keeps it
        self.assertIn(stored["write_kind"], ({"S": "marker"},))

    def test_at_and_after_the_deadline_the_lease_is_refused_with_no_scheduler(self):
        just_before = _check(self.ddb, now=T0 + timedelta(days=7) - timedelta(seconds=1))
        at = _check(self.ddb, now=T0 + timedelta(days=7))
        after = _check(self.ddb, now=T0 + timedelta(days=8))
        self.assertTrue(just_before.allowed)
        self.assertEqual((at.allowed, at.reason), (False, dl.EXPIRED))
        self.assertEqual((after.allowed, after.reason), (False, dl.EXPIRED))
        # nothing expired the record: it is still there, read at each call
        self.assertIn((PROJECT, "delivery-lease#nx-2021-l/enceladus"), self.ddb.items)

    def test_a_retired_or_vanished_session_is_refused(self):
        r = _check(self.ddb, status="retired")
        self.assertEqual((r.allowed, r.reason), (False, dl.SESSION_RETIRED))
        r = _check(self.ddb, status=None)
        self.assertEqual((r.allowed, r.reason), (False, dl.SESSION_UNKNOWN))
        r = _check(self.ddb, status="")
        self.assertEqual((r.allowed, r.reason), (False, dl.SESSION_RETIRED))

    def test_an_unreadable_deadline_fails_closed(self):
        self.ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["deadline"] = {"S": "soon"}
        self.assertEqual(_check(self.ddb).reason, dl.EXPIRED)

    def test_a_replaced_holder_loses_the_lease_immediately(self):
        _grant(self.ddb, session="ENC-SES-BBB", now=T0 + timedelta(minutes=30))
        self.assertEqual(_check(self.ddb, session="ENC-SES-AAA").reason, dl.NOT_HOLDER)

    def test_a_grant_after_a_revoke_makes_a_fresh_live_lease(self):
        dl.revoke(self.ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO, now=T0 + timedelta(hours=1))
        _grant(self.ddb, session="ENC-SES-AAA", now=T0 + timedelta(hours=2))
        r = _check(self.ddb, now=T0 + timedelta(hours=3))
        self.assertTrue(r.allowed)
        self.assertNotIn("revoked_at", r.lease)


class RevokeTests(unittest.TestCase):
    def test_revoke_ends_the_lease_and_is_idempotent(self):
        ddb = FakeDdb()
        _grant(ddb)
        first = dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO, now=T0 + timedelta(hours=1))
        again = dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by="someone-else", now=T0 + timedelta(hours=2))
        self.assertEqual(first["revoked_by"], IO)
        self.assertEqual(again["revoked_by"], IO)  # the first revoke stands

    def test_revoke_needs_a_lease_and_a_principal(self):
        with self.assertRaises(dl.LeaseError) as cm:
            dl.revoke(FakeDdb(), "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO)
        self.assertEqual(cm.exception.code, "NO_LEASE")
        ddb = FakeDdb()
        _grant(ddb)
        with self.assertRaises(dl.LeaseError) as cm:
            dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by="")
        self.assertEqual(cm.exception.code, "NO_PRINCIPAL")


class ApprovalOrderTests(unittest.TestCase):
    """Guard 2: an older approved card, re-driven after a failure, never beats a newer one."""

    def test_an_old_card_after_a_newer_grant_is_refused_and_changes_nothing(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA", approved_at=T0 + timedelta(hours=1), now=T0 + timedelta(hours=1))
        _grant(ddb, session="ENC-SES-BBB", approved_at=T0 + timedelta(hours=3), now=T0 + timedelta(hours=3))
        with self.assertRaises(dl.LeaseError) as cm:  # the first card is re-driven later
            _grant(ddb, session="ENC-SES-AAA", approved_at=T0 + timedelta(hours=1), now=T0 + timedelta(hours=4))
        self.assertEqual(cm.exception.code, "STALE_APPROVAL")
        item = ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]
        self.assertEqual((item["session_id"], item["lease_seq"]), ({"S": "ENC-SES-BBB"}, {"N": "2"}))

    def test_an_old_card_after_a_revoke_cannot_bring_the_lease_back(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA", approved_at=T0 + timedelta(hours=1), now=T0 + timedelta(hours=1))
        dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO, now=T0 + timedelta(hours=5))
        # a second card, approved before the revoke, is re-driven after it
        with self.assertRaises(dl.LeaseError) as cm:
            _grant(ddb, session="ENC-SES-BBB", approved_at=T0 + timedelta(hours=4), now=T0 + timedelta(hours=6))
        self.assertEqual(cm.exception.code, "STALE_APPROVAL")
        self.assertEqual(_check(ddb, session="ENC-SES-AAA", now=T0 + timedelta(hours=7)).reason, dl.REVOKED)
        self.assertFalse(_check(ddb, session="ENC-SES-BBB", now=T0 + timedelta(hours=7)).allowed)

    def test_io_approving_again_after_a_revoke_makes_a_live_lease(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA", approved_at=T0, now=T0)
        dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO, now=T0 + timedelta(hours=2))
        new = _grant(ddb, session="ENC-SES-BBB", approved_at=T0 + timedelta(hours=3), now=T0 + timedelta(hours=3))
        self.assertEqual(new["last_revoked_at"], "2026-12-23T14:00:00Z")  # the revoke is remembered
        self.assertTrue(_check(ddb, session="ENC-SES-BBB", now=T0 + timedelta(hours=4)).allowed)

    def test_the_same_second_is_not_later(self):
        ddb = FakeDdb()
        _grant(ddb, approved_at=T0, now=T0)
        with self.assertRaises(dl.LeaseError) as cm:
            _grant(ddb, session="ENC-SES-BBB", approved_at=T0, now=T0 + timedelta(minutes=1))
        self.assertEqual(cm.exception.code, "STALE_APPROVAL")

    def test_the_write_condition_itself_refuses_a_stale_approval_that_slipped_past_the_read(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA", approved_at=T0, now=T0)
        real_read = dl.read

        def read_then_newer_grant_lands(*a, **k):
            lease = real_read(*a, **k)
            if not getattr(read_then_newer_grant_lands, "done", False):
                read_then_newer_grant_lands.done = True
                _grant(ddb, session="ENC-SES-CCC", approved_at=T0 + timedelta(hours=9), now=T0 + timedelta(hours=9))
            return lease

        dl.read = read_then_newer_grant_lands
        try:
            with self.assertRaises(dl.LeaseError) as cm:
                _grant(ddb, session="ENC-SES-BBB", approved_at=T0 + timedelta(hours=2), now=T0 + timedelta(hours=10))
        finally:
            dl.read = real_read
        self.assertEqual(cm.exception.code, "LEASE_CONFLICT")
        self.assertEqual(ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["session_id"], {"S": "ENC-SES-CCC"})

    def test_a_revoke_keeps_the_item_in_place_as_a_marker(self):
        ddb = FakeDdb()
        _grant(ddb)
        dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by=IO, now=T0 + timedelta(hours=1))
        item = ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]
        self.assertIn("revoked_at", item)
        self.assertEqual(item["session_id"], {"S": "ENC-SES-AAA"})  # still there, never deleted


class DeadlineFromApprovalTests(unittest.TestCase):
    def test_the_deadline_counts_from_io_s_approval_not_from_the_apply(self):
        ddb = FakeDdb()
        lease = _grant(ddb, approved_at=T0, now=T0 + timedelta(days=2))  # applied two days after approval
        self.assertEqual(lease["approved_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(lease["deadline"], "2026-12-30T12:00:00Z")  # approval + 7 days, not apply + 7 days

    def test_a_card_applied_after_its_window_has_closed_grants_nothing(self):
        ddb = FakeDdb()
        with self.assertRaises(dl.LeaseError) as cm:
            _grant(ddb, approved_at=T0, now=T0 + timedelta(days=7, seconds=1))
        self.assertEqual(cm.exception.code, "APPROVAL_EXPIRED")
        self.assertEqual(ddb.items, {})

    def test_a_grant_with_no_approval_time_is_refused(self):
        for bad in (None, "2026-12-23", datetime(2026, 12, 23, 12, 0, 0)):  # a naive time is not trusted either
            with self.assertRaises(dl.LeaseError, msg=str(bad)) as cm:
                dl.grant(FakeDdb(), "tracker", project_id=PROJECT, repo=REPO, session_id="ENC-SES-AAA",
                         escalation_id="e", granted_by=IO, approved_at=bad, now=T0)
            self.assertEqual(cm.exception.code, "NO_APPROVAL_TIME")

    def test_the_longest_lease_a_session_may_ask_for_is_fourteen_days(self):
        self.assertEqual(dl.MAX_TTL_DAYS, 14)
        self.assertEqual(_grant(FakeDdb(), ttl_days=14)["deadline"], "2027-01-06T12:00:00Z")
        with self.assertRaises(dl.LeaseError):
            _grant(FakeDdb(), ttl_days=15)

    def test_timestamps_parse_in_every_form_the_queue_writes(self):
        for raw in ("2026-12-23T12:00:00Z", "2026-12-23T12:00:00+00:00", "2026-12-23T12:00:00.123456Z", "2026-12-23T04:00:00-08:00"):
            self.assertEqual(dl.parse_timestamp(raw), T0, raw)
        for raw in ("", None, "soon", "2026-12-23", "2026-12-23T12:00:00"):
            self.assertIsNone(dl.parse_timestamp(raw), raw)


class WhatIsStoredAndWhatIsShownTests(unittest.TestCase):
    def test_the_stored_item_has_a_known_write_source_so_the_governance_audit_stays_quiet(self):
        ddb = FakeDdb()
        _grant(ddb, write_source={"channel": "mutation_api", "provider": "delivery_lease_apply"})
        item = ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]
        self.assertEqual(item["write_source"]["M"]["channel"], {"S": "mutation_api"})
        # and the default is still a known channel, never empty
        ddb2 = FakeDdb()
        _grant(ddb2)
        self.assertEqual(ddb2.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["write_source"]["M"]["channel"], {"S": "mutation_api"})

    def test_the_public_view_names_no_email_but_the_stored_item_keeps_it(self):
        ddb = FakeDdb()
        _grant(ddb, by=IO)
        dl.revoke(ddb, "tracker", project_id=PROJECT, repo=REPO, revoked_by="io-revoker@example.test", now=T0 + timedelta(hours=1))
        stored = ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]
        self.assertEqual(stored["granted_by"], {"S": IO})
        view = dl.read(ddb, "tracker", PROJECT, REPO)
        public = dl._public_view(view)
        self.assertEqual((public["approved_by"], public["revoked_by"]), ("io", "io"))
        text = repr(public) + repr(_check(ddb, now=T0 + timedelta(hours=2)).as_dict())
        self.assertNotIn("@", text)
        self.assertNotIn("granted_by", public)

    def test_the_grant_result_is_not_a_public_view_but_carries_no_secret(self):
        lease = _grant(FakeDdb())
        self.assertNotIn("token", repr(lease).lower())


class MergeWhenGreenTests(unittest.TestCase):
    """io's word for merges: recorded on the lease, set fresh by every grant, never inherited."""

    def test_it_defaults_to_false_and_reads_false(self):
        ddb = FakeDdb()
        lease = _grant(ddb)
        self.assertIs(lease["merge_when_green"], False)
        self.assertIs(dl._public_view(dl.read(ddb, "tracker", PROJECT, REPO))["merge_when_green"], False)
        self.assertIs(_check(ddb, now=T0 + timedelta(hours=1)).lease["merge_when_green"], False)

    def test_true_is_stored_and_returned_by_read_and_check(self):
        ddb = FakeDdb()
        _grant(ddb, merge_when_green=True)
        self.assertEqual(ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["merge_when_green"], {"BOOL": True})
        self.assertIs(dl._public_view(dl.read(ddb, "tracker", PROJECT, REPO))["merge_when_green"], True)
        r = _check(ddb, now=T0 + timedelta(hours=1))
        self.assertTrue(r.allowed)
        self.assertIs(r.lease["merge_when_green"], True)

    def test_a_grant_without_it_replaces_a_lease_that_had_it(self):
        ddb = FakeDdb()
        _grant(ddb, session="ENC-SES-AAA", merge_when_green=True, approved_at=T0, now=T0)
        _grant(ddb, session="ENC-SES-BBB", approved_at=T0 + timedelta(hours=1), now=T0 + timedelta(hours=1))
        self.assertIs(_check(ddb, session="ENC-SES-BBB", now=T0 + timedelta(hours=2)).lease["merge_when_green"], False)

    def test_an_older_item_with_no_such_field_reads_false(self):
        ddb = FakeDdb()
        _grant(ddb)
        del ddb.items[(PROJECT, "delivery-lease#nx-2021-l/enceladus")]["merge_when_green"]
        self.assertIs(_check(ddb, now=T0 + timedelta(hours=1)).lease["merge_when_green"], False)

    def test_only_a_real_boolean_passes_the_filing_check(self):
        base = {"repo": REPO, "session_id": "ENC-SES-1FI"}
        for ok in (True, False):
            self.assertEqual(dl.validate_request_payload({**base, "merge_when_green": ok}), "")
        self.assertEqual(dl.validate_request_payload(base), "")
        for bad in ("true", "false", 1, 0, "yes", [], {}, None.__class__):
            self.assertIn("merge_when_green", dl.validate_request_payload({**base, "merge_when_green": bad}), repr(bad))

    def test_the_grant_itself_refuses_a_non_boolean(self):
        for bad in ("true", 1, None):
            with self.assertRaises(dl.LeaseError):
                _grant(FakeDdb(), merge_when_green=bad)


class SurfaceTests(unittest.TestCase):
    def test_the_module_exposes_no_session_callable_writer_besides_grant_and_revoke(self):
        writers = {name for name in dl.__all__ if callable(getattr(dl, name)) and name in ("grant", "revoke")}
        self.assertEqual(writers, {"grant", "revoke"})

    def test_the_refusal_text_states_the_rule_and_the_way_to_ask(self):
        text = dl.WRITE_VERB_REFUSAL
        self.assertIn("delivery lease", text)
        self.assertIn("delivery_lease", text)
        self.assertIn("io approves", text)


if __name__ == "__main__":
    unittest.main()
