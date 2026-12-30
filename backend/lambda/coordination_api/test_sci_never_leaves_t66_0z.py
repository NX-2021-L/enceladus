"""ENC-TSK-T66-0Z / ENC-ISS-953: a session's stored claim token is in no answer and no log line.

A made-up marker is stored as the session's token. For list, get, claim, retire, both sweeps and
the checkout-release backfill, the marker (and anything shaped like an sci) must be absent from
the handler's whole answer and from every captured log record. The one exception is the claim
answer's own top-level ``sci`` field. Moto stands in for DynamoDB; no AWS, no network.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import logging
import os
import pathlib
import re
import sys
import types
import unittest
from unittest import mock

import boto3
from moto import mock_aws

os.environ.setdefault("AWS_DEFAULT_REGION", "us-west-2")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "shared_layer" / "python"))

import config  # noqa: E402
import agent_id_alloc as alloc  # noqa: E402

_spec = importlib.util.spec_from_file_location("coordination_lambda_t66_0z", HERE / "lambda_function.py")
coord = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = coord
_spec.loader.exec_module(coord)

MARKER_HEX = "feedfacecafebeef0123456789abcdef"
MARKER = f"SCI-{MARKER_HEX}"  # shaped like an sci
PLAIN_MARKER = "plain-marker-not-sci-shaped-9f3a"  # stored under the same key, any shape
SCI_SHAPE = re.compile(r"SCI-[0-9a-fA-F]{32}")
FUTURE = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3)


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.INFO)
        self.lines = []

    def emit(self, record):
        try:
            text = record.getMessage()
        except Exception:  # noqa: BLE001
            text = str(record.msg)
        if record.exc_info:
            text += "\n" + logging.Formatter().formatException(record.exc_info)
        self.lines.append(text)


def _create_table(ddb, name, key, range_key=None):
    schema = [{"AttributeName": key, "KeyType": "HASH"}]
    attrs = [{"AttributeName": key, "AttributeType": "S"}]
    if range_key:
        schema.append({"AttributeName": range_key, "KeyType": "RANGE"})
        attrs.append({"AttributeName": range_key, "AttributeType": "S"})
    ddb.create_table(TableName=name, AttributeDefinitions=attrs, KeySchema=schema, BillingMode="PAY_PER_REQUEST")


@mock_aws
class SciNeverLeavesTest(unittest.TestCase):
    def setUp(self):
        self.ddb = boto3.client("dynamodb", region_name="us-west-2")
        _create_table(self.ddb, config.AGENT_SESSIONS_TABLE, "session_id")
        _create_table(self.ddb, config.AGENT_TYPES_TABLE, "agent_type_id")
        _create_table(self.ddb, config.CHECKOUT_TOKENS_TABLE, "pk")
        _create_table(self.ddb, config.TRACKER_TABLE, "project_id", "record_id")
        # ENC-TSK-T76: retirement reads the projects table to find each project's checkouts by key.
        _create_table(self.ddb, config.PROJECTS_TABLE, "project_id")
        for pid in ("enceladus", "other-project"):
            self.ddb.put_item(TableName=config.PROJECTS_TABLE, Item={"project_id": {"S": pid}})
        for p in (
            mock.patch.object(alloc, "_get_ddb", return_value=self.ddb),
            mock.patch.object(coord, "AGENT_SESSIONS_IDLE_SWEEP_ENABLED", True),
            mock.patch.object(coord, "AGENT_SESSIONS_UNCLAIM_SWEEP_ENABLED", True),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.capture = _Capture()
        root = logging.getLogger()
        self._old_level = root.level
        root.setLevel(logging.INFO)
        root.addHandler(self.capture)
        self.addCleanup(lambda: (root.removeHandler(self.capture), root.setLevel(self._old_level)))

    # -- helpers -------------------------------------------------------------------------------
    def _session(self, status="claimed", marker=MARKER, with_token_row=True, history=True):
        minted = alloc.mint_session_id(agent_type_id="ENC-AGT-001", runtime="test", status=status)
        sid = minted["session_id"]
        expr = "SET sci_token_id = :t"
        values = {":t": {"S": marker}}
        if history:  # a mirrored worklog line that quotes a token must not carry it out either
            expr += ", history = :h"
            values[":h"] = {"L": [{"M": {
                "timestamp": {"S": "2026-12-23T00:00:00Z"},
                "status": {"S": "worklog"},
                "description": {"S": f"[task:X] pasted by mistake {MARKER}"},
            }}]}
        self.ddb.update_item(
            TableName=config.AGENT_SESSIONS_TABLE, Key={"session_id": {"S": sid}},
            UpdateExpression=expr, ExpressionAttributeValues=values,
        )
        if with_token_row:
            self.ddb.put_item(TableName=config.CHECKOUT_TOKENS_TABLE, Item={
                "pk": {"S": marker}, "token_type": {"S": "SCI"}, "session_id": {"S": sid},
                "revoked": {"BOOL": False}, "ttl": {"N": "4102444800"},
            })
        return sid

    def _assert_clean(self, answer, *, markers=(MARKER, MARKER_HEX, PLAIN_MARKER), allow=()):
        """The marker is in neither the whole answer nor any captured log line."""
        text = answer if isinstance(answer, str) else json.dumps(answer, default=str)
        for allowed in allow:
            text = text.replace(allowed, "")
        for marker in markers:
            self.assertNotIn(marker, text, "marker is in the answer")
            for line in self.capture.lines:
                self.assertNotIn(marker, line, f"marker is in a log line: {line[:120]}")
        self.assertIsNone(SCI_SHAPE.search(text), "an sci-shaped value is in the answer")
        for line in self.capture.lines:
            self.assertIsNone(SCI_SHAPE.search(line), f"an sci-shaped value is in a log line: {line[:120]}")

    @staticmethod
    def _body(resp):
        assert resp["statusCode"] == 200, resp
        return json.loads(resp["body"])

    # -- the public form -------------------------------------------------------------------------
    def test_public_session_drops_token_and_says_has_sci(self):
        item = {"session_id": "ENC-SES-001", "sci_token_id": MARKER, "status": "claimed",
                "history": [{"description": f"x {MARKER}"}], "note": MARKER}
        public = alloc.public_session(item)
        self.assertNotIn("sci_token_id", public)
        self.assertTrue(public["has_sci"])
        self.assertNotIn("note", public)  # a whole value shaped like an sci is dropped
        self.assertNotIn(MARKER_HEX, json.dumps(public))
        self.assertEqual(item["sci_token_id"], MARKER, "the input item is never changed")
        self.assertFalse(alloc.public_session({"session_id": "ENC-SES-002"})["has_sci"])
        self.assertFalse(alloc.public_session({"session_id": "ENC-SES-002", "sci_token_id": ""})["has_sci"])
        self.assertIsNone(alloc.public_session(None))

    # -- handlers --------------------------------------------------------------------------------
    def test_list_answer_has_no_token(self):
        self._session()
        self._session(marker=PLAIN_MARKER)
        body = self._body(coord._handle_agent_session_list({"queryStringParameters": {}}))
        self.assertEqual(body["count"], 2)
        self.assertTrue(all(s["has_sci"] for s in body["sessions"]))
        self.assertTrue(all("sci_token_id" not in s for s in body["sessions"]))
        self._assert_clean(body)

    def test_get_answer_has_no_token(self):
        sid = self._session()
        body = self._body(coord._handle_agent_session_get(sid))
        self.assertTrue(body["session"]["has_sci"])
        self._assert_clean(body)

    def test_claim_answer_holds_the_token_only_at_sci(self):
        minted = alloc.mint_session_id(agent_type_id="ENC-AGT-001", runtime="test")
        fake_uuid = types.SimpleNamespace(uuid4=lambda: types.SimpleNamespace(hex=MARKER_HEX))
        with mock.patch.object(alloc, "uuid", fake_uuid):
            resp = coord._handle_agent_session_claim(
                {"body": json.dumps({"session_id": minted["session_id"]})}, {}
            )
        body = self._body(resp)
        self.assertEqual(body["sci"], MARKER)
        self.assertTrue(body["session"]["has_sci"])
        self.assertNotIn("sci_token_id", body["session"])
        rest = {k: v for k, v in body.items() if k != "sci"}
        self._assert_clean(rest)
        # and the token occurs once in the whole answer: the top-level field
        self.assertEqual(resp["body"].count(MARKER_HEX), 1)
        for line in self.capture.lines:
            self.assertNotIn(MARKER_HEX, line)

    def test_register_answer_has_no_token(self):
        resp = coord._handle_agent_session_register(
            {"body": json.dumps({"agent_type_id": "ENC-AGT-001", "runtime": "test"})}, {}
        )
        if resp["statusCode"] == 201:
            self._assert_clean(self._body_any(resp))

    @staticmethod
    def _body_any(resp):
        return json.loads(resp["body"])

    def test_retire_answer_and_log_have_no_token(self):
        sid = self._session()
        body = self._body(coord._handle_agent_session_retire(sid, {}, {}))
        self.assertTrue(body["sci_revoked"])
        self.assertNotIn("sci_token_id", body)
        self.assertEqual(body["session"]["status"], "retired")
        self._assert_clean(body)
        token = self.ddb.get_item(TableName=config.CHECKOUT_TOKENS_TABLE, Key={"pk": {"S": MARKER}})["Item"]
        self.assertTrue(token["revoked"]["BOOL"], "the revoke itself still happens")

    def test_idle_sweep_answer_and_log_have_counts_only(self):
        self._session()
        real = alloc.sweep_idle_sessions
        with mock.patch.object(alloc, "sweep_idle_sessions", side_effect=lambda **kw: real(now=FUTURE, **kw)):
            summary = coord._handle_agent_session_idle_sweep({"idle_threshold_seconds": 3600})
        self.assertEqual(summary["revoked_sci_count"], 1)
        self.assertNotIn("revoked_scis", summary)
        self._assert_clean(summary)

    def test_retire_finds_checkout_in_a_second_project_by_key(self):
        sid = self._session()
        self.ddb.put_item(TableName=config.TRACKER_TABLE, Item={
            "project_id": {"S": "other-project"}, "record_id": {"S": "task#OTH-TSK-001"},
            "item_id": {"S": "OTH-TSK-001"}, "record_type": {"S": "task"},
            "active_agent_session": {"BOOL": True}, "active_agent_session_id": {"S": sid},
            "checkout_state": {"S": "checked_out"}, "status": {"S": "in-progress"},
        })
        result = alloc.retire_session_with_checkout_release(sid, reason="test")
        self.assertEqual(result.get("released_tasks"), ["OTH-TSK-001"])

    # -- ENC-TSK-U28-0P: ending a session releases its tasks, so it takes its claim or a person -------
    def _holding_session(self, tasks=1, **kwargs):
        sid = self._session(**kwargs)
        for n in range(tasks):
            self.ddb.put_item(TableName=config.TRACKER_TABLE, Item={
                "project_id": {"S": "enceladus"}, "record_id": {"S": f"task#ENC-TSK-H{n:02d}"},
                "item_id": {"S": f"ENC-TSK-H{n:02d}"}, "record_type": {"S": "task"},
                "active_agent_session": {"BOOL": True}, "active_agent_session_id": {"S": sid},
                "checkout_state": {"S": "checked_out"}, "status": {"S": "in-progress"},
            })
        return sid

    def _held(self, sid):
        items = self.ddb.scan(TableName=config.TRACKER_TABLE)["Items"]
        return [i for i in items if i.get("active_agent_session_id", {}).get("S") == sid]

    def test_a_session_that_holds_tasks_is_not_ended_without_its_claim(self):
        sid = self._holding_session(tasks=22)
        for body in ({}, {"sci": ""}, {"sci": None}, {"sci": "SCI-" + "0" * 32}, {"sci": [MARKER]}, {"sci": "\u00e9"},
                     {"provider": sid}):
            for claims in ({}, {"auth_mode": "internal-key"}, {"token_use": "access", "client_id": "c"}):
                resp = coord._handle_agent_session_retire(sid, {"body": json.dumps(body)}, claims)
                answer = json.loads(resp["body"])
                self.assertEqual((resp["statusCode"], answer["error_envelope"]["code"]), (403, "SCI_REQUIRED"), answer)
                self.assertIn("holds 22 checked-out task(s)", answer["error"])
                self.assertIn("Nothing was changed", answer["error"])
                self._assert_clean(answer)
        self.assertEqual(alloc.get_session(sid)["status"], "claimed")
        self.assertEqual(len(self._held(sid)), 22)

    def test_its_own_claim_or_a_signed_in_person_ends_it(self):
        for who in ("claim", "person"):
            sid = self._holding_session(marker=MARKER if who == "claim" else PLAIN_MARKER)
            event = {"body": json.dumps({"sci": MARKER} if who == "claim" else {})}
            with mock.patch.object(coord, "_is_human_cognito_principal", return_value=who == "person"):
                body = self._body(coord._handle_agent_session_retire(sid, event, {}))
            self.assertEqual((body["session"]["status"], body["released_tasks"]), ("retired", ["ENC-TSK-H00"]))
            self.assertEqual(self._held(sid), [])
            self._assert_clean(body)

    def test_a_session_without_a_stored_claim_is_not_ended_by_an_empty_one(self):
        minted = alloc.mint_session_id(agent_type_id="ENC-AGT-001", runtime="test", status="claimed")
        with mock.patch.object(self, "_session", return_value=minted["session_id"]):
            sid = self._holding_session()
        for sci in ("", None):
            resp = coord._handle_agent_session_retire(sid, {"body": json.dumps({"sci": sci})}, {})
            self.assertEqual(resp["statusCode"], 403)

    def test_a_session_that_holds_nothing_is_ended_as_before(self):
        sid = self._session()
        body = self._body(coord._handle_agent_session_retire(sid, {"body": "{}"}, {"auth_mode": "internal-key"}))
        self.assertEqual(body["session"]["status"], "retired")

    def test_the_idle_sweep_still_frees_the_tasks_of_a_session_that_went_silent(self):
        sid = self._holding_session()
        real = alloc.sweep_idle_sessions
        with mock.patch.object(alloc, "sweep_idle_sessions", side_effect=lambda **kw: real(now=FUTURE, **kw)):
            summary = coord._handle_agent_session_idle_sweep({"idle_threshold_seconds": 3600})
        self.assertEqual((summary["retired_count"], self._held(sid)), (1, []))

    def test_idle_sweep_survives_a_failed_projects_read_and_keeps_session_live(self):
        sid = self._session()
        real = alloc.sweep_idle_sessions
        with mock.patch.object(alloc, "_tracker_project_ids", side_effect=RuntimeError("throttled")), \
                mock.patch.object(alloc, "sweep_idle_sessions", side_effect=lambda **kw: real(now=FUTURE, **kw)):
            summary = coord._handle_agent_session_idle_sweep({"idle_threshold_seconds": 3600})
        self.assertEqual(summary["retired_count"], 0)
        self.assertEqual(summary["skipped_count"], 1)
        self.assertEqual(summary["skipped"][0]["reason"], "retire_failed:RuntimeError")
        self.assertEqual(alloc.get_session(sid)["status"], "claimed")
        self._assert_clean(summary)

    def test_unclaim_sweep_answer_and_log_have_counts_only(self):
        sid = self._session(status="allocated")  # defense in depth: even a stray token on an allocated one
        real = alloc.sweep_unclaimed_sessions
        with mock.patch.object(alloc, "sweep_unclaimed_sessions", side_effect=lambda **kw: real(now=FUTURE, **kw)):
            summary = coord._handle_agent_session_unclaim_sweep({"unclaim_ttl_minutes": 10})
        self.assertIn(sid, summary["retired"])
        self.assertEqual(summary["revoked_sci_count"], 1)
        self.assertNotIn("revoked_scis", summary)
        self._assert_clean(summary)

    def test_backfill_answer_and_log_have_no_token(self):
        sid = self._session(status="claimed")
        # retire the session by hand, leaving its token live, then check a task out to it
        self.ddb.update_item(
            TableName=config.AGENT_SESSIONS_TABLE, Key={"session_id": {"S": sid}},
            UpdateExpression="SET #s = :r", ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":r": {"S": "retired"}},
        )
        self.ddb.put_item(TableName=config.TRACKER_TABLE, Item={
            "project_id": {"S": "enceladus"}, "record_id": {"S": "task#ENC-TSK-ZZZ"},
            "item_id": {"S": "ENC-TSK-ZZZ"}, "record_type": {"S": "task"},
            "active_agent_session": {"BOOL": True}, "active_agent_session_id": {"S": sid},
            "checkout_state": {"S": "checked_out"}, "status": {"S": "in-progress"},
        })
        body = self._body(coord._handle_agent_session_checkout_release_backfill(
            {"body": json.dumps({"dry_run": False})}
        ))
        self.assertEqual(body["released_task_count"], 1)
        self.assertTrue(body["session_results"][0]["sci_revoked"])
        self.assertNotIn("sci_token_id", body["session_results"][0])
        self._assert_clean(body)

    def test_revoke_failure_log_does_not_carry_a_token(self):
        sid = self._session()
        err = ValueError(f"boom while revoking {MARKER}")
        with mock.patch.object(alloc, "revoke_sci_for_session", side_effect=err):
            alloc._revoke_sci_after_sweep(sid, reason="idle_ttl_exceeded")
        self._assert_clean("", markers=(MARKER, MARKER_HEX))

    def test_redact_sci(self):
        self.assertNotIn(MARKER_HEX, alloc.redact_sci(f"bad {MARKER} and {MARKER.upper().replace('SCI', 'SCI')}"))


if __name__ == "__main__":
    unittest.main()
