"""ENC-TSK-U10-0C (ENC-PLN-115): the notification answer route and its escalation handler."""
import hashlib
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared_layer", "python"))

from test_escalation_decide_hardening_e4 import CLAIMS, _entries, _strict_item  # noqa: E402
from test_escalation_decision_j70 import (  # noqa: E402
    INTERNAL_CLAIMS, _escalation_item, _target_item, coordination_lambda as lf,
)
import notification_answers  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.item = _escalation_item()
        self.item["risk"] = "high"
        self.target = _target_item()
        self.writes = []
        self.ddb = mock.MagicMock()
        self.ddb.update_item.side_effect = self._update
        self.invoke = mock.MagicMock(return_value={"success": True, "status": "applied", "_status_code": 200})
        for patch in (
            # lambda_handler hands sys.modules[__name__] to route modules; other test files reload
            # the module under the same name, so pin it to the instance patched here.
            mock.patch.dict(sys.modules, {lf.__name__: lf}),
            mock.patch.object(lf, "_get_ddb", return_value=self.ddb),
            mock.patch.object(lf, "_read_escalation_item", side_effect=self._read),
            mock.patch.object(lf, "_read_escalation_target", side_effect=lambda p, t: self.target),
            mock.patch.object(lf, "_invoke_tracker_mutation_api", self.invoke),
            mock.patch.object(lf, "_load_escalation_approver_allowlist", return_value={"io@jreese.net"}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def _read(self, project_id, escalation_id):
        return None if self.item is None else dict(self.item)

    def _update(self, **kwargs):
        """Apply the governed writes to the in-memory card so a second call reads them."""
        values = {k: lf._deserialize({"x": v})["x"] for k, v in kwargs["ExpressionAttributeValues"].items()}
        self.writes.append(values)
        log = list(lf._escalation_decision_log(self.item))
        self.item["decision_log"] = log + (values.get(":log_entry") or values.get(":entry") or [])
        if ":new_status" in values:
            self.item["status"] = values[":new_status"]
        return {}

    def nid(self, etag=None, version="4"):
        etag = etag or lf._gate_etag_norm(lf._escalation_etag(self.item))
        return f"escalation:enceladus:ENC-ESC-001:{etag}:{version}"

    def answer(self, action="approve", nid=None, text=None, key="k-1", claims=None, raw=None, headers=None):
        body = {"notification_id": nid or self.nid(), "action_id": action}
        if text is not None:
            body["text"] = text
        event = {"requestContext": {"http": {"method": "POST", "path": notification_answers.ROUTE}},
                 "rawPath": notification_answers.ROUTE,
                 "headers": headers if headers is not None else dict(
                     {"content-type": "application/json"}, **({"idempotency-key": key} if key else {})),
                 "body": json.dumps(body) if raw is None else raw}
        with mock.patch.object(lf, "_authenticate", return_value=(claims or CLAIMS, None)):
            resp = lf.lambda_handler(event, None)
        return resp["statusCode"], json.loads(resp["body"])

    def log(self):
        return lf._escalation_decision_log(self.item)

    def assert_refused(self, result, state, line=None):
        code, out = result
        self.assertEqual((200, False, state), (code, out["ok"], out["state"]), out)
        if line:
            self.assertEqual(line, out["line"])
        self.assertEqual([], self.writes)
        self.invoke.assert_not_called()


class TestOutcomes(Base):
    def test_approve_applies_and_records_the_proof_method(self):
        code, out = self.answer()
        self.assertEqual((200, {"ok": True, "line": "Approved and applied.", "state": "approved"}), (code, out))
        self.assertEqual("approved", self.item["status"])
        self.assertEqual(["notification_action:approve"] * 2, [e["proof_method"] for e in self.log()])
        self.assertEqual("notification_action:approve", self.writes[0][":decision_record"]["proof_method"])
        self.assertTrue(lf._verify_decision_chain(self.log())[0])

    def test_strict_card_gets_server_read_preconditions(self):
        self.item = _strict_item(risk="high")
        code, out = self.answer()
        self.assertEqual((200, True), (code, out["ok"]), out)
        self.assertEqual("4", self.log()[0]["subject"]["version"])
        self.assertTrue(self.log()[0]["callHash"])

    def test_apply_failure(self):
        self.invoke.return_value = {"success": False, "_status_code": 500, "error": "no"}
        nid = self.nid()
        code, out = self.answer(nid=nid)
        self.assertEqual((True, "Approved; apply failed, open Enceladus.", "apply_failed"),
                         (out["ok"], out["line"], out["state"]))
        self.assertEqual("apply_failed", self.answer(nid=nid)[1]["state"])      # replayed, not re-applied
        self.invoke.assert_called_once()

    def test_deny_ignores_text(self):
        code, out = self.answer("deny", text="ignored")
        self.assertEqual({"ok": True, "line": "Denied.", "state": "denied"}, out)
        self.assertEqual("denied", self.item["status"])
        self.assertNotIn("guidance_note", self.writes[0].get(":decision_record", {}))
        self.assertEqual("notification_action:deny", self.log()[0]["proof_method"])

    def test_deny_with_note(self):
        nid = self.nid()
        code, out = self.answer("deny_with_note", nid=nid, text="  use the other path  ")
        self.assertEqual("Denied with your note.", out["line"])
        self.assertEqual("denied_with_guidance", self.item["status"])
        self.assertEqual("use the other path", self.log()[0]["note"])
        self.assertEqual(out, self.answer("deny_with_note", nid=nid, text="use the other path")[1])
        self.assertEqual(1, len(self.writes))

    def test_empty_note_is_refused(self):
        self.assert_refused(self.answer("deny_with_note", text="   "), "note_required")

    def test_changed_etag(self):
        self.assert_refused(self.answer(nid=self.nid("0" * 32)), "card_changed",
                            "This request changed. Open Enceladus.")

    def test_non_requested_status(self):
        self.item = _escalation_item(status="denied_with_guidance")
        self.item["risk"] = "high"
        self.assert_refused(self.answer(), "already_decided", "Already denied.")

    def test_candidates_card(self):
        self.item = _strict_item(risk="high", candidates=json.dumps([{"id": "a"}, {"id": "b"}]))
        for action in ("approve", "deny"):
            self.assert_refused(self.answer(action), "choose_in_app", "Open Enceladus to choose.")

    def test_self_review(self):
        self.item["requestedBy"] = "io@jreese.net"
        self.assert_refused(self.answer(), "self_review", "You filed this request.")

    def test_step_up_card_cannot_be_answered_by_a_button(self):
        # ES-R7 makes every card aal1 today. If step-up comes back, the override of
        # proof_method must not satisfy it.
        self.item = _strict_item(risk="high")
        with mock.patch.object(lf, "_escalation_required_assurance", return_value="aal2"):
            for action in ("approve", "deny"):
                self.assert_refused(self.answer(action), "step_up_required")

    def test_expired_card(self):
        self.item["expiresAt"] = "2026-07-01T00:00:00Z"
        self.assert_refused(self.answer(), "expired")

    def test_missing_card_and_unknown_ids(self):
        self.assert_refused(self.answer(nid="other:x"), "unknown_notification")
        four_parts = self.nid().rsplit(":", 1)[0]
        for nid in ("escalation:enceladus:ENC-ESC-001", four_parts, self.nid(version=""),
                    self.nid(version="a b"), self.nid(version="9" * 41)):
            self.assert_refused(self.answer(nid=nid), "unknown_notification")
        self.assert_refused(self.answer("archive"), "unknown_action")
        nid = self.nid()
        self.item = None
        self.assert_refused(self.answer(nid=nid), "not_found")


class TestSeenVersion(Base):
    def test_target_moved_after_the_push_is_refused(self):
        for item in (self.item, _strict_item(risk="high")):
            self.item = item
            nid = self.nid()
            self.target = _target_item(sync_version=5)
            self.assert_refused(self.answer(nid=nid), "card_changed", "This request changed. Open Enceladus.")

    def test_target_gone_after_the_push_is_refused(self):
        nid = self.nid()
        self.target = None
        self.assert_refused(self.answer(nid=nid), "card_changed")

    def test_deny_does_not_check_the_target(self):
        nid = self.nid()
        self.target = _target_item(sync_version=5)
        self.assertEqual("denied", self.answer("deny", nid=nid)[1]["state"])

    def test_dash_omits_the_version(self):
        self.assertTrue(self.answer(nid=self.nid(version="-"))[1]["ok"])

    def test_dash_on_a_strict_card_with_a_target_is_refused(self):
        self.item = _strict_item(risk="high")
        self.assert_refused(self.answer(nid=self.nid(version="-")), "open_app")


class TestApproveRiskLimit(Base):
    LIMIT = "NOTIFY_ANSWER_MAX_APPROVE_RISK"

    def producer_card(self, kind, risk):
        """A card the hub only records (no mutation), so the kind's own default applies."""
        item = _strict_item(kind=kind, risk=risk, source_principal="producer-a", mutation_type="")
        if risk is None:
            del item["risk"]
        return item

    def test_default_limit_lets_a_button_approve_critical(self):
        self.item["risk"] = "critical"
        with mock.patch.dict(os.environ, {self.LIMIT: ""}):
            self.assertTrue(self.answer()[1]["ok"])

    def test_at_the_limit_is_approved(self):
        for limit, kind, risk in (("medium", "reconciliation", "medium"), ("high", "reconciliation", "low"),
                                  ("medium", "reconciliation", None), ("medium", "reconciliation", "severe")):
            self.item = self.producer_card(kind, risk)
            with mock.patch.dict(os.environ, {self.LIMIT: limit}):
                self.assertTrue(self.answer()[1]["ok"], (limit, kind, risk))

    def test_above_the_limit_is_refused(self):
        cards = (("high", self.producer_card("reconciliation", "critical")),
                 ("low", self.producer_card("reconciliation", None)),            # default medium
                 ("high", self.producer_card("security", "low")),                # default critical
                 ("medium", dict(_escalation_item(), risk="low")),               # a mutation is high
                 ("everything", self.producer_card("reconciliation", "low")))    # unknown setting
        for limit, item in cards:
            self.item = item
            with mock.patch.dict(os.environ, {self.LIMIT: limit}):
                self.assert_refused(self.answer(), "open_app", "Open Enceladus to decide this one.")

    def test_deny_is_always_allowed(self):
        for action, text in (("deny", None), ("deny_with_note", "no")):
            self.item = _escalation_item()
            with mock.patch.dict(os.environ, {self.LIMIT: "low"}):
                self.assertTrue(self.answer(action, text=text, key=f"k-{action}")[1]["ok"])


class TestIdempotency(Base):
    def test_repeat_key_returns_the_first_result_without_a_second_write(self):
        nid = self.nid()
        first = self.answer(nid=nid)
        writes = len(self.writes)
        self.target = _target_item(sync_version=5)      # the apply moved the subject on
        self.assertEqual(first, self.answer(nid=nid))
        self.assertEqual(writes, len(self.writes))
        self.invoke.assert_called_once()

    def test_without_a_header_the_key_is_derived(self):
        nid = self.nid()
        first = self.answer(nid=nid, key=None)
        self.assertEqual(hashlib.sha256(f"{nid}\napprove".encode()).hexdigest(), self.log()[0]["idempotencyKey"])
        self.assertEqual(first, self.answer(nid=nid, key=None))
        self.invoke.assert_called_once()

    def test_same_key_for_another_action_or_person_writes_nothing(self):
        nid = self.nid()
        self.answer(nid=nid)
        writes = len(self.writes)
        self.assertEqual("card_changed", self.answer("deny", nid=nid)[1]["state"])
        self.assertEqual("already_decided", self.answer("deny", nid=nid, key="k-2")[1]["state"])
        self.assertEqual(writes, len(self.writes))

    def test_second_approver_pressing_the_same_button_is_told_the_status(self):
        for action, line in (("approve", "Already approved."), ("deny", "Already denied.")):
            self.item = dict(_escalation_item(), risk="high")
            nid = self.nid()
            self.answer(action, nid=nid)
            writes = len(self.writes)
            if action == "approve":
                self.item["status"] = "applied"          # what the applier leaves behind
            code, out = self.answer(action, nid=nid, claims=dict(CLAIMS, sub="other-sub"))
            self.assertEqual((200, False, line, "already_decided"), (code, out["ok"], out["line"], out["state"]))
            self.assertEqual(writes, len(self.writes))

    def test_concurrent_decision_is_reported_not_repeated(self):
        class Conflict(Exception):
            response = {"Error": {"Code": "ConditionalCheckFailedException"}}
        self.ddb.update_item.side_effect = Conflict()
        code, out = self.answer()
        self.assertEqual((200, False, "already_decided"), (code, out["ok"], out["state"]))
        self.invoke.assert_not_called()


class TestAuthAndBody(Base):
    def test_non_human_or_unlisted_principal_is_403(self):
        for claims in (INTERNAL_CLAIMS, dict(CLAIMS, email="someone@example.com"),
                       dict(CLAIMS, token_use="access")):
            code, _ = self.answer(claims=claims)
            self.assertEqual(403, code, claims)
        self.assertEqual([], self.writes)

    def test_authentication_failure_passes_through(self):
        with mock.patch.object(lf, "_authenticate", return_value=(None, lf._error(401, "no"))):
            resp = lf.lambda_handler({"requestContext": {"http": {"method": "POST"}},
                                      "rawPath": notification_answers.ROUTE, "headers": {}}, None)
        self.assertEqual(401, resp["statusCode"])

    def test_malformed_bodies_are_400(self):
        good = self.nid()
        for raw in ("", "not json", "[]", "null", json.dumps({"action_id": "approve"}),
                    json.dumps({"notification_id": good}),
                    json.dumps({"notification_id": "e:" + "x" * 511, "action_id": "approve"}),
                    json.dumps({"notification_id": good, "action_id": "deny_with_note", "text": "x" * 1001}),
                    json.dumps({"notification_id": good, "action_id": "approve", "text": 5}),
                    "x" * 20000):
            code, _ = self.answer(raw=raw)
            self.assertEqual(400, code, raw[:60])
        self.assertEqual(400, self.answer(key="k" * 201)[0])
        self.assertEqual([], self.writes)

    def test_inbox_route_keeps_its_proof_method(self):
        resp = lf._handle_escalation_decision(
            "enceladus", "ENC-ESC-001", "approve", {"body": "{}", "headers": {}}, CLAIMS)
        self.assertEqual(200, resp["statusCode"], resp["body"])
        self.assertEqual("none", self.log()[0]["proof_method"])


class TestRequestGuard(Base):
    def assert_guarded(self, headers, status, reason):
        for action in ("approve", "deny"):
            code, out = self.answer(action, headers=headers)
            self.assertEqual((status, reason), (code, out["reason"]), headers)
        self.assertEqual([], self.writes)
        lf._read_escalation_item.assert_not_called()

    def test_form_posts_are_refused(self):
        for content_type in ("text/plain", "application/x-www-form-urlencoded", ""):
            self.assert_guarded({"content-type": content_type}, 415, "content_type_required")

    def test_foreign_and_null_origins_are_refused(self):
        for origin in ("https://evil.example", "null"):
            self.assert_guarded({"content-type": "application/json", "origin": origin},
                                403, "origin_not_allowed")

    def test_the_app_shape_passes(self):
        # JSON, an Idempotency-Key and no Origin.
        code, out = self.answer(headers={"Content-Type": "application/json", "Idempotency-Key": "k"})
        self.assertEqual((200, True), (code, out["ok"]), out)


class TestRouteTemplate(unittest.TestCase):
    def test_route_carries_the_escalation_authorizer(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", "..", "infrastructure",
                            "cloudformation", "03-api.yaml")
        with open(path) as fh:
            template = fh.read()
        block = template.split("  RouteNotificationsAnswer:", 1)[1].split("\n\n", 1)[0]
        self.assertIn(f'RouteKey: "POST {notification_answers.ROUTE}"', block)
        self.assertIn("AuthorizationType: CUSTOM", block)
        self.assertIn("AuthorizerId: !Ref EscalationDecisionAuthorizer", block)


if __name__ == "__main__":
    unittest.main()
