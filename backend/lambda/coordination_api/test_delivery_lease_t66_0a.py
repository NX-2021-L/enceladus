"""ENC-TSK-T66-0A: coordination_api side of the delivery lease.

The applier for the delivery_lease card, the card's diff for io, the read and check route, and io's
revoke. No route here can create a lease. No AWS, no network.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "shared_layer" / "python"))

_spec = importlib.util.spec_from_file_location("coordination_lambda_t66_0a", HERE / "lambda_function.py")
coord = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = coord
_spec.loader.exec_module(coord)

from enceladus_shared import delivery_lease as dl  # noqa: E402

sys.path.insert(0, str(HERE.parent / "shared_layer"))
from test_delivery_lease import FakeDdb  # noqa: E402

REPO = "NX-2021-L/enceladus"
PROJECT = "enceladus"
SESSION = "ENC-SES-1FI"
REGISTRY = {REPO.lower(): {"project_id": PROJECT, "entry": {"repo": REPO, "read_class": "readable", "write": True}}}
NOW = datetime.now(timezone.utc)


def _event(qs=None, body=None):
    return {"queryStringParameters": qs or {}, "body": json.dumps(body) if body is not None else None, "headers": {}}


class _Env(unittest.TestCase):
    def setUp(self):
        self.ddb = FakeDdb()
        self.session_status = "claimed"
        for p in (
            patch.object(coord, "_get_ddb", return_value=self.ddb),
            patch.object(coord._code_repos, "load_registry", return_value=REGISTRY),
            patch.object(coord._agent_id_alloc, "get_session", side_effect=lambda sid: {"session_id": sid, "status": self.session_status}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def grant(self, session=SESSION, now=None, ttl=None):
        stamp = now or NOW
        return dl.grant(self.ddb, coord.TRACKER_TABLE, project_id=PROJECT, repo=REPO, session_id=session,
                        escalation_id="ENC-ESC-1", granted_by="io@example.test", now=stamp, approved_at=stamp, ttl_days=ttl)


class ApplierAndDiffTests(unittest.TestCase):
    def test_delivery_lease_has_an_applier_in_the_queue_beside_the_two_legacy_types(self):
        for subject in ("deploy_arc_change", "direct_state_override", "delivery_lease"):
            self.assertIn(subject, coord._ESCALATION_APPLIERS)
        self.assertIs(coord._ESCALATION_APPLIERS["delivery_lease"], coord._apply_escalation_via_tracker)

    def test_the_card_diff_shows_io_who_holds_the_repo_and_who_would(self):
        ddb = FakeDdb()
        dl.grant(ddb, coord.TRACKER_TABLE, project_id=PROJECT, repo=REPO, session_id="ENC-SES-OLD",
                 escalation_id="e", granted_by="io@example.test", now=NOW, approved_at=NOW)
        card = {"project_id": PROJECT, "mutation_type": "delivery_lease", "target_record_id": "ENC-TSK-T66-0A",
                "payload": json.dumps({"repo": REPO, "session_id": SESSION, "ttl_days": 3})}
        with patch.object(coord, "_get_ddb", return_value=ddb):
            diff = coord._render_escalation_diff(card, {"record_type": "task", "item_id": "ENC-TSK-T66-0A"})
        self.assertEqual(diff["mutation_type"], "delivery_lease")
        self.assertEqual(diff["before"], {"delivery_lease": {"session_id": "ENC-SES-OLD", "deadline": dl.read(ddb, coord.TRACKER_TABLE, PROJECT, REPO)["deadline"]}})
        after = diff["after"]["delivery_lease"]
        self.assertEqual((after["repo"], after["session_id"], after["ttl_days"]), (REPO, SESSION, 3))

    def test_the_diff_for_a_repo_nobody_holds_has_no_current_holder(self):
        card = {"project_id": PROJECT, "mutation_type": "delivery_lease", "target_record_id": "ENC-TSK-T66-0A",
                "payload": json.dumps({"repo": REPO, "session_id": SESSION})}
        with patch.object(coord, "_get_ddb", return_value=FakeDdb()):
            diff = coord._render_escalation_diff(card, {"record_type": "task", "item_id": "ENC-TSK-T66-0A"})
        self.assertIsNone(diff["before"]["delivery_lease"])
        self.assertEqual(diff["after"]["delivery_lease"]["ttl_days"], 7)

    def test_the_card_shows_io_the_exact_end_time_and_says_it_counts_from_his_approval(self):
        card = {"project_id": PROJECT, "mutation_type": "delivery_lease", "target_record_id": "ENC-TSK-T66-0A",
                "payload": json.dumps({"repo": REPO, "session_id": SESSION, "ttl_days": 3})}
        rendered = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
        with patch.object(coord, "_get_ddb", return_value=FakeDdb()), patch.object(coord, "_gate_now", return_value=rendered):
            diff = coord._render_escalation_diff(card, {"record_type": "task", "item_id": "ENC-TSK-T66-0A"})
        after = diff["after"]["delivery_lease"]
        self.assertEqual(after["ends_at_if_approved_now"], "2026-12-26T12:00:00Z")
        self.assertIn("your approval", after["counts_from"])
        self.assertIn("not from when it is applied", after["counts_from"])


class MergePermissionCardTextTests(unittest.TestCase):
    def _diff(self, payload, registry):
        card = {"project_id": PROJECT, "mutation_type": "delivery_lease", "target_record_id": "ENC-TSK-T66-0A",
                "payload": json.dumps({"repo": REPO, "session_id": SESSION, **payload})}
        with patch.object(coord, "_get_ddb", return_value=FakeDdb()), patch.object(coord._code_repos, "load_registry", return_value=registry):
            return coord._render_escalation_diff(card, {"record_type": "task", "item_id": "ENC-TSK-T66-0A"})["after"]["delivery_lease"]

    def test_true_says_it_in_plain_words_with_the_branch_from_the_registry_entry(self):
        registry = {REPO.lower(): {"project_id": PROJECT, "entry": {"repo": REPO, "read_class": "readable", "write": True, "default_ref": "release-branch-x"}}}
        after = self._diff({"merge_when_green": True}, registry)
        self.assertIs(after["merge_when_green"], True)
        self.assertEqual(after["merge_permission"],
                         "May merge pull requests into release-branch-x when all checks pass, without asking you each time. Production is never included.")

    def test_false_and_absent_say_may_not_merge_without_asking(self):
        for payload in ({}, {"merge_when_green": False}):
            after = self._diff(payload, REGISTRY)
            self.assertIs(after["merge_when_green"], False)
            self.assertEqual(after["merge_permission"], "May not merge without asking you. Production is never included.")

    def test_the_branch_is_never_a_literal_in_the_source(self):
        text = (HERE / "lambda_function.py").read_text(encoding="utf-8")
        body = text[text.index('elif mutation_type == "delivery_lease"'):text.index('if diff.get("field"):\n        diff["before"]')]
        self.assertNotIn("v4/main", body)
        self.assertNotIn('"main"', body)
        self.assertIn("default_ref", body)

    def test_a_registry_entry_with_no_ref_names_no_branch_it_did_not_read(self):
        after = self._diff({"merge_when_green": True}, REGISTRY)
        self.assertIn("the repo's default branch", after["merge_permission"])


class MergePermissionReadTests(_Env):
    def test_read_and_check_return_it(self):
        dl.grant(self.ddb, coord.TRACKER_TABLE, project_id=PROJECT, repo=REPO, session_id=SESSION, escalation_id="e",
                 granted_by="io@example.test", now=NOW, approved_at=NOW, merge_when_green=True)
        for qs in ({"repo": REPO}, {"repo": REPO, "session_id": SESSION}):
            body = json.loads(coord._handle_delivery_lease_get(_event(qs))["body"])
            self.assertIs(body["lease"]["merge_when_green"], True, qs)


class ReadAndCheckTests(_Env):
    def _get(self, **qs):
        resp = coord._handle_delivery_lease_get(_event(qs))
        return resp["statusCode"], json.loads(resp["body"])

    def test_no_lease_reads_as_none(self):
        self.assertEqual(self._get(repo=REPO), (200, {"repo": REPO, "lease": None}))

    def test_the_lease_reads_back_without_any_secret(self):
        self.grant()
        status, body = self._get(repo=REPO)
        self.assertEqual(status, 200)
        self.assertEqual(body["lease"]["session_id"], SESSION)
        self.assertEqual(body["lease"]["principal_kind"], "")
        self.assertEqual(set(body["lease"]) - {"repo", "session_id", "approved_by", "approved_at", "granted_at", "deadline",
                                               "ttl_days", "escalation_id", "lease_seq", "principal_kind", "merge_when_green"}, set())
        self.assertEqual(body["lease"]["approved_by"], "io")
        self.assertNotIn("@", json.dumps(body))  # the approver's email is stored, never served

    def test_the_holder_checks_clean_and_every_other_case_is_refused_with_the_rule(self):
        self.grant()
        status, body = self._get(repo=REPO, session_id=SESSION)
        self.assertEqual((status, body["allowed"], body["reason"]), (200, True, "ok"))
        self.assertNotIn("rule", body)
        status, body = self._get(repo=REPO, session_id="ENC-SES-OTHER")
        self.assertEqual((body["allowed"], body["reason"]), (False, "session_not_holder"))
        self.assertIn("delivery lease", body["rule"])
        self.session_status = "retired"
        status, body = self._get(repo=REPO, session_id=SESSION)
        self.assertEqual((body["allowed"], body["reason"]), (False, "session_retired"))

    def test_an_expired_lease_is_refused_at_the_call_with_no_scheduler(self):
        self.grant(now=NOW - timedelta(days=8))
        status, body = self._get(repo=REPO, session_id=SESSION)
        self.assertEqual((body["allowed"], body["reason"]), (False, "expired"))

    def test_an_unclassified_or_malformed_repo_is_refused(self):
        self.assertEqual(self._get(repo="NX-2021-L/not-listed")[0], 404)
        self.assertEqual(self._get(repo="nope")[0], 400)
        self.assertEqual(self._get()[0], 400)


class RevokeTests(_Env):
    HUMAN_CLIENT = "human-client-id"
    IO = {"email": "io@example.test", "token_use": "id", "aud": HUMAN_CLIENT, "auth_mode": "cognito", "sub": "sub-io"}

    def setUp(self):
        super().setUp()
        for p in (
            patch.dict("os.environ", {"ESCALATION_HUMAN_CLIENT_IDS": self.HUMAN_CLIENT}),
            patch.object(coord, "_load_escalation_approver_allowlist",
                         return_value={"io@example.test", "terminal-agent@enceladus.internal", "other-human@example.test"}),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _revoke(self, claims, repo=REPO):
        resp = coord._handle_delivery_lease_revoke(_event(body={"repo": repo}), claims)
        return resp["statusCode"], json.loads(resp["body"])

    def _untouched(self):
        self.assertNotIn("revoked_at", dl.read(self.ddb, coord.TRACKER_TABLE, PROJECT, REPO))

    def test_the_allowlist_alone_is_not_enough_a_machine_user_with_a_real_id_token_is_refused(self):
        self.grant()
        machine = {"email": "terminal-agent@enceladus.internal", "token_use": "id", "aud": self.HUMAN_CLIENT, "auth_mode": "cognito"}
        self.assertTrue(coord._is_allowlisted_escalation_decider(machine))   # the allowlist check passes ...
        self.assertFalse(coord._is_human_cognito_principal(machine))         # ... the human-principal check does not
        self.assertEqual(self._revoke(machine)[0], 403)
        self._untouched()

    def test_the_human_check_alone_is_not_enough_a_human_who_is_not_on_the_allowlist_is_refused(self):
        self.grant()
        stranger = {"email": "someone-else@example.test", "token_use": "id", "aud": self.HUMAN_CLIENT, "auth_mode": "cognito"}
        self.assertTrue(coord._is_human_cognito_principal(stranger))
        self.assertFalse(coord._is_allowlisted_escalation_decider(stranger))
        self.assertEqual(self._revoke(stranger)[0], 403)
        self._untouched()

    def test_every_other_principal_is_refused(self):
        self.grant()
        cases = {
            "internal key": {"auth_mode": "internal-key", "sub": "internal-key"},
            "internal key with io's email": {"auth_mode": "internal-key", "email": "io@example.test"},
            "managed token": {"auth_mode": "managed-token"},
            "an access token for io": dict(self.IO, token_use="access"),
            "a machine client id with no aud": {"email": "io@example.test", "token_use": "id", "client_id": "m2m"},
            "an id token for another app client": dict(self.IO, aud="some-other-client"),
            "no claims": {},
        }
        for name, claims in cases.items():
            self.assertEqual(self._revoke(claims)[0], 403, name)
        self._untouched()

    def test_io_the_human_allowlisted_principal_revokes_and_the_next_check_refuses(self):
        self.grant()
        status, body = self._revoke(self.IO)
        self.assertEqual(status, 200)
        self.assertIn("revoked_at", body["lease"])
        self.assertEqual(body["lease"]["revoked_by"], "io")
        self.assertNotIn("@", json.dumps(body))
        resp = coord._handle_delivery_lease_get(_event({"repo": REPO, "session_id": SESSION}))
        self.assertEqual(json.loads(resp["body"])["reason"], "revoked")
        stored = self.ddb.items[(PROJECT, dl.lease_record_id(REPO))]
        self.assertEqual(stored["revoked_by"], {"S": "io@example.test"})   # kept on the stored item
        self.assertEqual(stored["write_source"]["M"]["channel"], {"S": "mutation_api"})
        self.assertEqual(stored["write_kind"], {"S": "marker"})

    def test_revoking_nothing_is_a_404_and_a_bad_repo_a_400(self):
        self.assertEqual(self._revoke(self.IO)[0], 404)
        self.assertEqual(self._revoke(self.IO, repo="nope")[0], 400)
        self.assertEqual(self._revoke(self.IO, repo="NX-2021-L/not-listed")[0], 404)

    def test_the_handler_does_not_go_through_the_component_decider_helper_it_names_both_checks(self):
        text = (HERE / "lambda_function.py").read_text(encoding="utf-8")
        body = text[text.index("def _require_lease_revoker"):text.index("def _handle_delivery_lease_revoke")]
        self.assertIn("_is_human_cognito_principal(claims)", body)
        self.assertIn("_is_allowlisted_escalation_decider(claims)", body)


class NoSessionCallableWriterTests(unittest.TestCase):
    def test_the_only_lease_routes_are_a_read_and_io_s_revoke(self):
        """No route in coordination_api calls grant: the lease is written only by the approved card's apply."""
        text = (HERE / "lambda_function.py").read_text(encoding="utf-8")
        self.assertNotIn("_delivery_lease.grant(", text)
        self.assertEqual(text.count("_delivery_lease.revoke("), 1)
        self.assertIn('"/api/v1/coordination/delivery-leases/revoke"', text)

    def test_the_gateway_declares_exactly_these_paths(self):
        api = (HERE.parents[2] / "infrastructure" / "cloudformation" / "03-api.yaml").read_text(encoding="utf-8")
        for key in ("GET /api/v1/coordination/delivery-leases", "POST /api/v1/coordination/delivery-leases/revoke"):
            self.assertIn(f'RouteKey: "{key}"', api)
        self.assertNotIn('RouteKey: "POST /api/v1/coordination/delivery-leases"', api)
        self.assertNotIn('RouteKey: "PUT /api/v1/coordination/delivery-leases', api)


if __name__ == "__main__":
    unittest.main()
