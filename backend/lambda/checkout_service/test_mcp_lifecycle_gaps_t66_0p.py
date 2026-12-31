"""ENC-TSK-T66-0P (lane D, G4 and G7): an agent with only the MCP can go back, and close a gamma-only change.

G4: checkout.advance accepts deploy-success -> coding-updates -> coding-complete and the backward moves of
the tracker's revert table, each with transition_evidence.revert_reason; the caller checks are the ones of
every other advance; the earlier pass's CAI, CCI, merge and deploy evidence cannot satisfy the later gates.
G7: the code_only closed gate compares with the registry's working branch for a task that deploys to gamma,
and with main for everything else.

No AWS, no GitHub, no network: the module under test is pure and the handler tests patch the service's own
helpers, the way test_code_only_close_iss777.py does.

Run: python3 -m pytest test_mcp_lifecycle_gaps_t66_0p.py -q
"""

from __future__ import annotations

import pytest
import importlib.util
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))

import mcp_lifecycle_gaps as gaps  # noqa: E402
from transition_type_matrix import ALLOWED_TRANSITIONS_BY_TYPE as MATRIX  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    "checkout_service_t66_0p", os.path.join(os.path.dirname(__file__), "lambda_function.py")
)
checkout_service = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = checkout_service
_SPEC.loader.exec_module(checkout_service)
# ENC-TSK-U27: the scope check runs in these tests too. It reads an empty registry here, never AWS.
checkout_service._scope_ddb = Mock(**{"get_item.return_value": {}, "scan.return_value": {}})
checkout_service._resolve_github_repo = lambda project_id: ("NX-2021-L", "enceladus")

HOLDER = "test-session"
SHA = "a" * 40
ENC_SES = "ENC-SES-0P1"


def _z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def _task(status: str, transition_type: str = "github_pr_deploy", **extra):
    task = {
        "status": status,
        "transition_type": transition_type,
        "active_agent_session": True,
        "active_agent_session_id": HOLDER,
        "components": ["comp-x"],
    }
    task.update(extra)
    return task


class ClassifyTests(unittest.TestCase):
    def test_forward_moves_are_not_mine(self):
        for arc, statuses in MATRIX.items():
            for cur, nxt in zip(statuses, statuses[1:]):
                self.assertIsNone(gaps.classify(cur, nxt, arc, MATRIX), (arc, cur, nxt))

    def test_re_entry_is_for_the_arcs_that_deploy(self):
        for arc in ("github_pr_deploy", "lambda_deploy", "web_deploy"):
            move = gaps.classify("deploy-success", "coding-updates", arc, MATRIX)
            self.assertEqual((move.kind, move.resets_pass, move.clear_tokens), ("reentry", True, True))
            self.assertFalse(move.needs_reason)
        for arc in ("code_only", "no_code"):
            self.assertIsNone(gaps.classify("deploy-success", "coding-updates", arc, MATRIX))

    def test_re_entry_only_from_deploy_success(self):
        for cur in ("pr", "merged-main", "deploy-init", "closed", "open", "coding-complete"):
            self.assertIsNone(gaps.classify(cur, "coding-updates", "github_pr_deploy", MATRIX), cur)

    def test_every_tracker_revert_pair_is_accepted_where_the_arc_has_both_statuses(self):
        arc = "github_pr_deploy"
        for cur, targets in gaps.REVERT_TARGETS.items():
            for tgt in targets:
                move = gaps.classify(cur, tgt, arc, MATRIX)
                self.assertIsNotNone(move, (cur, tgt))
                self.assertEqual(move.kind, "revert")
                self.assertTrue(move.needs_reason)

    def test_revert_to_open_is_not_offered(self):
        self.assertIsNone(gaps.classify("in-progress", "open", "github_pr_deploy", MATRIX))

    def test_an_arc_without_the_status_refuses_the_move(self):
        # code_only has no deploy stages; no_code has only in-progress and coding-complete
        self.assertIsNone(gaps.classify("deploy-init", "merged-main", "code_only", MATRIX))
        self.assertIsNone(gaps.classify("coding-updates", "deploy-success", "code_only", MATRIX))
        self.assertIsNone(gaps.classify("merged-main", "pr", "no_code", MATRIX))
        self.assertIsNotNone(gaps.classify("merged-main", "pr", "code_only", MATRIX))
        self.assertIsNotNone(gaps.classify("coding-complete", "in-progress", "no_code", MATRIX))

    def test_a_skip_is_not_a_revert(self):
        self.assertIsNone(gaps.classify("merged-main", "committed", "github_pr_deploy", MATRIX))
        self.assertIsNone(gaps.classify("deploy-init", "pr", "github_pr_deploy", MATRIX))

    def test_which_moves_reset_the_pass(self):
        arc = "github_pr_deploy"
        self.assertTrue(gaps.classify("committed", "coding-complete", arc, MATRIX).resets_pass)
        self.assertTrue(gaps.classify("committed", "coding-complete", arc, MATRIX).issue_cai)
        self.assertTrue(gaps.classify("coding-complete", "in-progress", arc, MATRIX).resets_pass)
        for cur, tgt in (("pr", "committed"), ("merged-main", "pr"), ("deploy-init", "merged-main")):
            move = gaps.classify(cur, tgt, arc, MATRIX)
            self.assertFalse(move.resets_pass, (cur, tgt))
            self.assertFalse(move.clear_tokens, (cur, tgt))
        undo = gaps.classify("coding-updates", "deploy-success", arc, MATRIX)
        self.assertEqual((undo.resets_pass, undo.clear_tokens), (False, False))


class StaleEvidenceTests(unittest.TestCase):
    RESET = NOW

    def _history(self, when=NOW):
        return [
            {"status": "worklog", "timestamp": _z(when - timedelta(hours=2)), "description": "Field 'status' set to 'committed'"},
            {"status": "worklog", "timestamp": _z(when), "description": f"x {gaps.RESET_MARKER} y"},
        ]

    def test_reset_time_is_the_latest_marker(self):
        history = self._history() + [
            {"status": "worklog", "timestamp": _z(NOW + timedelta(hours=1)), "description": gaps.RESET_MARKER},
            {"status": "worklog", "timestamp": "garbage", "description": gaps.RESET_MARKER},
        ]
        self.assertEqual(gaps.reset_time(history), NOW + timedelta(hours=1))
        self.assertIsNone(gaps.reset_time([]))
        self.assertIsNone(gaps.reset_time(None))
        self.assertIsNone(gaps.reset_time([{"description": "nothing here", "timestamp": _z(NOW)}]))

    def test_no_reset_means_nothing_is_stale(self):
        self.assertIsNone(gaps.stale_merge_reason(None, '{"pr_id": 5}', 5, _z(NOW - timedelta(days=9))))
        self.assertIsNone(gaps.stale_evidence_reason(None, "deploy_evidence", {"completed_at": _z(NOW - timedelta(days=9))}))

    def test_a_pull_request_merged_before_the_reset_is_stale(self):
        reason = gaps.stale_merge_reason(NOW, None, 2070, _z(NOW - timedelta(minutes=5)))
        self.assertIn("earlier pass", reason)

    def test_the_same_pull_request_is_stale_even_with_a_later_time(self):
        reason = gaps.stale_merge_reason(NOW, '{"pr_id": 2070, "merged_at": "x"}', 2070, _z(NOW + timedelta(minutes=5)))
        self.assertIn("2070", reason)

    def test_a_new_pull_request_after_the_reset_passes(self):
        self.assertIsNone(gaps.stale_merge_reason(NOW, '{"pr_id": 2070}', 2071, _z(NOW + timedelta(minutes=5))))

    def test_prior_merge_evidence_in_the_old_free_text_form(self):
        self.assertIsNone(gaps.stale_merge_reason(NOW, "PR 2057 merged into v4/main", 2058, _z(NOW + timedelta(minutes=1))))

    def test_deploy_evidence_stamped_before_the_reset_is_stale(self):
        for key, field in gaps.EVIDENCE_TIME_FIELD.items():
            old = {field: _z(NOW - timedelta(minutes=1))}
            new = {field: _z(NOW + timedelta(minutes=1))}
            self.assertIn("earlier pass", gaps.stale_evidence_reason(NOW, key, old), key)
            self.assertIsNone(gaps.stale_evidence_reason(NOW, key, new), key)

    def test_evidence_without_a_usable_time_is_left_to_its_own_validator(self):
        self.assertIsNone(gaps.stale_evidence_reason(NOW, "deploy_evidence", {"completed_at": "not a time"}))
        self.assertIsNone(gaps.stale_evidence_reason(NOW, "deploy_evidence", "not an object"))
        self.assertIsNone(gaps.stale_evidence_reason(NOW, "something_else", {"completed_at": _z(NOW - timedelta(days=1))}))


class ClosedBaseBranchTests(unittest.TestCase):
    ENTRY = {"repo": "NX-2021-L/enceladus", "default_ref": "v4/main"}

    def test_explicit_field_wins(self):
        self.assertEqual(gaps.closed_base_branch({"github_base_branch": "release", "deploy_target": "gamma"}, self.ENTRY), "release")

    def test_gamma_follows_the_registry_working_branch(self):
        self.assertEqual(gaps.closed_base_branch({"deploy_target": "gamma"}, self.ENTRY), "v4/main")
        self.assertEqual(gaps.closed_base_branch({"deploy_target": " GAMMA "}, self.ENTRY), "v4/main")

    def test_anything_else_stays_main(self):
        for task in ({}, {"deploy_target": "prod"}, {"deploy_target": "undeclared"}, {"deploy_target": ""}):
            self.assertEqual(gaps.closed_base_branch(task, self.ENTRY), "main", task)

    def test_gamma_with_no_registry_entry_or_no_working_branch_stays_main(self):
        self.assertEqual(gaps.closed_base_branch({"deploy_target": "gamma"}, None), "main")
        self.assertEqual(gaps.closed_base_branch({"deploy_target": "gamma"}, {"repo": "x/y"}), "main")


_COMPONENT_PATCHES = (
    patch.object(checkout_service, "_get_components_lifecycle", return_value={"comp-x": {"lifecycle_status": "active"}}),
    patch.object(checkout_service, "_get_component_required_transition_types", return_value=set()),
    patch.object(checkout_service, "_get_required_transition_type", return_value=None),
    patch.object(checkout_service, "_validate_subtask_gate", return_value=None),
    patch.object(checkout_service, "_train_call", return_value=None),  # ENC-TSK-V47: the task is on no train
)


class _Base(unittest.TestCase):
    log_status = 200

    def setUp(self):
        for p in _COMPONENT_PATCHES:
            p.start()
            self.addCleanup(p.stop)

    def advance(self, task, target, evidence=None, provider=HOLDER, extra_body=None, updated=None):
        body = {"target_status": target, "provider": provider}
        if evidence is not None:
            body["transition_evidence"] = evidence
        body.update(extra_body or {})
        with patch.object(checkout_service, "_get_task", side_effect=[(200, task), (200, updated or {**task, "status": target})]), \
             patch.object(checkout_service, "_set_task_field", return_value=(200, {"success": True})) as set_field, \
             patch.object(checkout_service, "_delete_token") as delete_token, \
             patch.object(checkout_service, "_supersede_token", return_value=True) as supersede, \
             patch.object(checkout_service, "_store_token") as store_token, \
             patch.object(checkout_service, "_log_task", return_value=(self.log_status, {"success": True})) as log_task:
            resp = checkout_service._handle_advance("enceladus", "ENC-TSK-NF", body)
        self.last = {"set": set_field, "delete": delete_token, "store": store_token, "log": log_task, "supersede": supersede}
        return resp

    def body(self, resp):
        import json
        return json.loads(resp["body"])


class ReEntryTests(_Base):
    def test_re_entry_from_deploy_success_for_the_holder(self):
        task = _task("deploy-success", commit_approval_id="CAI-old", commit_complete_id="CCI-old")
        resp = self.advance(task, "coding-updates")
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        set_calls = [c.args[2:4] for c in self.last["set"].call_args_list]
        self.assertIn(("status", "coding-updates"), set_calls)
        self.assertIn(("commit_approval_id", ""), set_calls)
        self.assertIn(("commit_complete_id", ""), set_calls)
        self.assertEqual({c.args[0] for c in self.last["delete"].call_args_list}, {"CAI-old"})
        # the CCI record is kept, marked superseded (lane A's held_ccis proves ownership from it)
        self.assertEqual([c.args[0] for c in self.last["supersede"].call_args_list], ["CCI-old"])
        marker, audit = (c.args[2] for c in self.last["log"].call_args_list)
        self.assertIn(gaps.RESET_MARKER, marker)
        self.assertIn("reentry", marker)
        self.assertNotIn(gaps.RESET_MARKER, audit)
        self.assertIn("reentry", audit)
        info = self.body(resp)["non_forward"]
        self.assertEqual((info["kind"], info["evidence_of_the_earlier_pass_reset"]), ("reentry", True))
        self.assertEqual(sorted(info["cleared"]), ["CAI", "CCI"])

    def test_a_re_entry_latches_the_arc_walker_opt_out(self):
        resp = self.advance(_task("deploy-success"), "coding-updates")
        self.assertEqual(resp["statusCode"], 200)
        fields = [c.args[2:4] for c in self.last["set"].call_args_list]
        self.assertIn(("auto_walk_opt_out", True), fields)

    def test_coding_complete_from_re_entry_issues_a_fresh_cai(self):
        task = _task("coding-updates")
        resp = self.advance(task, "coding-complete")
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertTrue(self.body(resp).get("commit_approval_id", "").startswith("CAI-"))

    def test_re_entry_is_refused_for_an_arc_without_a_deploy(self):
        for arc, status in (("code_only", "merged-main"), ("no_code", "coding-complete")):
            resp = self.advance(_task(status, arc), "coding-updates")
            self.assertEqual(resp["statusCode"], 400, arc)
            self.assertIn("not allowed", resp["body"])

    def test_re_entry_from_another_status_is_refused(self):
        resp = self.advance(_task("deploy-init"), "coding-updates")
        self.assertEqual(resp["statusCode"], 400)

    def test_without_a_checkout_it_is_refused(self):
        resp = self.advance(_task("deploy-success", active_agent_session=False, active_agent_session_id=""), "coding-updates")
        self.assertEqual(resp["statusCode"], 409)
        self.last["set"].assert_not_called()

    def test_only_the_holder_may_move_the_task_back(self):
        resp = self.advance(_task("deploy-success"), "coding-updates", provider="someone-else")
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("checked out by", resp["body"])
        self.last["set"].assert_not_called()
        self.last["delete"].assert_not_called()

    def test_a_bad_session_claim_id_is_refused_before_anything_is_read_or_written(self):
        err = checkout_service._error(403, "SCI gate rejection (revoked_sci)")
        with patch.object(checkout_service, "_validate_sci_gate", return_value=err), \
             patch.object(checkout_service, "_get_task") as get_task, \
             patch.object(checkout_service, "_set_task_field") as set_field:
            resp = checkout_service._handle_advance(
                "enceladus", "ENC-TSK-NF",
                {"target_status": "coding-updates", "provider": ENC_SES, "sci": "SCI-bad"},
            )
        self.assertEqual(resp["statusCode"], 403)
        get_task.assert_not_called()
        set_field.assert_not_called()


class RevertTests(_Base):
    def test_a_revert_needs_a_reason(self):
        for evidence in (None, {}, {"revert_reason": ""}, {"revert_reason": "   "}, {"revert_reason": 5}):
            resp = self.advance(_task("pr", commit_complete_id="CCI-1"), "committed", evidence)
            self.assertEqual(resp["statusCode"], 400, evidence)
            self.assertIn("revert_reason", resp["body"])
            self.last["set"].assert_not_called()

    def test_the_refusal_example_carries_the_revert_reason(self):
        resp = self.advance(_task("pr", commit_complete_id="CCI-1"), "committed", {})
        self.assertEqual(resp["statusCode"], 400)
        env = self.body(resp)["error_envelope"]["details"]
        example = env["example_fix"]["arguments"]
        self.assertIn("revert_reason", example["transition_evidence"])
        self.assertEqual(example["target_status"], "committed")
        self.assertEqual(env["required_fields"], ["transition_evidence.revert_reason"])

    def test_a_revert_that_keeps_the_commit_keeps_the_tokens(self):
        task = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp = self.advance(task, "committed", {"revert_reason": "wrong base branch"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.last["delete"].assert_not_called()
        self.last["supersede"].assert_not_called()
        self.assertEqual(self.body(resp)["non_forward"]["evidence_of_the_earlier_pass_reset"], False)
        self.assertNotIn(("auto_walk_opt_out", True), [c.args[2:4] for c in self.last["set"].call_args_list])
        for call in self.last["log"].call_args_list:
            self.assertNotIn(gaps.RESET_MARKER, call.args[2])

    def test_a_revert_to_coding_complete_clears_the_cci_and_issues_a_new_cai(self):
        task = _task("committed", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp = self.advance(task, "coding-complete", {"revert_reason": "the commit has to change"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual({c.args[0] for c in self.last["delete"].call_args_list}, {"CAI-1"})
        self.assertEqual([c.args[0] for c in self.last["supersede"].call_args_list], ["CCI-1"])
        new_cai = self.body(resp)["commit_approval_id"]
        self.assertTrue(new_cai.startswith("CAI-") and new_cai != "CAI-1")
        self.last["store"].assert_called_once()
        self.assertIn(gaps.RESET_MARKER, self.last["log"].call_args_list[0].args[2])

    def test_the_reason_reaches_the_tracker_which_validates_it(self):
        resp = self.advance(_task("merged-main"), "pr", {"revert_reason": "merged the wrong pull request"})
        self.assertEqual(resp["statusCode"], 200)
        status_call = [c for c in self.last["set"].call_args_list if c.args[2] == "status"][0]
        self.assertEqual(status_call.kwargs["transition_evidence"]["revert_reason"], "merged the wrong pull request")

    def test_a_tracker_refusal_changes_nothing_else(self):
        task = _task("committed", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        with patch.object(checkout_service, "_get_task", side_effect=[(200, task)]), \
             patch.object(checkout_service, "_set_task_field", return_value=(400, {"error": "no"})) as set_field, \
             patch.object(checkout_service, "_delete_token") as delete_token, \
             patch.object(checkout_service, "_supersede_token") as supersede, \
             patch.object(checkout_service, "_log_task", return_value=(200, {})) as log_task:
            resp = checkout_service._handle_advance(
                "enceladus", "ENC-TSK-NF",
                {"target_status": "coding-complete", "provider": HOLDER, "transition_evidence": {"revert_reason": "x"}},
            )
        self.assertEqual(resp["statusCode"], 400)
        delete_token.assert_not_called()
        supersede.assert_not_called()
        # only the marker was written, before the move: a marker without a move only makes the later gates stricter
        self.assertEqual(log_task.call_count, 1)
        self.assertIn(gaps.RESET_MARKER, log_task.call_args.args[2])
        self.assertEqual(set_field.call_count, 1)

    def test_a_skip_back_is_not_a_revert_and_meets_the_forward_gate(self):
        # merged-main -> committed is not in the tracker's revert table; the request keeps meeting the forward
        # gate of the target status, exactly as before this change (a reason does not open it)
        resp = self.advance(_task("merged-main"), "committed", {"revert_reason": "x"})
        self.assertEqual(resp["statusCode"], 400)
        self.assertIn("commit_sha is required", resp["body"])
        self.last["delete"].assert_not_called()

    def test_the_arc_must_have_both_statuses(self):
        resp = self.advance(_task("merged-main", "no_code"), "pr", {"revert_reason": "x"})
        self.assertEqual(resp["statusCode"], 400)


class MarkerFirstTests(_Base):
    def test_a_marker_that_cannot_be_written_refuses_the_move_and_changes_nothing(self):
        for status in (500, 503, 0):
            self.log_status = status
            task = _task("deploy-success", commit_approval_id="CAI-old", commit_complete_id="CCI-old")
            resp = self.advance(task, "coding-updates")
            self.assertEqual(resp["statusCode"], 503, status)
            self.last["set"].assert_not_called()
            self.last["delete"].assert_not_called()
            self.last["supersede"].assert_not_called()
            self.assertEqual(self.last["log"].call_count, 1)

    def test_the_marker_is_written_before_the_status_moves(self):
        order = []
        task = _task("deploy-success", commit_complete_id="CCI-old")
        body = {"target_status": "coding-updates", "provider": HOLDER}
        def log(project, task_id, description, provider=None, governance_hash=None):
            order.append(("log", gaps.RESET_MARKER in description))
            return 200, {}
        def set_field(project, task_id, field, value, **kw):
            order.append(("set", field))
            return 200, {"success": True}
        with patch.object(checkout_service, "_get_task", side_effect=[(200, task), (200, task)]), \
             patch.object(checkout_service, "_set_task_field", side_effect=set_field), \
             patch.object(checkout_service, "_supersede_token", return_value=True), \
             patch.object(checkout_service, "_delete_token"), \
             patch.object(checkout_service, "_log_task", side_effect=log):
            resp = checkout_service._handle_advance("enceladus", "ENC-TSK-NF", body)
        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(order[0], ("log", True))
        self.assertLess(order.index(("log", True)), order.index(("set", "status")))

    def test_a_move_that_keeps_the_commit_writes_no_marker(self):
        resp = self.advance(_task("merged-main"), "pr", {"revert_reason": "wrong pull request"})
        self.assertEqual(resp["statusCode"], 200)
        for call in self.last["log"].call_args_list:
            self.assertNotIn(gaps.RESET_MARKER, call.args[2])


class SupersededTokenTests(unittest.TestCase):
    def test_supersede_rewrites_the_record_keeping_its_other_attributes(self):
        stored = {}
        class Ddb:
            def get_item(self, **kw):
                return {"Item": {"pk": {"S": "CCI-1"}, "token_type": {"S": "CCI"}, "task_id": {"S": "ENC-TSK-1"},
                                 "project_id": {"S": "enceladus"}, "created_at": {"S": "x"}, "ttl": {"N": "9"}}}
            def put_item(self, **kw):
                stored.update(kw["Item"])
        with patch.object(checkout_service, "_ddb", Ddb()):
            self.assertTrue(checkout_service._supersede_token("CCI-1", "ENC-SES-1"))
        self.assertEqual(stored["status"], {"S": "superseded"})
        self.assertEqual(stored["superseded_by"], {"S": "ENC-SES-1"})
        self.assertEqual((stored["task_id"], stored["ttl"], stored["token_type"]), ({"S": "ENC-TSK-1"}, {"N": "9"}, {"S": "CCI"}))
        self.assertIn("superseded_at", stored)

    def test_a_missing_record_is_not_created(self):
        class Ddb:
            def get_item(self, **kw):
                return {}
            def put_item(self, **kw):
                raise AssertionError("must not write")
        with patch.object(checkout_service, "_ddb", Ddb()):
            self.assertFalse(checkout_service._supersede_token("CCI-gone", "ENC-SES-1"))

    def test_lookup_reports_the_status_and_the_validate_route_refuses_a_superseded_cci(self):
        cci = "CCI-" + "a" * 32
        class Ddb:
            def __init__(self, status):
                self.status = status
            def get_item(self, **kw):
                item = {"pk": {"S": cci}, "token_type": {"S": "CCI"}, "task_id": {"S": "ENC-TSK-1"}, "project_id": {"S": "enceladus"}}
                if self.status:
                    item["status"] = {"S": self.status}
                return {"Item": item}
        with patch.object(checkout_service, "_ddb", Ddb(None)):
            self.assertEqual(checkout_service._lookup_token(cci)["status"], "active")
            self.assertEqual(checkout_service._handle_validate_cci(cci)["statusCode"], 200)
        with patch.object(checkout_service, "_ddb", Ddb("superseded")):
            self.assertEqual(checkout_service._lookup_token(cci)["status"], "superseded")
            resp = checkout_service._handle_validate_cci(cci)
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn('"valid": false', resp["body"].lower().replace("false", "false"))


class RecommitTests(_Base):
    SHA2 = "b" * 40

    def _commit_again(self, task_, evidence, **kw):
        with patch.object(checkout_service, "_validate_commit", return_value=(True, "")) as validate:
            resp = self.advance(task_, "committed", evidence, **kw)
        return resp, validate

    def test_pr_to_committed_with_a_new_sha_runs_the_committed_gate_in_full(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp, validate = self._commit_again(task_, {"commit_sha": self.SHA2, "owner": "o", "repo": "r", "revert_reason": "review change"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        validate.assert_called_once_with("o", "r", self.SHA2)
        out = self.body(resp)
        new_cci = out["commit_complete_id"]
        self.assertTrue(new_cci.startswith("CCI-") and new_cci != "CCI-1")
        self.assertEqual(out["commit_complete_id_superseded"], "CCI-1")
        self.assertEqual([c.args[0] for c in self.last["supersede"].call_args_list], ["CCI-1"])
        self.last["delete"].assert_not_called()
        fields = [c.args[2:4] for c in self.last["set"].call_args_list]
        self.assertIn(("commit_complete_id", new_cci), fields)
        self.assertNotIn(("commit_complete_id", ""), fields)
        self.assertNotIn("non_forward", out)
        # the new CCI reaches the task only after the status move was accepted
        order = [c.args[2] for c in self.last["set"].call_args_list]
        self.assertLess(order.index("status"), order.index("commit_complete_id"))

    def test_with_only_a_sha_the_service_gives_the_tracker_its_own_reason(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp, _ = self._commit_again(task_, {"commit_sha": self.SHA2, "owner": "o", "repo": "r"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        status_call = [c for c in self.last["set"].call_args_list if c.args[2] == "status"][0]
        evidence = status_call.kwargs["transition_evidence"]
        self.assertEqual(evidence["revert_reason"], f"new commit {self.SHA2[:12]} on the open pull request")
        self.assertEqual(evidence["commit_sha"], self.SHA2)

    def test_a_reason_the_agent_gives_wins(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp, _ = self._commit_again(task_, {"commit_sha": self.SHA2, "owner": "o", "repo": "r", "revert_reason": "review feedback"})
        status_call = [c for c in self.last["set"].call_args_list if c.args[2] == "status"][0]
        self.assertEqual(status_call.kwargs["transition_evidence"]["revert_reason"], "review feedback")

    def test_when_the_tracker_refuses_the_task_and_its_token_records_are_unchanged(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        calls = []
        def set_field(project, task_id, field, value, **kw):
            calls.append((field, value))
            return (400, {"error": "tracker says no"}) if field == "status" else (200, {"success": True})
        stored = []
        with patch.object(checkout_service, "_validate_commit", return_value=(True, "")), \
             patch.object(checkout_service, "_get_task", side_effect=[(200, task_)]), \
             patch.object(checkout_service, "_set_task_field", side_effect=set_field), \
             patch.object(checkout_service, "_store_token", side_effect=lambda *a, **k: stored.append(a[0])), \
             patch.object(checkout_service, "_delete_token") as delete_token, \
             patch.object(checkout_service, "_supersede_token") as supersede, \
             patch.object(checkout_service, "_log_task", return_value=(200, {})):
            resp = checkout_service._handle_advance(
                "enceladus", "ENC-TSK-NF",
                {"target_status": "committed", "provider": HOLDER, "transition_evidence": {"commit_sha": self.SHA2, "owner": "o", "repo": "r"}},
            )
        self.assertEqual(resp["statusCode"], 400)
        # the task's CCI field was never written, the old record is untouched, the new record is removed again
        self.assertNotIn("commit_complete_id", [f for f, _ in calls])
        supersede.assert_not_called()
        self.assertEqual([c.args[0] for c in delete_token.call_args_list], stored)
        self.assertNotIn("CCI-1", [c.args[0] for c in delete_token.call_args_list])

    def test_the_commit_is_validated_so_a_bad_sha_is_refused(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        with patch.object(checkout_service, "_validate_commit", return_value=(False, "no such commit")):
            resp = self.advance(task_, "committed", {"commit_sha": self.SHA2, "owner": "o", "repo": "r"})
        self.assertEqual(resp["statusCode"], 400)
        self.assertIn("commit validation failed", resp["body"])
        self.last["supersede"].assert_not_called()
        self.last["set"].assert_not_called()
        resp = self.advance(task_, "committed", {"commit_sha": "not-a-sha", "owner": "o", "repo": "r"})
        self.assertEqual(resp["statusCode"], 400)

    def test_without_a_sha_it_is_still_a_plain_revert(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp = self.advance(task_, "committed", {"revert_reason": "the branch was wrong"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.body(resp)["non_forward"]["kind"], "revert")
        self.last["supersede"].assert_not_called()

    def test_the_holder_checks_still_apply(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp, _ = self._commit_again(task_, {"commit_sha": self.SHA2, "owner": "o", "repo": "r"}, provider="someone-else")
        self.assertEqual(resp["statusCode"], 409)
        resp, _ = self._commit_again(_task("pr", active_agent_session=False, active_agent_session_id=""), {"commit_sha": self.SHA2, "owner": "o", "repo": "r"})
        self.assertEqual(resp["statusCode"], 409)

    def test_when_the_new_cci_cannot_be_written_the_old_one_is_not_superseded(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        def set_field(project, task_id, field, value, **kw):
            return (500, {"error": "write failed"}) if field == "commit_complete_id" else (200, {"success": True})
        stored = []
        with patch.object(checkout_service, "_validate_commit", return_value=(True, "")), \
             patch.object(checkout_service, "_get_task", side_effect=[(200, task_), (200, task_)]), \
             patch.object(checkout_service, "_set_task_field", side_effect=set_field), \
             patch.object(checkout_service, "_store_token", side_effect=lambda *a, **k: stored.append(a[0])), \
             patch.object(checkout_service, "_delete_token") as delete_token, \
             patch.object(checkout_service, "_supersede_token") as supersede, \
             patch.object(checkout_service, "_log_task", return_value=(200, {})):
            resp = checkout_service._handle_advance(
                "enceladus", "ENC-TSK-NF",
                {"target_status": "committed", "provider": HOLDER, "transition_evidence": {"commit_sha": self.SHA2, "owner": "o", "repo": "r"}},
            )
        out = self.body(resp)
        supersede.assert_not_called()
        self.assertEqual([c.args[0] for c in delete_token.call_args_list], stored)  # the new record is removed again
        self.assertNotIn("commit_complete_id", out)
        self.assertNotIn("commit_complete_id_superseded", out)
        self.assertIn("still the task's", out["commit_complete_id_warning"])

    def test_the_round_trip_pr_committed_pr(self):
        task_ = _task("pr", commit_approval_id="CAI-1", commit_complete_id="CCI-1")
        resp, _ = self._commit_again(task_, {"commit_sha": self.SHA2, "owner": "o", "repo": "r", "revert_reason": "again"})
        self.assertEqual(resp["statusCode"], 200)
        new_cci = self.body(resp)["commit_complete_id"]
        back = _task("committed", commit_approval_id="CAI-1", commit_complete_id=new_cci)
        resp = self.advance(back, "pr", {"pr_url": "https://example.test/pr/1"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])


@pytest.mark.usefixtures("offline_aws")  # ENC-TSK-U46: the required checks read the registry; no live AWS
class StaleGateTests(_Base):
    def _history(self, reset_at):
        return [{"status": "worklog", "timestamp": _z(reset_at), "description": f"{gaps.RESET_MARKER} went back"}]

    def test_merged_main_refuses_the_earlier_passes_pull_request(self):
        task = _task("pr", history=self._history(NOW), merge_evidence='{"pr_id": 2070}')
        with patch.object(checkout_service, "_validate_pr_merged", return_value=(True, "")) as validate:
            resp = self.advance(task, "merged-main", {"owner": "o", "repo": "r", "pr_id": 2070, "merged_at": _z(NOW - timedelta(minutes=10))})
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("earlier pass", resp["body"])
        validate.assert_not_called()

    def test_merged_main_accepts_a_new_pull_request(self):
        task = _task("pr", history=self._history(NOW), merge_evidence='{"pr_id": 2070}')
        with patch.object(checkout_service, "_validate_pr_merged", return_value=(True, "")), \
                patch.object(checkout_service, "_merge_commit_refusal", return_value=None):  # T66-0W: tested in test_merge_commit_rule_t66_0w
            resp = self.advance(task, "merged-main", {"owner": "o", "repo": "r", "pr_id": 2071, "merged_at": _z(NOW + timedelta(minutes=10))})
        self.assertEqual(resp["statusCode"], 200, resp["body"])

    def test_a_task_that_never_went_back_is_not_touched(self):
        task = _task("pr", merge_evidence='{"pr_id": 2070}')
        with patch.object(checkout_service, "_validate_pr_merged", return_value=(True, "")), \
                patch.object(checkout_service, "_merge_commit_refusal", return_value=None):  # T66-0W: tested in test_merge_commit_rule_t66_0w
            resp = self.advance(task, "merged-main", {"owner": "o", "repo": "r", "pr_id": 2070, "merged_at": _z(NOW - timedelta(days=3))})
        self.assertEqual(resp["statusCode"], 200, resp["body"])

    def test_deploy_success_refuses_a_job_from_before_the_reset(self):
        task = _task("deploy-init", history=self._history(NOW))
        old_job = {
            "id": 1, "name": "j", "run_id": 2, "head_sha": SHA, "status": "completed", "conclusion": "success",
            "started_at": _z(NOW - timedelta(minutes=30)), "completed_at": _z(NOW - timedelta(minutes=20)),
        }
        resp = self.advance(task, "deploy-success", {"deploy_evidence": old_job})
        self.assertEqual(resp["statusCode"], 409)
        self.assertIn("earlier pass", resp["body"])

    def test_deploy_success_accepts_a_job_from_after_the_reset(self):
        task = _task("deploy-init", history=self._history(NOW))
        job = {
            "id": 1, "name": "j", "run_id": 2, "head_sha": SHA, "status": "completed", "conclusion": "success",
            "started_at": _z(NOW + timedelta(minutes=1)), "completed_at": _z(NOW + timedelta(minutes=9)),
        }
        resp = self.advance(task, "deploy-success", {"deploy_evidence": job})
        self.assertEqual(resp["statusCode"], 200, resp["body"])


class ClosedGateBaseBranchTests(_Base):
    def _close(self, task, load_registry=None, lookup=None):
        captured = {}

        def fake_validate(owner, repo, evidence, base_branch="main"):
            captured["base"] = base_branch
            return True, ""

        registry_patch = patch.object(
            checkout_service._desk_writes._code_repos, "load_registry",
            side_effect=load_registry or (lambda ddb, table: {}),
        )
        lookup_patch = patch.object(
            checkout_service._desk_writes._code_repos, "lookup",
            side_effect=lookup or (lambda registry, repo: {"entry": {"repo": "NX-2021-L/enceladus", "default_ref": "v4/main"}}),
        )
        with registry_patch as reg, lookup_patch, patch.object(checkout_service, "_validate_code_on_main_evidence", side_effect=fake_validate), \
             patch.object(checkout_service, "_release_task"):
            resp = self.advance(
                task, "closed",
                {"owner": "NX-2021-L", "repo": "enceladus", "code_on_main_evidence": {"commit_sha": SHA}},
            )
        return resp, captured, reg

    def test_a_gamma_task_closes_against_the_working_branch(self):
        resp, captured, _ = self._close(_task("merged-main", "code_only", deploy_target="gamma"))
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(captured["base"], "v4/main")

    def test_a_production_task_stays_on_main_and_does_not_read_the_registry(self):
        for target in ("prod", "undeclared", None):
            task = _task("merged-main", "code_only") if target is None else _task("merged-main", "code_only", deploy_target=target)
            resp, captured, reg = self._close(task)
            self.assertEqual(resp["statusCode"], 200, (target, resp["body"]))
            self.assertEqual(captured["base"], "main", target)
            reg.assert_not_called()

    def test_an_explicit_base_branch_wins_and_skips_the_registry(self):
        resp, captured, reg = self._close(_task("merged-main", "code_only", deploy_target="gamma", github_base_branch="release/x"))
        self.assertEqual(captured["base"], "release/x")
        reg.assert_not_called()

    def test_an_unreadable_registry_leaves_main(self):
        def boom(ddb, table):
            raise RuntimeError("denied")
        resp, captured, _ = self._close(_task("merged-main", "code_only", deploy_target="gamma"), load_registry=boom)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(captured["base"], "main")

    def test_an_unregistered_repo_leaves_main(self):
        resp, captured, _ = self._close(_task("merged-main", "code_only", deploy_target="gamma"), lookup=lambda registry, repo: None)
        self.assertEqual(captured["base"], "main")


if __name__ == "__main__":
    unittest.main()
