"""deploy_intake auth/route regression tests (ENC-ISS-039).

Validates that deploy routes accept internal key auth and preserve
cookie-based behavior for browser sessions.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from decimal import Decimal
from botocore.exceptions import ClientError
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

_SPEC = importlib.util.spec_from_file_location(
    "deploy_intake",
    os.path.join(os.path.dirname(__file__), "lambda_function.py"),
)
deploy_intake = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(deploy_intake)


def _event(
    *,
    method: str = "GET",
    path: str = "/api/v1/deploy/state/enceladus",
    headers: dict | None = None,
    body: dict | None = None,
    query: dict | None = None,
) -> dict:
    return {
        "requestContext": {"http": {"method": method}},
        "rawPath": path,
        "path": path,
        "headers": headers or {},
        "queryStringParameters": query or {},
        "body": json.dumps(body) if body is not None else None,
    }


class DeployIntakeAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._original_internal_key = deploy_intake.COORDINATION_INTERNAL_API_KEY
        self._original_internal_key_previous = deploy_intake.COORDINATION_INTERNAL_API_KEY_PREVIOUS
        self._original_internal_keys = deploy_intake.COORDINATION_INTERNAL_API_KEYS
        self._original_internal_key_scopes = deploy_intake.INTERNAL_API_KEY_SCOPES
        self._original_sqs_queue_url = deploy_intake.SQS_QUEUE_URL

    def tearDown(self) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = self._original_internal_key
        deploy_intake.COORDINATION_INTERNAL_API_KEY_PREVIOUS = self._original_internal_key_previous
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = self._original_internal_keys
        deploy_intake.INTERNAL_API_KEY_SCOPES = self._original_internal_key_scopes
        deploy_intake.SQS_QUEUE_URL = self._original_sqs_queue_url

    def test_cors_allows_internal_key_header(self) -> None:
        headers = deploy_intake._cors_headers()
        self.assertIn("X-Coordination-Internal-Key", headers["Access-Control-Allow-Headers"])

    @patch.object(deploy_intake, "_handle_get_state")
    def test_internal_key_allows_state_route(self, mock_get_state) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "test-internal-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("test-internal-key",)
        mock_get_state.return_value = deploy_intake._ok({"project_id": "enceladus", "state": "ACTIVE"})

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/state/enceladus",
                headers={"X-Coordination-Internal-Key": "test-internal-key"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_get_state.assert_called_once_with("enceladus")

    @patch.object(deploy_intake, "_handle_get_history")
    def test_internal_key_allows_history_route(self, mock_get_history) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "test-internal-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("test-internal-key",)
        mock_get_history.return_value = deploy_intake._ok({"project_id": "enceladus", "deployments": []})

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/history/enceladus",
                headers={"x-coordination-internal-key": "test-internal-key"},
                query={"limit": "5"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_get_history.assert_called_once_with("enceladus", 5)

    @patch.object(deploy_intake, "_handle_get_pending")
    def test_internal_key_allows_pending_route(self, mock_get_pending) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "test-internal-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("test-internal-key",)
        mock_get_pending.return_value = deploy_intake._ok({"project_id": "enceladus", "requests": []})

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/pending/enceladus",
                headers={"X-Coordination-Internal-Key": "test-internal-key"},
                query={"limit": "3"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_get_pending.assert_called_once_with("enceladus", 3)

    @patch.object(deploy_intake, "_handle_trigger")
    def test_internal_key_allows_trigger_route(self, mock_handle_trigger) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "test-internal-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("test-internal-key",)
        mock_handle_trigger.return_value = deploy_intake._ok({"project_id": "enceladus", "triggered": True})

        resp = deploy_intake.lambda_handler(
            _event(
                method="POST",
                path="/api/v1/deploy/trigger/enceladus",
                headers={"X-Coordination-Internal-Key": "test-internal-key"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_handle_trigger.assert_called_once_with("enceladus")

    @patch.object(deploy_intake, "_handle_get_history")
    def test_history_invalid_limit_defaults(self, mock_get_history) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "test-internal-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("test-internal-key",)
        mock_get_history.return_value = deploy_intake._ok({"project_id": "enceladus", "deployments": []})

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/history/enceladus",
                headers={"X-Coordination-Internal-Key": "test-internal-key"},
                query={"limit": "not-a-number"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_get_history.assert_called_once_with("enceladus", 10)

    def test_invalid_internal_key_returns_401(self) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "expected-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("expected-key",)
        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/state/enceladus",
                headers={"X-Coordination-Internal-Key": "wrong-key"},
            ),
            None,
        )
        self.assertEqual(resp["statusCode"], 401)
        body = json.loads(resp["body"])
        self.assertIn("Authentication required", body["error"])

    def test_internal_key_scope_denied_returns_403(self) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "scope-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("scope-key",)
        deploy_intake.INTERNAL_API_KEY_SCOPES = {"scope-key": {"deploy:read"}}
        resp = deploy_intake.lambda_handler(
            _event(
                method="POST",
                path="/api/v1/deploy/trigger/enceladus",
                headers={"X-Coordination-Internal-Key": "scope-key"},
            ),
            None,
        )
        self.assertEqual(resp["statusCode"], 403)

    @patch.object(deploy_intake, "_handle_trigger")
    def test_internal_key_scope_allows_trigger(self, mock_handle_trigger) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "scope-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("scope-key",)
        deploy_intake.INTERNAL_API_KEY_SCOPES = {"scope-key": {"deploy:write"}}
        mock_handle_trigger.return_value = deploy_intake._ok({"project_id": "enceladus", "triggered": True})

        resp = deploy_intake.lambda_handler(
            _event(
                method="POST",
                path="/api/v1/deploy/trigger/enceladus",
                headers={"X-Coordination-Internal-Key": "scope-key"},
            ),
            None,
        )
        self.assertEqual(resp["statusCode"], 200)

    @patch.object(deploy_intake, "_verify_token", return_value={"sub": "user-1"})
    @patch.object(deploy_intake, "_handle_get_state")
    def test_cookie_auth_still_supported(self, mock_get_state, _mock_verify) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "expected-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("expected-key",)
        mock_get_state.return_value = deploy_intake._ok({"project_id": "enceladus", "state": "ACTIVE"})

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/state/enceladus",
                headers={"cookie": "enceladus_id_token=test-cookie-token"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_get_state.assert_called_once_with("enceladus")

    @patch.object(deploy_intake, "_get_s3")
    def test_state_get_404_defaults_to_active(self, mock_get_s3) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "test-internal-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("test-internal-key",)
        mock_get_s3.return_value.get_object.side_effect = ClientError(
            {"Error": {"Code": "404", "Message": "Not Found"}},
            "GetObject",
        )

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/state/enceladus",
                headers={"X-Coordination-Internal-Key": "test-internal-key"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body.get("state"), "ACTIVE")

    @patch.object(deploy_intake, "_handle_get_state")
    def test_previous_internal_key_allows_state_route(self, mock_get_state) -> None:
        deploy_intake.COORDINATION_INTERNAL_API_KEY = "active-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEY_PREVIOUS = "previous-key"
        deploy_intake.COORDINATION_INTERNAL_API_KEYS = ("active-key", "previous-key")
        mock_get_state.return_value = deploy_intake._ok({"project_id": "enceladus", "state": "ACTIVE"})

        resp = deploy_intake.lambda_handler(
            _event(
                method="GET",
                path="/api/v1/deploy/state/enceladus",
                headers={"X-Coordination-Internal-Key": "previous-key"},
            ),
            None,
        )

        self.assertEqual(resp["statusCode"], 200)
        mock_get_state.assert_called_once_with("enceladus")

    @patch.object(deploy_intake, "_resolve_deploy_state", return_value=("PAUSED", None))
    @patch.object(deploy_intake, "_get_sqs")
    def test_trigger_paused_does_not_send_sqs(self, mock_get_sqs, _mock_state) -> None:
        deploy_intake.SQS_QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/123/test.fifo"
        resp = deploy_intake._handle_trigger("enceladus")

        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body.get("project_state"), "PAUSED")
        self.assertFalse(body.get("triggered"))
        mock_get_sqs.assert_not_called()

    @patch.object(deploy_intake, "_resolve_deploy_state", return_value=("ACTIVE", None))
    @patch.object(deploy_intake, "_get_sqs")
    def test_trigger_active_sends_sqs_message(self, mock_get_sqs, _mock_state) -> None:
        deploy_intake.SQS_QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/123/test.fifo"
        mock_get_sqs.return_value.send_message.return_value = {"MessageId": "msg-123"}

        resp = deploy_intake._handle_trigger("enceladus")

        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertTrue(body.get("triggered"))
        self.assertEqual(body.get("message_id"), "msg-123")
        mock_get_sqs.return_value.send_message.assert_called_once()

    def test_response_serializes_decimal_values(self) -> None:
        resp = deploy_intake._response(
            200,
            {"count": Decimal("4"), "ratio": Decimal("1.25")},
        )
        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["count"], 4)
        self.assertEqual(body["ratio"], 1.25)



class DeployIntakeRecordOnlyTests(unittest.TestCase):
    """ENC-ISS-916 / ENC-TSK-T10.

    _deploy.yml's 'Record deploy -> DPL' step POSTs retrospective telemetry to
    the deploy REQUEST intake. With the project ACTIVE that stored a `pending`
    row and woke deploy_orchestrator, which attempted a second, independent
    deployment from months-old source archives. `record_only` marks such a
    submission as a record of a deploy that already happened: no trigger on any
    path, and a terminal status so the ACTIVE-flip sweep in _handle_state_set
    cannot pick it up later either.
    """

    def setUp(self) -> None:
        self._original_sqs_queue_url = deploy_intake.SQS_QUEUE_URL
        deploy_intake.SQS_QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/123/test.fifo"

    def tearDown(self) -> None:
        deploy_intake.SQS_QUEUE_URL = self._original_sqs_queue_url

    @staticmethod
    def _body(**extra) -> dict:
        body = {
            "project_id": "enceladus",
            "change_type": "patch",
            "deployment_type": "lambda_update",
            "summary": "Gen2 Lambda deploy to prod @ abc1234 (PR #1892)",
            "changes": ["commit_sha: abc1234", "environment: prod"],
            "pr_id": 1892,
            "merged_at": "2026-11-19T09:27:43Z",
            "submitted_by": "gha-deploy-pipeline",
            "non_ui_config": {
                "service_group": "lambda",
                "target_arn": "arn:aws:lambda:us-west-2:356364570033:function:devops-tracker-mutation-api",
            },
        }
        body.update(extra)
        return body

    def _submit(self, body: dict):
        """Run _handle_submit with GitHub, DynamoDB, S3 and SQS stubbed out."""
        # ENC-TSK-U46: _validate_project built its own boto3 client and read the live projects
        # table; the project is stubbed as registered (None = no error) like the other lookups.
        with patch.object(deploy_intake, "_validate_pr_merged", return_value=(True, "")), \
             patch.object(deploy_intake, "_validate_project", return_value=None), \
             patch.object(deploy_intake, "_resolve_deploy_state", return_value=("ACTIVE", None)), \
             patch.object(deploy_intake, "_content_store", side_effect=RuntimeError("no s3 in tests")), \
             patch.object(deploy_intake, "_get_ddb") as mock_ddb, \
             patch.object(deploy_intake, "_get_sqs") as mock_sqs:
            mock_sqs.return_value.send_message.return_value = {"MessageId": "msg-1"}
            resp = deploy_intake._handle_submit(_event(method="POST"), body)
            item = mock_ddb.return_value.put_item.call_args.kwargs["Item"]
            return resp, json.loads(resp["body"]), item, mock_sqs

    def test_record_only_sends_no_trigger_and_is_not_pending(self) -> None:
        resp, body, item, mock_sqs = self._submit(self._body(record_only=True))

        self.assertEqual(resp["statusCode"], 200)
        # The whole point: the orchestrator is never woken, even though ACTIVE.
        mock_sqs.return_value.send_message.assert_not_called()
        # And the row is not left as a deferred trigger for the ACTIVE-flip sweep,
        # which filters request# rows on status == "pending".
        self.assertEqual(item["status"]["S"], deploy_intake.RECORD_ONLY_STATUS)
        self.assertNotEqual(item["status"]["S"], "pending")
        self.assertTrue(item["record_only"]["BOOL"])
        self.assertTrue(body["record_only"])
        self.assertEqual(body["status"], deploy_intake.RECORD_ONLY_STATUS)

    def test_without_record_only_an_active_project_still_triggers(self) -> None:
        """The ordinary request path is unchanged -- this must stay a regression test."""
        resp, body, item, mock_sqs = self._submit(self._body())

        self.assertEqual(resp["statusCode"], 200)
        mock_sqs.return_value.send_message.assert_called_once()
        self.assertEqual(item["status"]["S"], "pending")
        self.assertNotIn("record_only", item)
        self.assertFalse(body["record_only"])
        self.assertEqual(body["status"], "pending")

    def test_record_only_coercion_fails_closed(self) -> None:
        """Only an explicit boolean True or "true"/"1" suppresses the trigger."""
        for value in (True, "true", "TRUE", " true ", "1"):
            self.assertTrue(deploy_intake._coerce_record_only(value), value)
        # Anything else falls back to the ordinary triggering path rather than
        # silently swallowing a deployment someone meant to request.
        for value in (None, False, "false", "0", "yes", "", 1, 0, [], {}, "record_only"):
            self.assertFalse(deploy_intake._coerce_record_only(value), value)


class DeployHistoryRecordOnlyTests(unittest.TestCase):
    """ENC-TSK-T84-0B (ENC-ISS-814): record-only deploys are listed in history."""

    @staticmethod
    def _row(**kv):
        def attr(v):
            return {"L": [{"S": x} for x in v]} if isinstance(v, list) else {"S": v}
        return {k: attr(v) for k, v in kv.items()}

    def _history(self, limit=10):
        deploy = self._row(record_id="deploy#DEP-1", deploy_id="DEP-1", deployed_at="2026-12-01T00:00:00Z")
        recorded = self._row(record_id="request#REQ-2", request_id="REQ-2", status="recorded",
                             submitted_at="2026-12-02T00:00:00Z", changes=["commit_sha: abc"],
                             summary="Gen2 Lambda deploy", deployment_type="lambda_update")

        def query(**kw):
            prefix = kw["ExpressionAttributeValues"][":prefix"]["S"]
            return {"Items": [deploy] if prefix == "deploy#" else [recorded]}

        with patch.object(deploy_intake, "_get_ddb") as ddb:
            ddb.return_value.query.side_effect = query
            resp = deploy_intake._handle_get_history("enceladus", limit)
        return json.loads(resp["body"])["deployments"]

    def test_record_only_deploy_is_listed_newest_first_with_commit_sha(self):
        rows = self._history()
        self.assertEqual([r["deploy_id"] for r in rows], ["REQ-2", "DEP-1"])
        self.assertIn("commit_sha: abc", rows[0]["changes"])

    def test_limit_applies_to_the_merged_list(self):
        self.assertEqual([r["deploy_id"] for r in self._history(limit=1)], ["REQ-2"])

    def _paged_history(self, pages_with_more):
        """Every request# page is empty after the filter; `pages_with_more` of them say another page follows."""
        calls = []

        def query(**kw):
            if kw["ExpressionAttributeValues"][":prefix"]["S"] == "deploy#":
                return {"Items": []}
            calls.append(dict(kw))
            return {"Items": [], "LastEvaluatedKey": {"k": {"S": "x"}}} if len(calls) <= pages_with_more else {"Items": []}

        with patch.object(deploy_intake, "_get_ddb") as ddb:
            ddb.return_value.query.side_effect = query
            body = json.loads(deploy_intake._handle_get_history("enceladus", 10)["body"])
        return calls, body

    def test_paging_stops_at_the_cap_and_the_answer_says_so(self):
        calls, body = self._paged_history(pages_with_more=50)
        self.assertEqual(len(calls), deploy_intake.RECORDED_ONLY_MAX_PAGES)
        self.assertTrue(body["recorded_only_page_cap_hit"])

    def test_a_history_that_ends_within_the_cap_does_not_claim_it(self):
        calls, body = self._paged_history(pages_with_more=2)
        self.assertEqual(len(calls), 3)
        self.assertNotIn("recorded_only_page_cap_hit", body)

    def test_only_the_fields_of_the_history_shape_are_read(self):
        calls, _ = self._paged_history(pages_with_more=0)
        kw = calls[0]
        projected = [kw["ExpressionAttributeNames"][a.strip()] for a in kw["ProjectionExpression"].split(",")]
        self.assertEqual(projected, list(deploy_intake._RECORDED_ONLY_FIELDS))


if __name__ == "__main__":
    unittest.main()
