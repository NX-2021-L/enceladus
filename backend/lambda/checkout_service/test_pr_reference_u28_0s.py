"""ENC-TSK-U28-0S: merged-main reads the pull request number in every form callers write it; a wrong form is a 400.

Before: int(pr_id) on "owner/repo/123" raised ValueError and the caller got a 500 that did not say what was wrong.
No AWS, no GitHub, no network.

Run: python3 -m pytest test_pr_reference_u28_0s.py -q
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import unittest
from decimal import Decimal
from unittest.mock import Mock, patch

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))

_SPEC = importlib.util.spec_from_file_location(
    "checkout_service_u28_0s", os.path.join(os.path.dirname(__file__), "lambda_function.py")
)
checkout_service = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = checkout_service
_SPEC.loader.exec_module(checkout_service)
checkout_service._scope_ddb = Mock(**{"get_item.return_value": {}, "scan.return_value": {}})
checkout_service._resolve_github_repo = lambda project_id: ("NX-2021-L", "enceladus")

HOLDER = "test-session"
REPO = "NX-2021-L/enceladus"
READABLE = [
    (7, None), (Decimal("7"), None), (7.0, None), ("7", None), (" 7 ", None), ("#7", None),
    (f"{REPO}/7", REPO), (f"{REPO}#7", REPO), (f"{REPO}/pull/7", REPO), (f"https://github.com/{REPO}/pull/7", REPO),
    (f"https://github.com/{REPO}/pull/7/", REPO),
]
UNREADABLE = [
    True, 0, -7, 7.5, "", "0", "#", "seven", "7a", "7 8", "enceladus/7", REPO, f"{REPO}/", f"{REPO}/pull/", f"{REPO}/7/files",
    f"https://example.com/{REPO}/pull/7", f"x https://github.com/{REPO}/pull/7", "../../repos/7", "7\n8", {"number": 7}, [7],
]


class ParseTests(unittest.TestCase):
    def test_every_readable_form_gives_the_number_and_the_repository_it_names(self):
        for value, named in READABLE:
            with self.subTest(value=value):
                number, repo = checkout_service._parse_pr_reference(value)
                self.assertEqual((number, repo), (7, named))
                self.assertIs(type(number), int)

    def test_anything_else_holds_no_number(self):
        for value in UNREADABLE:
            with self.subTest(value=value):
                self.assertEqual(checkout_service._parse_pr_reference(value), (None, None))


@pytest.fixture
def offline_aws(monkeypatch):
    """Every boto3 call is answered in process with an empty object (v4/main has this in backend/lambda/_live_guard.py)."""
    from botocore.awsrequest import AWSResponse
    from botocore.httpsession import URLLib3Session

    class _Raw(io.BytesIO):
        def stream(self, *a, **k):
            data = self.read()
            if data:
                yield data

    monkeypatch.setattr(URLLib3Session, "send", lambda self, request: AWSResponse(
        request.url, 200, {"Content-Type": "application/x-amz-json-1.0"}, _Raw(b"{}")))


@pytest.mark.usefixtures("offline_aws")
class MergedMainTests(unittest.TestCase):
    def setUp(self):
        for p in (
            patch.object(checkout_service, "_get_components_lifecycle",
                         return_value={"comp-x": {"lifecycle_status": "active"}}),
            patch.object(checkout_service, "_get_component_required_transition_types", return_value=set()),
            patch.object(checkout_service, "_get_required_transition_type", return_value=None),
            patch.object(checkout_service, "_validate_subtask_gate", return_value=None),
        ):
            p.start()
            self.addCleanup(p.stop)

    def advance(self, pr_id, *, in_body=False, **evidence):
        task = {"status": "pr", "transition_type": "github_pr_deploy", "active_agent_session": True,
                "active_agent_session_id": HOLDER, "components": ["comp-x"], "commit_sha": "a" * 40}
        body = {"target_status": "merged-main", "provider": HOLDER,
                "transition_evidence": {"merged_at": "2026-12-31T00:00:00Z", **evidence}}
        (body if in_body else body["transition_evidence"])["pr_id"] = pr_id
        with patch.object(checkout_service, "_get_task",
                          side_effect=[(200, task), (200, {**task, "status": "merged-main"})]), \
             patch.object(checkout_service, "_set_task_field", return_value=(200, {"success": True})) as set_field, \
             patch.object(checkout_service, "_log_task", return_value=(200, {"success": True})) as log_task, \
             patch.object(checkout_service, "_validate_pr_merged", return_value=(True, "")) as merged, \
             patch.object(checkout_service, "_merge_commit_refusal", return_value=None) as rule, \
             patch.object(checkout_service, "_github_request", side_effect=AssertionError("GitHub was read")):
            resp = checkout_service._handle_advance("enceladus", "ENC-TSK-NF", body)
        self.merged, self.rule = merged, rule
        self.written = set_field.called or log_task.called
        self.set_field = set_field
        return resp, json.loads(resp["body"])

    def test_every_readable_form_is_judged_and_recorded_by_its_number(self):
        for value, _named in READABLE:
            for in_body in (False, True):
                with self.subTest(value=value, in_body=in_body):
                    resp, _ = self.advance(value, in_body=in_body)
                    self.assertEqual(resp["statusCode"], 200, resp["body"])
                    self.assertEqual(self.merged.call_args.args[:3], ("NX-2021-L", "enceladus", 7))
                    self.assertEqual(self.rule.call_args.args[-1], 7)
                    self.assertNotIn(f"{REPO}/7", repr(self.set_field.call_args_list))

    def test_a_form_without_a_number_is_a_400_that_names_the_accepted_forms_and_reads_nothing(self):
        for value in [v for v in UNREADABLE if v]:
            with self.subTest(value=value):
                resp, out = self.advance(value)
                self.assertEqual(resp["statusCode"], 400, resp["body"])
                self.assertIn("holds no pull request number", out["error"])
                self.assertIn("owner/repo#123", out["error"])
                self.assertFalse(self.merged.called or self.written)

    def test_a_long_value_is_cut_in_the_answer(self):
        _, out = self.advance("x" * 5000)
        self.assertLess(len(out["error"]), 500)

    def test_another_repository_is_a_400_before_github_is_read(self):
        resp, out = self.advance("NX-2021-L/travel/7")
        self.assertEqual(resp["statusCode"], 400)
        self.assertIn("NX-2021-L/travel", out["error"])
        self.assertIn(REPO, out["error"])
        self.assertFalse(self.merged.called or self.written)

    def test_the_repository_of_the_evidence_is_the_one_compared_and_case_does_not_matter(self):
        resp, _ = self.advance("nx-2021-l/Travel#7", owner="NX-2021-L", repo="travel")
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.merged.call_args.args[:3], ("NX-2021-L", "travel", 7))


if __name__ == "__main__":
    unittest.main()
