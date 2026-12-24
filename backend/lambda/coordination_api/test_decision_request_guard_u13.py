"""ENC-TSK-U13 / ENC-ISS-961: the decide routes refuse cross-site forged requests."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared_layer", "python"))

from test_escalation_decide_hardening_e4 import CLAIMS  # noqa: E402
from test_escalation_decision_j70 import (  # noqa: E402
    _escalation_item, _fake_ddb, _target_item, coordination_lambda as lf,
)

OWN = "https://plane.example"
SHELL = "https://shell.example"


class TestDecisionRequestGuard(unittest.TestCase):
    def setUp(self):
        self.ddb = _fake_ddb(escalation=_escalation_item(), target=_target_item())
        self.invoke = mock.MagicMock(return_value={"success": True, "status": "applied", "_status_code": 200})
        for patch in (
            mock.patch.dict(sys.modules, {lf.__name__: lf}),
            mock.patch.object(lf, "_get_ddb", return_value=self.ddb),
            mock.patch.object(lf, "_invoke_tracker_mutation_api", self.invoke),
            mock.patch.object(lf, "_load_escalation_approver_allowlist", return_value={"io@jreese.net"}),
            mock.patch.object(lf, "_authenticate", return_value=(CLAIMS, None)),
            mock.patch.object(lf, "CORS_ORIGIN", OWN),
            mock.patch.dict(os.environ, {"HUB_SHELL_ORIGINS": SHELL}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def post(self, verdict, headers, body="{}"):
        path = f"/api/v1/coordination/escalations/enceladus/ENC-ESC-001/{verdict}"
        resp = lf.lambda_handler({"requestContext": {"http": {"method": "POST", "path": path}},
                                  "rawPath": path, "headers": headers, "body": body}, None)
        return resp["statusCode"], json.loads(resp["body"])

    def assert_refused(self, headers, status, reason, body="{}"):
        for verdict in ("approve", "deny"):
            with self.assertLogs(level="WARNING") as logs:
                code, out = self.post(verdict, dict(headers, cookie="enceladus_id_token=secret"), body)
            self.assertEqual((status, reason), (code, out["reason"]), (verdict, headers))
            self.assertNotIn("secret", "\n".join(logs.output))
        self.ddb.get_item.assert_not_called()
        self.ddb.update_item.assert_not_called()
        self.invoke.assert_not_called()

    def assert_decides(self, headers, verdict="approve"):
        code, out = self.post(verdict, headers)
        self.assertEqual(200, code, (headers, out))
        self.ddb.update_item.assert_called()

    def test_form_content_types_are_refused(self):
        for content_type in ("text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded",
                             "multipart/form-data; boundary=x", "application/json, text/plain", ""):
            self.assert_refused({"content-type": content_type}, 415, "content_type_required",
                                body='{"a":"="}')

    def test_no_content_type_is_refused_even_with_an_empty_body(self):
        self.assert_refused({}, 415, "content_type_required", body="")

    def test_foreign_and_null_origins_are_refused(self):
        for origin in ("https://evil.example", "null", "", OWN + ".evil.example",
                       OWN.replace("https", "http")):
            self.assert_refused({"content-type": "application/json", "origin": origin},
                                403, "origin_not_allowed")

    def test_cross_site_without_an_allowed_origin_is_refused(self):
        self.assert_refused({"content-type": "application/json", "sec-fetch-site": "cross-site"},
                            403, "origin_not_allowed")

    def test_own_origin_proceeds(self):
        self.assert_decides({"content-type": "application/json", "origin": OWN,
                             "sec-fetch-site": "same-origin"})

    def test_hub_shell_origin_proceeds_cross_site(self):
        self.assert_decides({"Content-Type": "application/json", "Origin": SHELL,
                             "Sec-Fetch-Site": "cross-site"}, "deny")

    def test_no_origin_proceeds(self):
        self.assert_decides({"content-type": "application/json"})

    def test_charset_parameter_and_case_proceed(self):
        self.assert_decides({"CONTENT-TYPE": "Application/JSON; charset=utf-8"})


    def test_app_base_url_origin_is_allowed_when_cors_origin_differs(self):
        # A stack can carry an older CORS_ORIGIN; the app's own address must still decide.
        with mock.patch.dict(os.environ, {"APP_BASE_URL": "https://app.example/"}):
            self.assertIn("https://app.example", lf._decision_origins())
            self.assertIsNone(lf._decision_request_guard(
                {"headers": {"Content-Type": "application/json", "Origin": "https://app.example"}}))
            refused = lf._decision_request_guard(
                {"headers": {"Content-Type": "application/json", "Origin": "https://app.example.evil.test"}})
            self.assertEqual(refused["statusCode"], 403)

if __name__ == "__main__":
    unittest.main()
