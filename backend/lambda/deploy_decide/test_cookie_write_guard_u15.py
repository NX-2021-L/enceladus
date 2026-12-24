"""ENC-TSK-U15 / ENC-ISS-963: POST /deploy/decide refuses cross-site forged requests."""
import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
_SPEC = importlib.util.spec_from_file_location("deploy_decide_u15", os.path.join(HERE, "lambda_function.py"))
lf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(lf)

APP = "https://app.example"
LEGACY = "https://legacy.example"
BODY = json.dumps({"action": "approve", "pr_number": 7})


class DecideGuard(unittest.TestCase):
    def setUp(self):
        self.decision = mock.MagicMock(return_value={"status": "pending_approval"})
        self.approve = mock.MagicMock(return_value={"statusCode": 200, "body": "{}"})
        for patch in (
            mock.patch.object(lf, "_validate_cognito_token", return_value={"sub": "u"}),
            mock.patch.object(lf, "_get_decision", self.decision),
            mock.patch.object(lf, "_handle_approve", self.approve),
            mock.patch.object(lf, "CORS_ORIGIN", LEGACY),
            mock.patch.dict(os.environ, {"APP_BASE_URL": APP + "/"}, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def post(self, headers):
        resp = lf.lambda_handler({"requestContext": {"http": {"method": "POST"}},
                                  "rawPath": "/api/v1/deploy/decide", "headers": headers, "body": BODY}, None)
        return resp["statusCode"], json.loads(resp["body"])

    def test_forged_requests_are_refused_before_any_read(self):
        cases = (
            ({"content-type": "text/plain"}, 415, "content_type_required"),
            ({"content-type": "application/x-www-form-urlencoded"}, 415, "content_type_required"),
            ({"content-type": "text/plain", "authorization": "Bearer t"}, 415, "content_type_required"),
            ({"content-type": "application/json", "origin": "https://evil.example"}, 403, "origin_not_allowed"),
            ({"content-type": "application/json", "origin": "null"}, 403, "origin_not_allowed"),
            ({"content-type": "application/json", "sec-fetch-site": "cross-site"}, 403, "origin_not_allowed"),
        )
        for headers, status, reason in cases:
            code, out = self.post(headers)
            self.assertEqual((status, reason), (code, out["reason"]), headers)
        self.decision.assert_not_called()
        self.approve.assert_not_called()

    def test_legitimate_requests_pass(self):
        for headers in ({"content-type": "application/json", "origin": APP},
                        {"content-type": "application/json", "origin": LEGACY},
                        {"content-type": "application/json"},
                        {"content-type": "application/json", "origin": "https://unlisted.example",
                         "sec-fetch-site": "same-origin"},
                        {"x-requested-with": "io-kit", "origin": APP}):
            self.approve.reset_mock()
            self.assertEqual(200, self.post(headers)[0], headers)
            self.approve.assert_called_once()


if __name__ == "__main__":
    unittest.main()
