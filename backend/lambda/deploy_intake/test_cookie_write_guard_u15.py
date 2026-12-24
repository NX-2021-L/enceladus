"""ENC-TSK-U15 / ENC-ISS-963: deploy_intake cookie writes refuse cross-site forged requests."""
import importlib.util
import json
import os
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location("deploy_intake_u15", os.path.join(HERE, "lambda_function.py"))
lf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(lf)

APP = "https://app.example"
LEGACY = "https://legacy.example"
ROUTES = (("POST", "/api/v1/deploy/submit", "_handle_submit"),
          ("POST", "/api/v1/deploy/trigger/enceladus", "_handle_trigger"),
          ("PATCH", "/api/v1/deploy/state/enceladus", "_handle_set_state"))
OK = {"statusCode": 200, "body": "{}"}
COOKIE = "enceladus_id_token=secret"


class IntakeGuard(unittest.TestCase):
    def setUp(self):
        self.handlers = {name: mock.MagicMock(return_value=OK) for _, _, name in ROUTES}
        self.handlers["_handle_get_state"] = mock.MagicMock(return_value=OK)
        patches = [mock.patch.object(lf, name, handler) for name, handler in self.handlers.items()]
        patches += [mock.patch.object(lf, "_verify_token", side_effect=lambda _t: {"sub": "u"}),
                    mock.patch.object(lf, "COORDINATION_INTERNAL_API_KEYS", ("internal",)),
                    mock.patch.object(lf, "_internal_key_has_scopes", return_value=True),
                    mock.patch.dict(os.environ, {"APP_BASE_URL": APP + "/", "CORS_ORIGIN": LEGACY}, clear=True)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def call(self, method, path, headers):
        return lf.lambda_handler({"requestContext": {"http": {"method": method}}, "rawPath": path,
                                  "headers": headers, "body": "{}"}, None)

    def assert_passes(self, headers):
        for method, path, name in ROUTES:
            self.assertEqual(200, self.call(method, path, headers)["statusCode"], (path, headers))
            self.handlers[name].assert_called()
            self.handlers[name].reset_mock()

    def test_forged_requests_are_refused(self):
        cases = (
            ({"content-type": "text/plain"}, 415, "content_type_required"),
            ({"content-type": "application/x-www-form-urlencoded"}, 415, "content_type_required"),
            ({"content-type": "application/json", "origin": "https://evil.example"}, 403, "origin_not_allowed"),
            ({"content-type": "application/json", "origin": "null"}, 403, "origin_not_allowed"),
            ({"content-type": "application/json", "sec-fetch-site": "cross-site"}, 403, "origin_not_allowed"),
        )
        for headers, status, reason in cases:
            for method, path, name in ROUTES:
                resp = self.call(method, path, dict(headers, cookie=COOKIE))
                self.assertEqual((status, reason), (resp["statusCode"], json.loads(resp["body"])["reason"]),
                                 (path, headers))
                self.handlers[name].assert_not_called()

    def test_legitimate_cookie_requests_pass(self):
        for headers in ({"content-type": "application/json", "origin": APP},
                        {"content-type": "application/json", "origin": LEGACY},
                        {"content-type": "application/json"},
                        {"content-type": "application/json", "origin": "https://unlisted.example",
                         "sec-fetch-site": "same-origin"},
                        {"x-requested-with": "XMLHttpRequest", "origin": APP}):
            self.assert_passes(dict(headers, cookie=COOKIE))

    def test_internal_key_is_exempt(self):
        self.assert_passes({"content-type": "text/plain", "origin": "null",
                            "x-coordination-internal-key": "internal"})

    def test_get_is_untouched(self):
        resp = self.call("GET", "/api/v1/deploy/state/enceladus", {"cookie": COOKIE, "origin": "null"})
        self.assertEqual(200, resp["statusCode"])


if __name__ == "__main__":
    unittest.main()
