"""ENC-TSK-U15 / ENC-ISS-963: cookie-authenticated writes refuse cross-site forged requests."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared_layer", "python"))

import cookie_write_guard as guard  # noqa: E402
from test_escalation_decision_j70 import coordination_lambda as lf  # noqa: E402
import pytest

OWN = "https://plane.example"
APP = "https://app.example"
COOKIE = "enceladus_id_token=secret"
ROUTES = {
    "/api/v1/coordination/mcp": "_handle_mcp_http",
    "/api/v1/coordination/components/comp-x/approve": "_handle_components_approve",
    "/api/v1/coordination/components/comp-x/revert": "_handle_components_revert",
    "/api/v1/coordination/delivery-leases/revoke": "_handle_delivery_lease_revoke",
}
OK = {"statusCode": 200, "body": "{}"}


class TestRule(unittest.TestCase):
    def check(self, headers, method="POST", cookie=True):
        out = guard.check(method, headers, {OWN}, cookie)
        return out and out[:2]

    def test_shape_and_origin(self):
        json_type = {"Content-Type": "Application/JSON; charset=utf-8"}
        self.assertIsNone(self.check(json_type))
        self.assertIsNone(self.check({"X-Requested-With": "x"}))
        self.assertEqual((415, "content_type_required"), self.check({"x-requested-with": " "}))
        self.assertEqual((415, "content_type_required"), self.check({}))
        self.assertIsNone(self.check(dict(json_type, **{"sec-fetch-site": "same-origin", "origin": APP})))
        for headers in ({"origin": "null"}, {"origin": ""}, {"origin": APP}, {"sec-fetch-site": "cross-site"},
                        {"sec-fetch-site": "same-site", "origin": APP}):
            self.assertEqual((403, "origin_not_allowed"), self.check(dict(json_type, **headers)), headers)
        self.assertIsNone(self.check(dict(json_type, origin=OWN, **{"sec-fetch-site": "cross-site"})))

    def test_reads_and_other_credentials_are_untouched(self):
        for method in ("GET", "HEAD", "OPTIONS", "get"):
            self.assertIsNone(self.check({"origin": "null"}, method=method))
        self.assertIsNone(self.check({"origin": "null", "content-type": "text/plain"}, cookie=False))

    def test_allowed_origins(self):
        self.assertEqual({APP, OWN},
                         guard.allowed_origins(APP + "/enceladus/", f"{OWN}, http://no.example", None, ""))
        self.assertEqual(set(), guard.allowed_origins(None, "", "http://plain.example"))


@pytest.mark.usefixtures("offline_urlopen", "offline_aws")  # ENC-TSK-U46: stand-in, no live system
class TestRoutes(unittest.TestCase):
    def setUp(self):
        self.handlers = {path: mock.MagicMock(return_value=OK) for path in ROUTES}
        patches = [mock.patch.object(lf, name, self.handlers[path]) for path, name in ROUTES.items()]
        patches += [
            mock.patch.object(lf, "_verify_token", side_effect=lambda _t: {"sub": "u", "email": "io@example"}),
            mock.patch.object(lf, "COORDINATION_INTERNAL_API_KEYS", ("internal",)),
            mock.patch.object(lf, "CORS_ORIGIN", OWN),
            mock.patch.dict(os.environ, {"APP_BASE_URL": APP + "/", "HUB_SHELL_ORIGINS": ""}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def call(self, path, headers, method="POST", body='{"a":"="}'):
        resp = lf.lambda_handler({"requestContext": {"http": {"method": method, "path": path}},
                                  "rawPath": path, "headers": headers, "body": body}, None)
        return resp["statusCode"], json.loads(resp["body"])

    def assert_refused(self, headers, status, reason):
        for path in ROUTES:
            with self.assertLogs(level="WARNING") as logs:
                code, out = self.call(path, dict(headers, cookie=COOKIE))
            self.assertEqual((status, reason), (code, out["reason"]), (path, headers))
            self.assertNotIn("secret", "\n".join(logs.output))
            self.handlers[path].assert_not_called()

    def assert_passes(self, headers, method="POST"):
        for path in ROUTES:
            if method != "POST" and path != "/api/v1/coordination/mcp":
                continue
            code, _ = self.call(path, headers, method=method)
            self.assertEqual(200, code, (path, headers))
            self.handlers[path].assert_called()
            self.handlers[path].reset_mock()

    def test_form_content_types_are_refused(self):
        for content_type in ("text/plain;charset=UTF-8", "application/x-www-form-urlencoded",
                             "multipart/form-data; boundary=x"):
            self.assert_refused({"content-type": content_type}, 415, "content_type_required")
        self.assert_refused({"authorization": "Basic x", "content-type": "text/plain"}, 415, "content_type_required")
        self.assert_refused({"x-coordination-internal-key": "wrong", "content-type": "text/plain"},
                            415, "content_type_required")

    def test_foreign_null_and_cross_site_are_refused(self):
        for headers in ({"origin": "https://evil.example"}, {"origin": "null"}, {"sec-fetch-site": "cross-site"}):
            self.assert_refused(dict(headers, **{"content-type": "application/json"}), 403, "origin_not_allowed")

    def test_legitimate_cookie_callers_pass(self):
        for headers in ({"content-type": "application/json", "origin": APP},
                        {"content-type": "application/json", "origin": OWN},
                        {"content-type": "application/json"},
                        # a same-origin page needs no configured entry (a browser sets this header itself)
                        {"content-type": "application/json", "origin": "https://unlisted.example",
                         "sec-fetch-site": "same-origin"},
                        {"x-requested-with": "XMLHttpRequest", "origin": APP}):
            self.assert_passes(dict(headers, cookie=COOKIE))

    def test_other_credentials_are_exempt(self):
        forged = {"content-type": "text/plain", "origin": "https://evil.example"}
        self.assert_passes(dict(forged, authorization="Bearer t", cookie=COOKIE))
        self.assert_passes(dict(forged, **{"x-coordination-internal-key": "internal"}))
        with mock.patch.object(lf, "_authenticate_hub_exchange",
                               return_value=({"auth_mode": "hub_exchange"}, None)), \
                mock.patch.object(lf, "_hub_exchange") as hub:
            hub.extract_hub_token.return_value = "t"
            hub.cors_origin.return_value = None
            hub.shell_origins.return_value = set()
            self.assert_passes(dict(forged, authorization="HubExchange t"))

    def test_get_is_untouched(self):
        self.assert_passes({"cookie": COOKIE, "origin": "https://evil.example"}, method="GET")


if __name__ == "__main__":
    unittest.main()
