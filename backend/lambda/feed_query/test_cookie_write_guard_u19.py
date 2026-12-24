"""ENC-TSK-U19 / ENC-ISS-963: feed_query cookie writes refuse cross-site forged requests."""
import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
_SPEC = importlib.util.spec_from_file_location("feed_query_u19", os.path.join(HERE, "lambda_function.py"))
lf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(lf)

APP = "https://app.example"
OTHER = "https://other.example"
ROUTES = (
          ("POST", "/api/v1/feed/refresh", "_handle_feed_refresh"),
          ("POST", "/api/v1/feed/plan-scope", "_handle_plan_scope_post"),
          ("POST", "/api/v1/feed/subscriptions", "_create_subscription"),
          ("DELETE", "/api/v1/feed/subscriptions/s1", "_cancel_subscription"),
)
GET = ("GET", "_handle_corpus")
GET_PATH = "/api/v1/feed/corpus"
OK = {"statusCode": 200, "body": "{}"}
COOKIE = "enceladus_id_token=secret"
JSON = "application/json"


def _reason(resp):
    body = json.loads(resp["body"])
    details = (body.get("error_envelope") or {}).get("details") or {}
    return body.get("reason") or details.get("reason")


class FeedQueryGuard(unittest.TestCase):
    def setUp(self):
        self.handlers = {h: mock.MagicMock(return_value=OK) for _, _, h in ROUTES}
        self.handlers[GET[1]] = mock.MagicMock(return_value=OK)
        self.handlers["_create_subscription"].return_value = {"id": "s1"}
        self.handlers["_cancel_subscription"].return_value = {"id": "s1"}
        self.data = mock.MagicMock()
        patches = [mock.patch.object(lf, h, handler) for h, handler in self.handlers.items()]
        patches += [
            mock.patch.object(lf, "_verify_token", side_effect=lambda _t: {"sub": "u"}),
            mock.patch.dict(os.environ, {"COORDINATION_INTERNAL_API_KEY": "internal"}),
            mock.patch.object(lf, "_subscription_public", return_value={}),
            mock.patch.object(lf, "_get_ddb", self.data._get_ddb),
            mock.patch.dict(os.environ, {"APP_BASE_URL": APP + "/", "HUB_SHELL_ORIGINS": OTHER}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def call(self, method, path, headers, body="{}"):
        event = {"requestContext": {"http": {"method": method, "path": path}}, "rawPath": path, "headers": headers}
        if body is not None:
            event["body"] = body
        return lf.lambda_handler(event, None)

    def assert_passes(self, headers, body="{}"):
        for method, path, h in ROUTES:
            resp = self.call(method, path, headers, body)
            self.assertIn(resp["statusCode"], (200, 201), (method, path, headers, resp["body"]))
            self.handlers[h].assert_called()
            self.handlers[h].reset_mock()

    def test_forged_cookie_writes_are_refused_before_any_work(self):
        cases = (
            ({"content-type": "text/plain"}, 415, "content_type_required"),
            ({"content-type": "application/x-www-form-urlencoded"}, 415, "content_type_required"),
            ({}, 415, "content_type_required"),
            ({"content-type": JSON, "origin": "https://evil.example"}, 403, "origin_not_allowed"),
            ({"content-type": JSON, "origin": "null"}, 403, "origin_not_allowed"),
            ({"content-type": JSON, "sec-fetch-site": "cross-site"}, 403, "origin_not_allowed"),
        )
        for headers, status, reason in cases:
            for method, path, h in ROUTES:
                resp = self.call(method, path, dict(headers, cookie=COOKIE))
                self.assertEqual((status, reason), (resp["statusCode"], _reason(resp)), (method, path, headers))
                self.handlers[h].assert_not_called()
        self.assertEqual([], self.data.mock_calls)

    def test_legitimate_cookie_writes_pass(self):
        for headers in ({"content-type": JSON, "origin": APP},
                        {"content-type": JSON + "; charset=utf-8", "origin": OTHER},
                        {"content-type": JSON},
                        {"content-type": JSON, "origin": "https://unlisted.example", "sec-fetch-site": "same-origin"}):
            self.assert_passes(dict(headers, cookie=COOKIE))

    def test_x_requested_with_without_a_body_passes(self):
        self.assert_passes({"x-requested-with": "XMLHttpRequest", "origin": APP, "cookie": COOKIE}, body=None)

    def test_internal_key_is_exempt(self):
        self.assert_passes({"content-type": "text/plain", "origin": "null",
                            "x-coordination-internal-key": "internal", "cookie": COOKIE})

    def test_get_is_untouched(self):
        resp = self.call(GET[0], GET_PATH, {"cookie": COOKIE, "origin": "null"}, body=None)
        self.assertEqual(200, resp["statusCode"], resp["body"])
        self.handlers[GET[1]].assert_called()


if __name__ == "__main__":
    unittest.main()
