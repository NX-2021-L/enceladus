"""ENC-TSK-U10 (ENC-PLN-115): native iPhone registration (0A) and escalation push (0B)."""
import json
import os
import sys
import unittest
from unittest import mock

from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_notifications_v2_q83 import Base as _NotifyBase, lf  # noqa: E402
import native_push  # noqa: E402
import notify_v2  # noqa: E402

APP_SANDBOX = "arn:aws:sns:xx-test-1:000000000000:app/APNS_SANDBOX/test-app"
APP_PROD = "arn:aws:sns:xx-test-1:000000000000:app/APNS/test-app"
TOKEN = "ab" * 32


def _err(code, message="boom"):
    return ClientError({"Error": {"Code": code, "Message": message}}, "Op")


class _Sns:
    def __init__(self):
        self.created, self.attrs, self.deleted, self.published = [], [], [], []
        self.create_error = None
        self.publish_error = None

    def create_platform_endpoint(self, PlatformApplicationArn, Token):
        if self.create_error:
            raise self.create_error
        self.created.append((PlatformApplicationArn, Token))
        return {"EndpointArn": PlatformApplicationArn.replace(":app/", ":endpoint/") + "/" + Token[:8]}

    def set_endpoint_attributes(self, EndpointArn, Attributes):
        self.attrs.append((EndpointArn, Attributes))

    def delete_endpoint(self, EndpointArn):
        self.deleted.append(EndpointArn)

    def publish(self, **kwargs):
        if self.publish_error:
            raise self.publish_error
        self.published.append(kwargs)
        return {"MessageId": "m-1"}


class NativeBase(_NotifyBase):
    def setUp(self):
        super().setUp()
        self.sns = _Sns()
        for patch in (
            mock.patch.object(lf, "_get_sns", return_value=self.sns),
            mock.patch.dict(os.environ, {
                "NOTIFY_SPACE_ID": "space-test",
                "NOTIFY_APNS_PLATFORM_APP_ARN_SANDBOX": APP_SANDBOX,
                "NOTIFY_APNS_PLATFORM_APP_ARN_PRODUCTION": APP_PROD}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def native_body(self, **over):
        body = {"platform": "ios_native", "token": TOKEN, "environment": "development",
                "device_name": "Test phone"}
        body.update(over)
        return body

    def register(self, **over):
        code, out = self.call("POST", "subscribe", self.native_body(**over))
        self.assertEqual(200, code, out)
        return out["device_id"]

    def rows(self):
        return [i for i in self.table.items.values() if i.get("platform", {}).get("S") == "ios_native"]


class TestRegistration(NativeBase):
    def test_stores_endpoint_with_every_type_off(self):
        device_id = self.register()
        (row,) = self.rows()
        self.assertEqual(device_id, row["sk"]["S"])
        self.assertEqual("development", row["environment"]["S"])
        self.assertEqual("Test phone", row["label"]["S"])
        self.assertIn(":endpoint/APNS_SANDBOX/", row["endpoint"]["S"])
        self.assertTrue(row["created_at"]["S"])
        self.assertEqual({}, json.loads(row["prefs"]["S"])["types"])
        self.assertNotIn(TOKEN, json.dumps(row))
        self.assertEqual([(APP_SANDBOX, TOKEN)], self.sns.created)
        self.assertEqual("true", self.sns.attrs[0][1]["Enabled"])

    def test_production_uses_the_production_application(self):
        self.register(environment="production")
        self.assertEqual(APP_PROD, self.sns.created[0][0])

    def test_register_twice_keeps_one_row_and_prefs(self):
        device_id = self.register()
        prefs = {"types": {"escalation": {"enabled": True, "min_risk": "low"}}, "detail": "detailed"}
        code, _ = self.call("PUT", f"devices/{device_id}/preferences", prefs)
        self.assertEqual(200, code)
        self.assertEqual(device_id, self.register(token=TOKEN.upper(), device_name="Renamed"))
        (row,) = self.rows()
        self.assertEqual(prefs, json.loads(row["prefs"]["S"]))

    def test_existing_endpoint_with_other_attributes_is_re_enabled(self):
        arn = "arn:aws:sns:xx-test-1:000000000000:endpoint/APNS_SANDBOX/test-app/old"
        self.sns.create_error = _err("InvalidParameter", "Invalid parameter: Token Reason: Endpoint "
                                     f"{arn} already exists with the same Token, but different attributes.")
        self.register()
        self.assertEqual(arn, self.rows()[0]["endpoint"]["S"])
        self.assertEqual((arn, {"Enabled": "true", "Token": TOKEN}), self.sns.attrs[0])

    def test_validation(self):
        for bad in ({"token": "zz" * 32}, {"token": "ab"}, {"token": "a" * 201}, {"token": None},
                    {"environment": "sandbox"}, {"environment": ["development"]},
                    {"device_name": " "}, {"device_name": "x" * 65}):
            code, out = self.call("POST", "subscribe", self.native_body(**bad))
            self.assertEqual(400, code, (bad, out))
        self.assertEqual([], self.sns.created)
        self.assertEqual([], self.rows())

    def test_unconfigured_plane_is_503(self):
        with mock.patch.dict(os.environ, {"NOTIFY_APNS_PLATFORM_APP_ARN_SANDBOX": ""}):
            code, out = self.call("POST", "subscribe", self.native_body())
        self.assertEqual(503, code)
        self.assertEqual("native push not configured", out["error"])
        self.assertEqual([], self.rows())

    def test_sns_failure_stores_nothing(self):
        self.sns.create_error = _err("AuthorizationError", f"token {TOKEN}")
        with self.assertLogs(level="ERROR") as logs:
            code, _ = self.call("POST", "subscribe", self.native_body())
        self.assertEqual(500, code)
        self.assertEqual([], self.rows())
        self.assertNotIn(TOKEN, "\n".join(logs.output))

    def test_list_and_delete(self):
        device_id = self.register()
        arn = self.rows()[0]["endpoint"]["S"]
        code, out = self.call("GET", "devices")
        self.assertEqual(200, code)
        self.assertEqual(["ios_native"], [dev["platform"] for dev in out["devices"]])
        self.assertNotIn("arn:", json.dumps(out))
        code, _ = self.call("DELETE", f"devices/{device_id}")
        self.assertEqual(204, code)
        self.assertEqual([arn], self.sns.deleted)
        self.assertEqual([], self.rows())

    def test_web_only_fanouts_skip_native_devices(self):
        device_id = self.register()
        self.call("PUT", f"devices/{device_id}/preferences",
                  {"types": {"ping": {"enabled": True, "min_risk": "low"}}, "detail": "detailed"})
        self.assertEqual(0, notify_v2.count_enabled_devices(lf, "ping"))
        self.assertEqual(0, notify_v2.notify_fanout(lf, "ping", lambda level: {}, "t"))
        self.assertEqual([], self.sns.published)


if __name__ == "__main__":
    unittest.main()
