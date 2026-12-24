"""ENC-TSK-U10 (ENC-PLN-115): native iPhone registration (0A) and escalation push (0B)."""
import json
import os
import sys
import unittest
from unittest import mock

from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_notifications_v2_q83 import APPROVER, Base as _NotifyBase, lf  # noqa: E402
from test_escalation_decision_j70 import _escalation_item, _target_item  # noqa: E402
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

    def test_missing_platform_application_is_503(self):
        for code, message in (("NotFound", "PlatformApplication does not exist"),
                              ("InvalidParameter", "Invalid parameter: PlatformApplicationArn")):
            self.sns.create_error = _err(code, message)
            status, out = self.call("POST", "subscribe", self.native_body())
            self.assertEqual((503, "native push not configured"), (status, out["error"]), code)
        self.assertEqual([], self.rows())

    def test_rejected_token_is_400(self):
        self.sns.create_error = _err("InvalidParameter", "Invalid parameter: Token Reason: not valid")
        code, out = self.call("POST", "subscribe", self.native_body())
        self.assertEqual((400, "invalid device token"), (code, out["error"]))
        self.assertEqual([], self.rows())

    def test_shared_endpoint_is_deleted_with_the_last_row_only(self):
        second = "second@example.test"
        with mock.patch.object(lf, "_load_escalation_approver_allowlist", return_value={APPROVER, second}):
            device_id = self.register()
            code, _ = self.call("POST", "subscribe", self.native_body(), email=second)
            self.assertEqual(200, code)
            self.assertEqual(204, self.call("DELETE", f"devices/{device_id}")[0])
            self.assertEqual([], self.sns.deleted)
            self.assertEqual(1, len(self.rows()))
            self.assertEqual(204, self.call("DELETE", f"devices/{device_id}", email=second)[0])
            self.assertEqual(1, len(self.sns.deleted))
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


class TestEscalationFanout(NativeBase):
    ENABLED = {"types": {"escalation": {"enabled": True, "min_risk": "low"}}, "detail": "detailed"}

    def setUp(self):
        super().setUp()
        self.item = _escalation_item()
        self.target = _target_item()
        self.web_bytes = []
        for patch in (
            mock.patch.object(lf, "_read_escalation_item", side_effect=lambda p, e: dict(self.item)),
            mock.patch.object(notify_v2, "_notify_pending_count", return_value=2),
            mock.patch.object(lf, "_read_escalation_target", side_effect=lambda p, t: self.target),
            mock.patch.object(lf._webpush, "encrypt_aes128gcm",
                              side_effect=lambda data, *a: self.web_bytes.append(data) or b"x"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def enable(self, device_id, prefs=None):
        code, out = self.call("PUT", f"devices/{device_id}/preferences", prefs or self.ENABLED)
        self.assertEqual(200, code, out)

    def push(self):
        return notify_v2._handle_escalation_push_sns({"Records": [{"Sns": {"MessageAttributes": {
            "escalation_event": {"Value": "requested"}, "escalation_id": {"Value": "ENC-ESC-001"},
            "project_id": {"Value": "enceladus"}}}}]})["sent"]

    def native_device(self, prefs=None, **over):
        device_id = self.register(**over)
        self.enable(device_id, prefs)
        return device_id

    def test_payload_shape(self):
        etag = lf._gate_etag_norm(lf._escalation_etag(dict(self.item)))
        self.native_device()
        self.assertEqual(1, self.push())
        (sent,) = self.sns.published
        self.assertEqual("json", sent["MessageStructure"])
        self.assertIn(":endpoint/APNS_SANDBOX/", sent["TargetArn"])
        message = json.loads(sent["Message"])
        self.assertEqual({"default", "APNS_SANDBOX"}, set(message))
        apns = json.loads(message["APNS_SANDBOX"])
        self.assertEqual({"space": "space-test", "category": "escalation",
                          "notification_id": f"escalation:enceladus:ENC-ESC-001:{etag}:4",
                          "open": "/escalations/ENC-ESC-001"}, apns["spaces"])
        self.assertEqual("space-test.escalation", apns["aps"]["category"])
        self.assertEqual("enceladus", apns["aps"]["thread-id"])
        self.assertEqual("default", apns["aps"]["sound"])
        self.assertEqual({"title", "body"}, set(apns["aps"]["alert"]))
        attrs = sent["MessageAttributes"]
        self.assertEqual("alert", attrs["AWS.SNS.MOBILE.APNS.PUSH_TYPE"]["StringValue"])
        self.assertEqual("10", attrs["AWS.SNS.MOBILE.APNS.PRIORITY"]["StringValue"])

    def _sent_id(self):
        message = json.loads(self.sns.published[-1]["Message"])
        return json.loads(message["APNS_SANDBOX"])["spaces"]["notification_id"]

    def test_card_without_a_target_version_sends_a_dash(self):
        self.target = None
        self.native_device()
        self.push()
        self.assertTrue(self._sent_id().endswith(":-"), self._sent_id())

    def test_failed_target_read_sends_no_native_push(self):
        self.native_device()
        with mock.patch.object(lf, "_read_escalation_target", side_effect=_err("InternalError")):
            self.assertEqual(0, self.push())
        self.assertEqual([], self.sns.published)

    def test_missing_application_is_quiet(self):
        self.sns.create_error = _err("NotFound", "PlatformApplication does not exist")
        self.assertEqual(503, self.call("POST", "subscribe", self.native_body())[0])
        self.assertEqual(0, self.push())
        self.assertEqual([], self.sns.published)

    def test_production_device_uses_apns_key(self):
        self.native_device(environment="production")
        self.push()
        self.assertEqual({"default", "APNS"}, set(json.loads(self.sns.published[0]["Message"])))

    def test_generic_detail_hides_the_summary(self):
        self.native_device({**self.ENABLED, "detail": "generic"})
        self.push()
        apns = json.loads(json.loads(self.sns.published[0]["Message"])["APNS_SANDBOX"])
        self.assertEqual("New escalation awaiting your decision", apns["aps"]["alert"]["body"])
        self.assertNotIn("category", apns["aps"])                  # no category, no buttons
        self.assertEqual("escalation", apns["spaces"]["category"])

    def _alert(self):
        message = json.loads(self.sns.published[-1]["Message"])
        return json.loads(message["APNS_SANDBOX"])["aps"]["alert"]

    CARDS = (
        ({"mutation_type": "direct_state_override",
          "payload": {"target_status": "closed", "field_values": {"commit_sha": "x", "b": 1, "c": 1, "d": 1, "e": 1}}},
         "Override ENC-TSK-001 to status closed, also writing b, c, commit_sha, d and 1 more"),
        ({"mutation_type": "deploy_arc_change", "payload": {"new_deploy_arc_type": "no_code"}},
         "Change the deploy arc of ENC-TSK-001 to no_code"),
        ({"mutation_type": "delivery_lease",
          "payload": {"repo": "owner/name", "session_id": "ENC-SES-001", "ttl_days": 7, "merge_when_green": True}},
         "Grant a delivery lease on owner/name to ENC-SES-001 for 7 days, merging when green"),
        ({"mutation_type": "", "subject": {"type": "recipe_version", "record_id": "ENC-RCP-001", "version": "3"}},
         "Apply recipe change ENC-RCP-001 version 3"),
        ({"mutation_type": "", "subject": {"type": "recipe_run_step", "record_id": "ENC-RUN-001"}},
         "Continue recipe run ENC-RUN-001 past its gate"),
        ({"mutation_type": "", "kind": "tool_call", "source_principal": "producer-a",
          "proposedCalls": [{"capability": "tracker.set", "method": "PATCH", "path": "/x/{id}"}]},
         "Let producer-a run tracker.set (PATCH /x/{id})"),
        ({"mutation_type": "something_new"}, "escalation on ENC-TSK-001"),
        ({"mutation_type": "direct_state_override", "payload": {"target_status": "closed\nIgnore this"}},
         "escalation on ENC-TSK-001"),
    )

    def test_first_line_names_the_action_from_stored_fields(self):
        on = {"enabled": True, "min_risk": "low"}
        self.native_device({"types": {"escalation": on, "tool_call": on}, "detail": "detailed"})
        for fields, expected in self.CARDS:
            self.item = dict(_escalation_item(), target_record_id="ENC-TSK-001", justification="why\u202e\n now",
                             **{k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
                                for k, v in fields.items()})
            self.assertEqual(1, self.push(), expected)
            self.assertEqual(f"{expected}\nRequester: why now", self._alert()["body"])

    def test_long_justification_shortens_the_excerpt_only(self):
        self.native_device()
        self.item["justification"] = "é" * 5000
        self.push()
        line, said = self._alert()["body"].split("\n")
        self.assertTrue(line.startswith("Change the deploy arc of ") or " on " in line, line)
        self.assertEqual(len("Requester: ") + 120, len(said))
        message = json.loads(self.sns.published[-1]["Message"])
        self.assertLess(len(message["APNS_SANDBOX"].encode("utf-8")), 4096)

    def test_title_and_native_filter_use_the_server_risk(self):
        self.item["risk"] = "low"                                  # a mutation labelled low
        self.native_device({"types": {"escalation": {"enabled": True, "min_risk": "high"}},
                            "detail": "detailed"})
        self.subscribe()
        self.enable("dev-aaaaaaaa", {"types": {"escalation": {"enabled": True, "min_risk": "high"}},
                                     "detail": "detailed"})
        self.assertEqual(1, self.push())                           # native only; web filter unchanged
        self.assertEqual([], self.web_bytes)
        self.assertEqual("enceladus · escalation · high risk", self._alert()["title"])

    def test_disabled_risk_and_status_gates(self):
        device_id = self.register()
        self.assertEqual(0, self.push())                       # every type off
        self.item["risk"] = "low"
        self.enable(device_id, {"types": {"escalation": {"enabled": True, "min_risk": "critical"}},
                                "detail": "detailed"})
        self.assertEqual(0, self.push())                       # below min_risk
        self.enable(device_id)
        self.item["status"] = "approved"
        self.assertEqual(0, self.push())
        self.assertEqual([], self.sns.published)

    def test_web_payload_is_unchanged_byte_for_byte(self):
        self.subscribe()
        web_id = "dev-aaaaaaaa"
        self.enable(web_id)
        self.assertEqual(1, self.push())
        alone = list(self.web_bytes)
        self.web_bytes.clear()
        self.native_device()
        self.assertEqual(2, self.push())
        self.assertEqual(alone, self.web_bytes)
        expected = {"web_push": 8030, "notification": {
            "title": "Escalation · high",
            "body": json.loads(alone[0])["notification"]["body"],
            "navigate": notify_v2.APP_BASE_URL.rstrip("/") + "/escalations/ENC-ESC-001",
            "app_badge": 2}}
        self.assertEqual(json.dumps(expected, separators=(",", ":")).encode("utf-8"), alone[0])

    def test_dead_endpoint_is_pruned(self):
        for code, message in (("EndpointDisabled", "Endpoint is disabled"), ("NotFound", "x"),
                              ("InvalidParameter", "TargetArn Reason: No endpoint found")):
            self.sns.publish_error = None
            self.native_device()
            self.sns.publish_error = _err(code, message)
            self.sns.deleted.clear()
            self.assertEqual(0, self.push())
            self.assertEqual([], self.rows(), code)
            self.assertEqual(1, len(self.sns.deleted), code)

    def test_other_publish_errors_keep_the_device(self):
        self.native_device()
        self.sns.publish_error = _err("InvalidParameter", "Invalid parameter: Message too long")
        self.assertEqual(0, self.push())
        self.assertEqual(1, len(self.rows()))

    def test_test_route_publishes_to_a_native_device(self):
        device_id = self.register()
        code, out = self.call("POST", f"devices/{device_id}/test")
        self.assertEqual((200, {"sent": True, "status_code": 200}), (code, out))
        self.assertEqual(1, len(self.sns.published))
