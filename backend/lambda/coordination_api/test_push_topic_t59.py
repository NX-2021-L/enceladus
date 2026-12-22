"""ENC-TSK-T59: every Web Push Topic notify_v2 sends is one Apple's push service accepts.

Apple decodes the Topic as base64url and answers 400 BadWebPushTopic for a value whose length is
1 mod 4 (proven on gamma 2026-12-22: 13- and 17-character ids refused, the same 13-character id
with one "A" appended accepted). RFC 8030 caps the Topic at 32 URL-safe characters.
"""
import base64
import re
import unittest
from unittest import mock

import test_notifications_v2_q83 as q83  # noqa: F401  (sets sys.path and the shared fakes)
from test_notifications_v2_q83 import Base, lf  # noqa: E402
import notify_v2  # noqa: E402

_SAFE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def assert_apple_safe(case, topic, raw=""):
    case.assertRegex(topic, _SAFE, raw)
    case.assertNotEqual(1, len(topic) % 4, f"{raw!r} -> {topic!r}")
    # Decodes as base64url once '=' padding is added: what Apple does.
    base64.urlsafe_b64decode(topic + "=" * (-len(topic) % 4))


class PushTopicHelper(unittest.TestCase):
    def test_valid_ids_unchanged(self):
        for raw in ("test", "ESC-1", "ENC-ESC-105", "ENC-ISS-8740", "PING47affb1fe274", "x" * 32):
            if len(raw) % 4 != 1:
                self.assertEqual(raw, notify_v2.push_topic(raw))

    def test_length_one_mod_four_padded(self):
        self.assertEqual("ENC-ISS-12345A", notify_v2.push_topic("ENC-ISS-12345"))
        self.assertEqual("ESC-1", notify_v2.push_topic("ESC-1")[:5])
        for raw in ("a", "ENC-ISS-12345", "PING-47affb1fe274", "x" * 29):
            assert_apple_safe(self, notify_v2.push_topic(raw), raw)

    def test_unsafe_long_and_empty_inputs(self):
        for raw in ("", "a b/c+d", "é", "x" * 40, "ENC-ESC-105:approve", None):
            assert_apple_safe(self, notify_v2.push_topic(raw), str(raw))

    def test_stable_and_distinct(self):
        self.assertEqual(notify_v2.push_topic("y" * 40), notify_v2.push_topic("y" * 40))
        self.assertNotEqual(notify_v2.push_topic("y" * 40), notify_v2.push_topic("z" * 40))
        self.assertNotEqual(notify_v2.push_topic("ENC-ISS-12345"), notify_v2.push_topic("ENC-ISS-1234"))

    def test_idempotent(self):
        for raw in ("ENC-ISS-12345", "x" * 40, "a b", "PING-47affb1fe274"):
            once = notify_v2.push_topic(raw)
            self.assertEqual(once, notify_v2.push_topic(once))


class SentHeader(Base):
    """The header actually sent on the escalation path, for an id Apple would have refused."""

    ESC_ID = "ENC-ESC-1234X"  # 13 characters: length 1 mod 4

    def setUp(self):
        super().setUp()
        esc = {"escalation_id": self.ESC_ID, "project_id": "enceladus", "status": "requested",
               "kind": "acceptance", "risk": "high", "justification": "Promote X to prod"}
        for p in (mock.patch.object(lf, "_read_escalation_item", side_effect=lambda p, e: dict(esc)),
                  mock.patch.object(notify_v2, "_notify_pending_count", return_value=1)):
            p.start()
            self.addCleanup(p.stop)

    def test_escalation_topic_is_apple_safe(self):
        self.subscribe()
        prefs = {"types": {"acceptance": {"enabled": True, "min_risk": "low"}}, "detail": "detailed"}
        self.assertEqual(200, self.call("PUT", "devices/dev-aaaaaaaa/preferences", prefs)[0])
        attrs = {"escalation_event": {"Value": "requested"}, "escalation_id": {"Value": self.ESC_ID},
                 "project_id": {"Value": "enceladus"}}
        sns = {"Records": [{"EventSource": "aws:sns", "Sns": {"MessageAttributes": attrs}}]}
        self.assertEqual(1, notify_v2.handle_escalation_push_sns(lf, sns)["sent"])
        topic = self.sent[0][2]["Topic"]
        assert_apple_safe(self, topic, self.ESC_ID)
        self.assertEqual(self.ESC_ID + "A", topic)

    def test_test_route_topic_unchanged(self):
        self.subscribe()
        self.assertEqual(200, self.call("POST", "devices/dev-aaaaaaaa/test")[0])
        self.assertEqual("test", self.sent[0][2]["Topic"])


if __name__ == "__main__":
    unittest.main()
