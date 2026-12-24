"""ENC-ISS-976: a governance update that does not start from the live version is refused and writes nothing (no AWS)."""

from __future__ import annotations

import hashlib
import json
import unittest

from test_governance_store_b22 import LEGACY, _Base as _StoreBase, _event, coordination_lambda

LIVE_KEY = (LEGACY, "governance/live/agents.md")
OLD = b"# agents v1\n"
LIVE = b"# agents v1\n\n## a rule another session added\n"


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class GovernanceUpdateBaseTests(_StoreBase):
    def setUp(self):
        super().setUp()
        self.s3.objects[LIVE_KEY] = LIVE

    def put(self, **kw):
        resp = coordination_lambda._handle_governance_update(_event(**kw))
        return resp["statusCode"], json.loads(resp["body"])

    def assert_nothing_written(self):
        self.assertEqual(self.s3.touched("put"), [])
        self.assertEqual(self.s3.objects, {LIVE_KEY: LIVE})
        coordination_lambda._trigger_governance_recompute_push.assert_not_called()
        coordination_lambda._trigger_governance_doc_sync_push.assert_not_called()

    def test_stale_base_is_refused(self):
        status, body = self.put(if_match=_sha(OLD))
        self.assertEqual(status, 412)
        self.assertEqual(body["error_envelope"]["code"], "PRECONDITION_FAILED")
        self.assertFalse(body["error_envelope"]["retryable"])
        self.assertEqual(body["error_envelope"]["details"]["live_content_hash"], _sha(LIVE))
        self.assert_nothing_written()

    def test_missing_base_is_refused(self):
        for kw in ({}, {"if_match": ""}, {"if_match": None}):
            with self.subTest(kw):
                status, body = self.put(**kw)
                self.assertEqual(status, 428)
                self.assertEqual(body["error_envelope"]["code"], "PRECONDITION_REQUIRED")
                self.assert_nothing_written()

    def test_a_wildcard_is_not_a_base(self):
        self.assertEqual(self.put(if_match="*")[0], 412)
        self.assert_nothing_written()

    def test_live_base_is_accepted_and_the_next_writer_needs_the_new_one(self):
        status, body = self.put(if_match=_sha(LIVE), content="# v3\n")
        self.assertEqual(status, 200)
        self.assertEqual(self.s3.objects[LIVE_KEY], b"# v3\n")
        self.assertEqual(self.put(if_match=_sha(LIVE), content="# v4\n")[0], 412)
        self.assertEqual(self.s3.objects[LIVE_KEY], b"# v3\n")
        self.assertEqual(self.put(if_match=body["content_hash"], content="# v4\n")[0], 200)

    def test_a_new_file_needs_no_base_but_a_named_base_must_exist(self):
        self.assertEqual(self.put(file_name="agents/new.md")[0], 200)
        self.assertEqual(self.put(file_name="agents/gone.md", if_match=_sha(OLD))[0], 412)
        self.assertNotIn((LEGACY, "governance/live/agents/gone.md"), self.s3.objects)

    def test_the_read_route_returns_the_value_to_send(self):
        resp = coordination_lambda._handle_governance_get({"rawPath": "/api/v1/governance/agents.md"})
        body = json.loads(resp["body"])
        self.assertEqual(body["content"].encode("utf-8"), LIVE)
        self.assertEqual(body["content_hash"], _sha(LIVE))
        self.assertEqual(self.put(if_match=body["content_hash"])[0], 200)


if __name__ == "__main__":
    unittest.main()
