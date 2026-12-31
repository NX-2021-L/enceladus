"""ENC-TSK-V41-0I: a write that changes a tracker record takes a new version_seq. graph_sync skips a version it already holds, so a
write without one never reaches the graph. One test per writer, on a moto table."""
from __future__ import annotations

import unittest
from unittest import mock

from test_pwa_action_versionseq_m92 import PwaActionVersionSeqBase, tm

OLD = 5
EVENT = {"headers": {}, "requestContext": {}}


@mock.patch.object(tm, "_get_events", lambda: mock.MagicMock())
@mock.patch.object(tm, "_is_checkout_service_writer", lambda event: True)  # the permission gates have their own tests
@mock.patch.object(tm, "_is_person", lambda claims: True)
class Writers(PwaActionVersionSeqBase):
    def put(self, item_id="ENC-TSK-901", rtype="task", **extra):
        item = {"project_id": "enceladus", "record_id": f"{rtype}#{item_id}", "item_id": item_id, "record_type": rtype,
                "status": "open", "title": "[TEST] version_seq", "sync_version": 1, "version_seq": OLD, "history": [], **extra}
        self.ddb.put_item(TableName=tm.DYNAMODB_TABLE, Item={k: tm._ser_value(v) for k, v in item.items()})
        return item

    def seq(self, item_id="ENC-TSK-901", rtype="task"):
        item = self.ddb.get_item(TableName=tm.DYNAMODB_TABLE,
                                 Key={"project_id": {"S": "enceladus"}, "record_id": {"S": f"{rtype}#{item_id}"}})["Item"]
        self.assertEqual("governed", item["write_kind"]["S"])
        self.assertEqual("pending", item["projection_status"]["S"])
        return int(item.get("version_seq", {}).get("N", 0))

    def assertNewVersion(self, previous=0, **kw):
        current = self.seq(**kw)
        self.assertNotEqual(OLD, current)
        self.assertGreater(current, previous)
        return current

    def setUp(self):
        super().setUp()
        for _ in range(OLD):  # the counter is past the version the rows are seeded with
            tm.allocate_version_seq(self.ddb, tm.DYNAMODB_TABLE)

    def test_supersede_then_unsupersede(self):
        self.put()
        self.put("ENC-TSK-902")
        tm._apply_supersession("enceladus", "ENC-TSK-901", "ENC-TSK-902", {"_type": "task", "_prev_status": "open"}, {})
        superseded = self.assertNewVersion()
        self.assertIsNotNone(tm._revert_supersession("enceladus", "ENC-TSK-901", {}))
        self.assertNewVersion(superseded)

    def test_lesson_extend(self):
        self.put("ENC-LSN-001", "lesson")
        with mock.patch.object(tm, "ENABLE_LESSON_PRIMITIVE", True):
            resp = tm._handle_lesson_extend("enceladus", "ENC-LSN-001", {"content": "more", "author": "t"})
        self.assertEqual(200, resp["statusCode"], resp)
        self.assertNewVersion(rtype="lesson", item_id="ENC-LSN-001")

    def test_checkout_then_release(self):
        self.put()
        body = {"field": "active_agent_session", "value": True, "write_source": {"provider": "ENC-SES-1"}}
        resp = tm._handle_update_field("enceladus", "task", "ENC-TSK-901", body)
        self.assertEqual(200, resp["statusCode"], resp)
        checked_out = self.assertNewVersion()
        resp = tm._handle_update_field("enceladus", "task", "ENC-TSK-901", {**body, "value": False})
        self.assertEqual(200, resp["statusCode"], resp)
        self.assertNewVersion(checked_out)

    def test_deploy_arc_change(self):
        item = self.put(transition_type="github_pr_deploy")
        escalation = {"payload": {"new_deploy_arc_type": "code_only"}, "item_id": "ENC-ESC-001"}
        tm._apply_deploy_arc_change("enceladus", escalation, item)
        self.assertNewVersion()

    def test_user_initiated_advance_every_write(self):
        claims = {"token_use": "id", "cognito:username": "io"}
        for checked_out, session, target in ((False, "", "coding-complete"), (True, "ENC-SES-1", "coding-complete"),
                                             (False, "", "closed")):
            with self.subTest(checked_out=checked_out, target=target):
                item = self.put(status="in-progress", active_agent_session=checked_out, active_agent_session_id=session)
                with mock.patch.object(tm, "_update_sequenced", wraps=tm._update_sequenced) as sequenced:
                    resp = tm._apply_user_initiated_advance(
                        "enceladus", "task", "ENC-TSK-901", {"value": target, "transition_evidence": {"user_note": "n"}},
                        item, claims)
                self.assertEqual(200, resp["statusCode"], resp)
                self.assertEqual(2, sequenced.call_count)  # the borrow before the status write, the hand-back after it
                self.assertNewVersion()


if __name__ == "__main__":
    unittest.main()
