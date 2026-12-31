"""ENC-TSK-U28-0Q (ENC-PLN-116): the audit line of a release for an ended session.

The two services run against each other: the checkout service's lambda_handler answers the caller, its direct
invoke goes to the tracker's lambda_handler, and the update the tracker sends to the table is what is checked.
Before this, the checkout service sent the line as a worklog of its own while the ended session still held the
task, and the tracker refused it; each side's own tests mocked the other and stayed green.

No AWS: the tables are in memory.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from test_component_scope_u27 import HUMAN, MCP_UA, TASK, FakeDDB, body_of, tm  # noqa: E402

_CHECKOUT = os.path.join(os.path.dirname(_HERE), "checkout_service")
sys.path.append(_CHECKOUT)  # after the tracker's own folder: only what the tracker does not have comes from here
_spec = importlib.util.spec_from_file_location("checkout_release_audit_u28_0q", os.path.join(_CHECKOUT, "lambda_function.py"))
co = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = co
_spec.loader.exec_module(co)

CALLER, HOLDER = "ENC-SES-1A", "ENC-SES-0Z"
SCI = "SCI-" + "a" * 32


def ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


class SessionTables:
    """The sessions and the one claim, as the checkout service reads them."""

    def __init__(self, sessions):
        self.sessions = sessions

    def get_item(self, TableName, Key, **_):
        (key,) = Key.values()
        claim = {"pk": SCI, "token_type": "SCI", "session_id": CALLER, "revoked": False, "ttl": int(time.time()) + 3600}
        row = {co.AGENT_SESSIONS_TABLE: self.sessions, co.CHECKOUT_TOKENS_TABLE: {SCI: claim}}[TableName].get(key["S"])
        return {"Item": {name: tm._ser_value(value) for name, value in row.items()}} if row else {}

    def update_item(self, TableName, **_):
        assert TableName == co.AGENT_SESSIONS_TABLE  # the heartbeat of the session that asks
        return {}


class ReleaseForAnEndedSession(unittest.TestCase):
    def setUp(self):
        self.ddb = FakeDDB()
        self.sessions = {CALLER: {"session_id": CALLER, "status": "claimed", "created_at": ago(minutes=5),
                                  "last_activity_at": ago(minutes=1)}}
        self.requests = []  # what the checkout service asked of the tracker
        tracker = mock.Mock()
        tracker.invoke.side_effect = self.invoke
        for target, name, value in (
            (tm, "_get_ddb", lambda: self.ddb), (tm, "CHECKOUT_SERVICE_KEY", ""),
            (tm, "COORDINATION_INTERNAL_API_KEYS", ("k",)), (tm, "_internal_key_has_scopes", lambda *_a, **_k: True),
            (tm, "_validate_project_exists", lambda *_a, **_k: None),
            (tm, "_verify_governance_hash", lambda *_a, **_k: None),
            (co, "_INTERNAL_API_KEYS", ("k",)), (co, "_PRIMARY_INTERNAL_KEY", "k"),
            (co, "_tracker_invoke_mode", lambda: "direct"), (co, "_get_lambda_client", lambda: tracker),
            (co, "_ddb", SessionTables(self.sessions)),
        ):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def invoke(self, **kwargs):
        event = json.loads(kwargs["Payload"])
        self.requests.append((event["requestContext"]["http"]["method"], event["rawPath"].rsplit("/", 1)[-1]))
        return {"Payload": io.BytesIO(json.dumps(tm.lambda_handler(event, None)).encode())}

    def ask(self, action, **body):
        method, tail = {"release": ("DELETE", "checkout"), "recover": ("POST", "recover")}[action]
        answer = co.lambda_handler({
            "requestContext": {"http": {"method": method, "path": f"/api/v1/checkout/enceladus/task/{TASK}/{tail}",
                                        "userAgent": MCP_UA}},
            "headers": {"x-coordination-internal-key": "k"},
            "body": json.dumps({"provider": CALLER, "sci": SCI, **body}),
        }, None)
        return answer["statusCode"], json.loads(answer["body"])

    def task_updates(self):
        return [u for u in self.ddb.updates
                if u["TableName"] == tm.DYNAMODB_TABLE and u["Key"]["record_id"]["S"] != "counter#version_seq"]

    def lines(self, update):
        return [tm._deser_val(entry)["description"] for entry in update["ExpressionAttributeValues"][":hentry"]["L"]]

    def test_the_line_and_the_release_are_one_write(self):
        for action in ("release", "recover"):
            for reason, row in (("absent", None), ("retired", {"status": "retired", "created_at": ago(hours=1)}),
                                ("sci_ttl_elapsed", {"status": "claimed", "created_at": ago(days=2)})):
                self.sessions.pop(HOLDER, None)
                if row:
                    self.sessions[HOLDER] = {"session_id": HOLDER, **row}
                self.ddb.task(active_agent_session=True, active_agent_session_id=HOLDER)
                self.ddb.updates.clear()
                self.requests.clear()
                status, body = self.ask(action)
                self.assertEqual((status, body["released"], body["reason"]), (200, True, reason), body)
                (update,) = self.task_updates()
                self.assertIs(update["ExpressionAttributeValues"][":f"]["BOOL"], False)
                self.assertIn("active_agent_session = :f", update["UpdateExpression"])
                audit, release = self.lines(update)
                self.assertEqual(audit, (
                    f"[RECOVERY] checkout.{action} (ENC-TSK-O37/ENC-ISS-597): prior holder '{HOLDER}' verified "
                    f"TERMINAL (reason={reason}); checkout cleared by '{CALLER}'."))
                self.assertEqual(release, f"Agent session released [provider={CALLER}]")
                self.assertEqual([r for r in self.requests if r[0] != "GET"], [("DELETE", "checkout")])

    def test_a_release_that_fails_leaves_no_line(self):
        self.ddb.task(active_agent_session=True, active_agent_session_id=HOLDER)
        real = self.ddb.update_item

        def update_item(**kwargs):
            if kwargs["TableName"] == tm.DYNAMODB_TABLE:
                raise RuntimeError("throttled")
            return real(**kwargs)

        self.ddb.update_item = update_item
        for action in ("release", "recover"):
            status, body = self.ask(action)
            self.assertGreaterEqual(status, 500, body)
        self.assertEqual(self.task_updates(), [])

    def test_a_live_holder_keeps_its_task_and_nothing_is_written(self):
        self.sessions[HOLDER] = {"session_id": HOLDER, "status": "claimed", "created_at": ago(minutes=2)}
        self.ddb.task(active_agent_session=True, active_agent_session_id=HOLDER)
        for action in ("release", "recover"):
            self.assertEqual(self.ask(action)[0], 409)
        self.assertEqual(self.task_updates(), [])

    def test_a_caller_cannot_put_a_line_of_its_own_there(self):
        """The checkout service does not pass the text on, and the tracker takes it from nobody else."""
        text = "[RECOVERY] written by the caller"
        for action in ("release", "recover"):
            self.ddb.task(active_agent_session=True, active_agent_session_id=CALLER)
            self.ddb.updates.clear()
            self.assertEqual(self.ask(action, release_audit=text)[0], 200)
            (update,) = self.task_updates()
            self.assertEqual(self.lines(update), [f"Agent session released [provider={CALLER}]"])
        self.ddb.updates.clear()
        with mock.patch.object(tm, "_authenticate", return_value=(HUMAN, None)):
            answer = tm.lambda_handler({
                "requestContext": {"http": {"method": "DELETE", "userAgent": "browser"}},
                "rawPath": f"/api/v1/tracker/enceladus/task/{TASK}/checkout", "headers": {},
                "body": json.dumps({"provider": "io", "release_audit": text})}, None)
        self.assertEqual(answer["statusCode"], 200, body_of(answer))
        (update,) = self.task_updates()
        self.assertEqual(self.lines(update), ["Agent session released [provider=io]"])


if __name__ == "__main__":
    unittest.main()
