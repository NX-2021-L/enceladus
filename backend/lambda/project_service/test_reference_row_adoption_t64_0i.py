"""ENC-TSK-T64-0I: project create adopts a same-name tracker reference row left by an earlier copy.

Step 7 used to fail on ConditionalCheckFailedException and roll the project back, so a gamma create
for a name with a stale reference#<name> row could never succeed. Pins: adopted (row untouched, 201),
a conflicting row (fails as before, row untouched), a step 8 failure after adoption (project rolled
back, adopted row kept), and the normal path (row created, rolled back on a step 8 failure).
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(__file__))
_SPEC = importlib.util.spec_from_file_location("project_service_t64_0i", os.path.join(os.path.dirname(__file__), "lambda_function.py"))
ps = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ps)


class _Exceptions:
    class ConditionalCheckFailedException(ClientError):
        pass


def _cond_fail(op="PutItem"):
    return ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "x"}}, op)


class FakeDdb:
    exceptions = _Exceptions

    def __init__(self, tracker_rows=None):
        self.projects = {}
        self.tracker = dict(tracker_rows or {})
        self.deleted = []

    def get_item(self, TableName, Key, **kw):
        if TableName == ps.PROJECTS_TABLE:
            row = self.projects.get(Key["project_id"]["S"])
        else:
            row = self.tracker.get((Key["project_id"]["S"], Key["record_id"]["S"]))
        return {"Item": row} if row else {}

    def query(self, **kw):
        return {"Items": []}

    def put_item(self, TableName, Item, ConditionExpression=None, **kw):
        if TableName == ps.PROJECTS_TABLE:
            self.projects[Item["project_id"]["S"]] = Item
            return {}
        key = (Item["project_id"]["S"], Item["record_id"]["S"])
        if key in self.tracker:
            raise _cond_fail()
        self.tracker[key] = Item
        return {}

    def delete_item(self, TableName, Key, **kw):
        self.deleted.append((TableName, dict(Key)))
        if TableName == ps.PROJECTS_TABLE:
            self.projects.pop(Key["project_id"]["S"], None)
        else:
            self.tracker.pop((Key["project_id"]["S"], Key["record_id"]["S"]), None)
        return {}


def _row(record_type="reference", item_id="demo"):
    row = {"project_id": {"S": "demo"}, "record_id": {"S": "reference#demo"}, "record_type": {"S": record_type},
           "status": {"S": "active"}, "created_at": {"S": "2026-04-15T03:12:08Z"}}
    if item_id is not None:
        row["item_id"] = {"S": item_id}
    return row


class CreateAdoptionTests(unittest.TestCase):
    def _create(self, ddb, store_error=None):
        store = mock.Mock()
        if store_error:
            store.put_object.side_effect = store_error
        patches = [
            mock.patch.object(ps, "_get_ddb", return_value=ddb),
            mock.patch.object(ps, "_content_store", return_value=store),
            mock.patch.object(ps, "_fetch_reference_template", return_value="# demo\n"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        body = {"name": "demo", "prefix": "DMO", "summary": "a demo project"}
        resp = ps._handle_create(body, {"sub": "tester"})
        return resp, json.loads(resp["body"]), store

    def test_normal_path_unchanged(self):
        ddb = FakeDdb()
        resp, body, store = self._create(ddb)
        self.assertEqual(resp["statusCode"], 201)
        self.assertEqual(body["initialization"],
                         {"projects_table": "created", "tracker_reference_row": "created", "s3_reference_doc": "created"})
        self.assertIn(("demo", "reference#demo"), ddb.tracker)
        store.put_object.assert_called_once()

    def test_normal_path_step8_failure_still_rolls_back_both(self):
        ddb = FakeDdb()
        resp, body, _ = self._create(ddb, store_error=RuntimeError("s3 down"))
        self.assertEqual(resp["statusCode"], 500)
        self.assertNotIn("demo", ddb.projects)
        self.assertNotIn(("demo", "reference#demo"), ddb.tracker)

    def test_existing_reference_row_is_adopted_and_not_overwritten(self):
        ddb = FakeDdb({("demo", "reference#demo"): _row()})
        before = dict(ddb.tracker[("demo", "reference#demo")])
        resp, body, store = self._create(ddb)
        self.assertEqual(resp["statusCode"], 201)
        self.assertEqual(body["initialization"]["tracker_reference_row"], "adopted")
        self.assertEqual(ddb.tracker[("demo", "reference#demo")], before)  # untouched
        self.assertIn("demo", ddb.projects)
        self.assertEqual(ddb.deleted, [])
        store.put_object.assert_called_once()

    def test_adopted_row_without_item_id_is_still_adopted(self):
        ddb = FakeDdb({("demo", "reference#demo"): _row(item_id=None)})
        resp, body, _ = self._create(ddb)
        self.assertEqual(resp["statusCode"], 201)
        self.assertEqual(body["initialization"]["tracker_reference_row"], "adopted")

    def test_conflicting_row_fails_as_before_and_is_kept(self):
        for conflicting in (_row(record_type="task"), _row(item_id="other")):
            ddb = FakeDdb({("demo", "reference#demo"): conflicting})
            resp, _body, store = self._create(ddb)
            self.assertEqual(resp["statusCode"], 500)
            self.assertNotIn("demo", ddb.projects)
            self.assertIn(("demo", "reference#demo"), ddb.tracker)  # not ours, not deleted
            self.assertEqual([d for d in ddb.deleted if d[0] != ps.PROJECTS_TABLE], [])
            store.put_object.assert_not_called()

    def test_step8_failure_after_adoption_keeps_the_adopted_row(self):
        ddb = FakeDdb({("demo", "reference#demo"): _row()})
        resp, body, _ = self._create(ddb, store_error=RuntimeError("s3 down"))
        self.assertEqual(resp["statusCode"], 500)
        self.assertNotIn("demo", ddb.projects)  # the project is rolled back
        self.assertIn(("demo", "reference#demo"), ddb.tracker)  # the adopted row is not
        self.assertEqual([d for d in ddb.deleted if d[0] != ps.PROJECTS_TABLE], [])

    def test_a_non_conditional_step7_error_is_not_adopted(self):
        ddb = FakeDdb({("demo", "reference#demo"): _row()})
        orig = ddb.put_item

        def boom(TableName, Item, **kw):
            if TableName != ps.PROJECTS_TABLE:
                raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "PutItem")
            return orig(TableName=TableName, Item=Item, **kw)

        ddb.put_item = boom
        resp, _body, _ = self._create(ddb)
        self.assertEqual(resp["statusCode"], 500)
        self.assertNotIn("demo", ddb.projects)


if __name__ == "__main__":
    unittest.main()
