"""Routes of the repo registry on project records (ENC-TSK-T64-0A, BRD DOC-DAA271DB76AF 5.2).

GET code-repos, GET/PUT projects/{id}/code-repos, POST code-repos/seed. A fake in-memory
projects table stands in for DynamoDB.
"""

import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))
_SPEC = importlib.util.spec_from_file_location(
    "coordination_lambda_code_repos", os.path.join(os.path.dirname(__file__), "lambda_function.py"))
lam = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = lam
_SPEC.loader.exec_module(lam)

_S, _D = TypeSerializer(), TypeDeserializer()
HUMAN = {"auth_mode": "cognito", "token_use": "id", "aud": "human", "email": "io@example.com", "sub": "s"}
INTERNAL = {"auth_mode": "internal-key"}


class FakeDdb:
    def __init__(self, rows):
        self.rows = {r["project_id"]: dict(r) for r in rows}
        self.writes = []

    def get_item(self, TableName, Key, **kw):
        row = self.rows.get(_D.deserialize(Key["project_id"]))
        return {"Item": {k: _S.serialize(v) for k, v in row.items()}} if row else {}

    def scan(self, TableName, **kw):
        return {"Items": [{k: _S.serialize(v) for k, v in r.items()} for r in self.rows.values()]}

    def update_item(self, TableName, Key, ExpressionAttributeValues, ConditionExpression, **kw):
        pid = _D.deserialize(Key["project_id"])
        row = self.rows.get(pid)
        if row is None or ("attribute_not_exists(code_repos)" in ConditionExpression and "code_repos" in row):
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
        row["code_repos"] = _D.deserialize(ExpressionAttributeValues[":v"])
        self.writes.append(pid)


def _entry(repo, **kw):
    e = {"repo": repo, "read_class": "readable", "write": True}
    e.update(kw)
    return e


def _event(method, path, body=None):
    return {"httpMethod": method, "path": path, "body": json.dumps(body) if body is not None else None}


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.ddb = FakeDdb([
            {"project_id": "parent", "repo": "https://github.com/acme/legacy"},
            {"project_id": "child", "parent": "parent"},
            {"project_id": "alpha", "repo": "acme/alpha-old"},
            {"project_id": "people"},
        ])
        p = mock.patch.object(lam, "_get_ddb", return_value=self.ddb)
        p.start()
        self.addCleanup(p.stop)
        d = mock.patch.object(lam, "_require_component_decider", lambda claims: None if claims is HUMAN else lam._error(403, "no", code="COMPONENT_DECIDER_REQUIRED"))
        d.start()
        self.addCleanup(d.stop)

    def _body(self, resp):
        return json.loads(resp["body"])

    def seed(self, rows, claims=INTERNAL, **extra):
        return lam._handle_code_repos_seed(_event("POST", "/x", {"seed": rows, **extra}), claims)

    def test_seed_writes_once_then_seals(self):
        rows = [{"project_id": "alpha", "entry": _entry("acme/alpha")},
                {"project_id": "people", "entry": _entry("acme/people", read_class="excluded", tied_to_other_people=True)}]
        r = self.seed(rows)
        self.assertEqual(r["statusCode"], 200, r["body"])
        self.assertEqual(sorted(self.ddb.writes), ["alpha", "people"])
        again = self.seed(rows)
        self.assertEqual(again["statusCode"], 409)
        self.assertEqual(self._body(again)["error_envelope"]["code"], "ALREADY_SEEDED")

    def test_seed_dry_run_and_refusals_write_nothing(self):
        ok = [{"project_id": "alpha", "entry": _entry("acme/alpha")}]
        self.assertEqual(self.seed(ok, dry_run=True)["statusCode"], 200)
        self.assertEqual(self.ddb.writes, [])
        flagged = ok + [{"project_id": "people", "entry": _entry("acme/p", tied_to_other_people=True)}]
        r = self.seed(flagged)
        self.assertEqual(r["statusCode"], 422)
        self.assertEqual(self._body(r)["error_envelope"]["code"], "SCAN_RUN_REQUIRED")
        ghost = self.seed(ok + [{"project_id": "ghost", "entry": _entry("acme/g")}])
        self.assertEqual(ghost["statusCode"], 422)
        self.assertEqual(self.ddb.writes, [])

    def test_seed_needs_an_authenticated_admin_principal(self):
        r = self.seed([{"project_id": "alpha", "entry": _entry("acme/alpha")}],
                      claims={"auth_mode": "managed-token", "permissions": ["read"]})
        self.assertEqual(r["statusCode"], 403)

    def test_project_without_repo_resolves_none_through_parent_or_child(self):
        self.seed([{"project_id": "alpha", "entry": _entry("acme/alpha")}])
        for pid in ("parent", "child"):
            body = self._body(lam._handle_project_code_repos_get(pid))
            self.assertEqual(body["entries"], [], pid)
        reg = self._body(lam._handle_code_repos_registry(_event("GET", "/x")))
        self.assertEqual(reg["readable"], ["acme/alpha"])  # the single repo fields are not in the registry

    def test_put_is_io_only_and_refuses_flagged_readable_without_scan(self):
        body = {"entries": [_entry("acme/p", tied_to_other_people=True)]}
        self.assertEqual(lam._handle_project_code_repos_put("people", _event("PUT", "/x", body), INTERNAL)["statusCode"], 403)
        r = lam._handle_project_code_repos_put("people", _event("PUT", "/x", body), HUMAN)
        self.assertEqual(r["statusCode"], 400)
        self.assertEqual(self._body(r)["error_envelope"]["code"], "SCAN_RUN_REQUIRED")
        body["entries"][0]["scan_run_id"] = "scan-1"
        ok = lam._handle_project_code_repos_put("people", _event("PUT", "/x", body), HUMAN)
        self.assertEqual(ok["statusCode"], 200)

    def test_put_refuses_a_repo_listed_under_another_project(self):
        self.seed([{"project_id": "alpha", "entry": _entry("acme/alpha")}])
        r = lam._handle_project_code_repos_put("people", _event("PUT", "/x", {"entries": [_entry("Acme/Alpha")]}), HUMAN)
        self.assertEqual(r["statusCode"], 409)
        self.assertEqual(self._body(r)["error_envelope"]["code"], "DUPLICATE_REPO")

    def test_put_unknown_project(self):
        r = lam._handle_project_code_repos_put("ghost", _event("PUT", "/x", {"entries": []}), HUMAN)
        self.assertEqual(r["statusCode"], 404)

    def test_routes_are_wired(self):
        src = open(os.path.join(os.path.dirname(__file__), "lambda_function.py"), encoding="utf-8").read()
        for needle in ('"/api/v1/coordination/code-repos"', '"/api/v1/coordination/code-repos/seed"',
                       "/code-repos\""):
            self.assertIn(needle, src)


if __name__ == "__main__":
    unittest.main()
