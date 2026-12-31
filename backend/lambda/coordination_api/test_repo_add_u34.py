"""ENC-TSK-U34: only a card io approved, unchanged, being applied, adds a repository. No AWS, no network."""
import importlib.util
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
_SPEC = importlib.util.spec_from_file_location("coordination_lambda_u34", os.path.join(HERE, "lambda_function.py"))
lam = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = lam
_SPEC.loader.exec_module(lam)
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer  # noqa: E402

_S, _D = TypeSerializer(), TypeDeserializer()
INTERNAL = {"auth_mode": "internal-key"}
IO = "io@example.test"
ORG = lam.GITHUB_QUEUE_REPO.split("/")[0]
REPO = f"{ORG}/new-app"
OLD = {"repo": f"{ORG}/old", "read_class": "readable", "write": True, "tied_to_other_people": False}


def _card(payload=None, status="applying", verdict="approve", approver=IO, actor_type="human", **kw):
    card = {"item_id": "ENC-ESC-900", "project_id": "alpha", "mutation_type": "repo_add", "target_record_id": "ENC-TSK-1",
            "payload": json.dumps(payload or {"repo": REPO}), "status": status,
            "approved_by": {"email": approver, "sub": "s"}}
    call_hash = lam._gate_call_hash(lam._escalation_call_basis(card, None)[0])
    entry = lam._escalation_log_entry(1, lam._GATE_CHAIN_ZERO, {
        "event": "decided", "verdict": verdict, "callHash": call_hash, "actor": {"id": approver, "type": actor_type}})
    card["decision_log"] = json.dumps([entry])
    card.update(kw)
    return card


class FakeDdb:
    def __init__(self, card, projects):
        self.card, self.projects, self.writes = card, projects, []

    def get_item(self, TableName, Key, **kw):
        if TableName == lam.TRACKER_TABLE:
            asked = (_D.deserialize(Key["project_id"]), _D.deserialize(Key["record_id"]))
            item = self.card if self.card and asked == ("alpha", "escalation#ENC-ESC-900") else None
        else:
            item = self.projects.get(_D.deserialize(Key["project_id"]))
        return {"Item": {k: _S.serialize(v) for k, v in item.items()}} if item else {}

    def scan(self, **kw):
        return {"Items": [{k: _S.serialize(v) for k, v in p.items()} for p in self.projects.values()]}

    def update_item(self, **kw):
        self.writes.append(kw)


class RepoAddTests(unittest.TestCase):
    def setUp(self):
        self.projects = {"alpha": {"project_id": "alpha", "code_repos": [dict(OLD)], "code_repos_updated_at": "t0"}, "beta": {"project_id": "beta"}}
        self.calls, self.scopes = [], []
        self.answers = [(404, {}), (201, {"full_name": REPO, "private": True, "html_url": "u"})]

        def gh(_token):
            def call(method, path, body):
                self.calls.append((method, path, body))
                return self.answers.pop(0)
            return call

        def mint(_config, scope=None):
            self.scopes.append(scope)
            return "t"

        for p in (mock.patch.object(lam, "_repo_add_github_call", gh),
                  mock.patch.object(lam, "_shared_get_installation_token", mint),
                  mock.patch.object(lam, "_load_escalation_approver_allowlist", lambda: {IO})):
            p.start()
            self.addCleanup(p.stop)

    def put(self, card, claims=INTERNAL, body=None, project="alpha"):
        self.ddb = FakeDdb(card, self.projects)
        with mock.patch.object(lam, "_get_ddb", return_value=self.ddb):
            resp = lam._handle_project_code_repos_put(
                project, {"body": json.dumps(body or {"escalation_id": "ENC-ESC-900"})}, claims)
        return resp["statusCode"], json.loads(resp["body"])

    def assertNothingDone(self):
        self.assertEqual((self.scopes, self.calls, self.ddb.writes), ([], [], []))

    def test_an_approved_card_creates_and_registers(self):
        status, body = self.put(_card())
        self.assertEqual(status, 200, body)
        self.assertEqual((body["added"]["repo"], body["added"]["created"], body["added"]["private"]), (REPO, True, True))
        self.assertEqual(self.scopes, [lam._CREATE_REPOSITORY_SCOPE])
        write = self.ddb.writes[0]
        entries = _D.deserialize(write["ExpressionAttributeValues"][":v"])
        self.assertEqual(entries[0], OLD)  # what was there stays
        self.assertEqual(entries[1]["repo"], REPO)
        self.assertNotIn("merge_mark", entries[1])
        self.assertIn("code_repos = :b", write["ConditionExpression"])  # the list itself, as it was read
        self.assertEqual(_D.deserialize(write["ExpressionAttributeValues"][":b"]), [OLD])
        self.assertEqual(_D.deserialize(write["ExpressionAttributeValues"][":a"]), IO)

    def test_no_card_but_an_approved_unchanged_one_being_applied(self):
        tampered = _card()
        tampered["payload"] = json.dumps({"repo": REPO, "private": False})
        forged = _card()
        forged["decision_log"] = json.dumps([{**json.loads(forged["decision_log"])[0], "hash": "0" * 64}])
        for name, card in {
            "missing": None, "requested": _card(status="requested"), "approved, not applying": _card(status="approved"),
            "denied": _card(status="denied"), "applied": _card(applied_at="t"), "deny verdict": _card(verdict="deny"),
            "not a person": _card(actor_type="agent"), "not on the allowlist": _card(approver="x@example.test"),
            "no approver": _card(approved_by=None), "other kind": _card(mutation_type="delivery_lease"),
            "no log": _card(decision_log="[]"), "changed after approval": tampered, "forged log": forged,
        }.items():
            with self.subTest(name):
                status, body = self.put(card)
                self.assertEqual((status, body.get("error_envelope", {}).get("code", "REPO_ADD_NOT_APPROVED")), (403, "REPO_ADD_NOT_APPROVED"))
                self.assertNothingDone()

    def test_a_card_of_one_project_does_nothing_on_another(self):
        self.assertEqual(self.put(_card(), project="beta")[0], 403)
        self.assertNothingDone()

    def test_the_agent_cannot_write_entries_itself(self):
        for body in ({"entries": [OLD]}, {"escalation_id": "ENC-ESC-900", "entries": [OLD]}):
            self.assertEqual(self.put(_card(), body=body)[0], 403)
            self.assertNothingDone()
        self.assertEqual(self.put(_card(), claims={"auth_mode": "managed-token"})[0], 403)
        self.assertNothingDone()

    def test_wrong_organization_or_registered_elsewhere(self):
        self.assertEqual(self.put(_card({"repo": "someone-else/new-app"}))[0], 409)
        self.assertNothingDone()
        self.projects["beta"]["code_repos"] = [{**OLD, "repo": REPO}]
        self.assertEqual(self.put(_card())[0], 409)
        self.assertNothingDone()

    def test_a_second_apply_changes_nothing(self):
        self.projects["alpha"]["code_repos"].append({**OLD, "repo": REPO})
        status, body = self.put(_card())
        self.assertEqual((status, body["added"]["already_registered"]), (200, True))
        self.assertNothingDone()

    # ENC-TSK-U28-0W: the card that only turns on the write mark
    GRANT = {"repo": f"{ORG}/shut", "grant_write": True}
    SHUT = {**OLD, "repo": f"{ORG}/shut", "write": False, "read_class": "excluded", "note": "kept"}

    def test_an_approved_grant_turns_on_one_mark_and_nothing_else(self):
        self.projects["alpha"]["code_repos"] = [dict(OLD), dict(self.SHUT)]
        status, body = self.put(_card(self.GRANT))
        self.assertEqual((status, body["added"]["repo"], body["added"]["write"]), (200, f"{ORG}/shut", True), body)
        self.assertEqual((self.scopes, self.calls), ([], []))  # no token, no GitHub call
        values = self.ddb.writes[0]["ExpressionAttributeValues"]
        self.assertEqual(_D.deserialize(values[":v"]), [OLD, {**self.SHUT, "write": True}])
        self.assertEqual(_D.deserialize(values[":b"]), [OLD, self.SHUT])
        self.assertIn("code_repos = :b", self.ddb.writes[0]["ConditionExpression"])
        self.assertEqual(_D.deserialize(values[":a"]), IO)

    def test_a_second_grant_changes_nothing(self):
        self.projects["alpha"]["code_repos"].append({**self.SHUT, "write": True})
        self.assertEqual(self.put(_card(self.GRANT))[0], 200)
        self.assertNothingDone()

    def test_a_grant_needs_an_approved_unchanged_card(self):
        self.projects["alpha"]["code_repos"].append(dict(self.SHUT))
        swapped = _card()  # io approved an add; the payload became a grant afterwards
        swapped["payload"] = json.dumps(self.GRANT)
        for card in (_card(self.GRANT, status="requested"), _card(self.GRANT, verdict="deny"), _card(self.GRANT, actor_type="agent"),
                     _card(self.GRANT, approver="x@example.test"), swapped):
            self.assertEqual(self.put(card)[0], 403)
            self.assertNothingDone()

    def test_a_grant_that_would_give_more_or_has_no_single_entry_is_refused(self):
        for rows in ([], [self.SHUT, {**self.SHUT, "repo": f"{ORG}/SHUT"}], [{**self.SHUT, "merge_mark": "when_green"}], [{**self.SHUT, "trains": True}]):
            self.projects["alpha"]["code_repos"] = [dict(r) for r in rows]
            status, body = self.put(_card(self.GRANT))
            self.assertEqual(status, 409, rows)
            self.assertTrue(body["error"].startswith("Nothing was changed"), body)
            self.assertNothingDone()
        self.projects["alpha"] = {"project_id": "alpha"}
        self.assertEqual(self.put(_card(self.GRANT))[0], 409)
        self.projects["alpha"] = {"project_id": "alpha", "code_repos": [{**self.SHUT, "repo": "someone-else/shut"}]}
        self.assertEqual(self.put(_card({**self.GRANT, "repo": "someone-else/shut"}))[0], 409)
        self.assertNothingDone()

    def test_a_list_that_changed_meanwhile_is_not_overwritten(self):
        self.projects["alpha"]["code_repos"].append(dict(self.SHUT))
        with mock.patch.object(FakeDdb, "update_item", side_effect=RuntimeError("ConditionalCheckFailed")):
            status, body = self.put(_card(self.GRANT))
        self.assertEqual(status, 409)
        self.assertIn("retry the apply", body["error"])

    def test_a_repository_listed_twice_is_not_added_a_third_time(self):
        self.projects["alpha"]["code_repos"].append({**OLD, "repo": REPO.upper()})
        self.projects["beta"]["code_repos"] = [{**OLD, "repo": REPO}]
        self.assertEqual(self.put(_card())[0], 200)
        self.assertNothingDone()

    def test_a_project_without_a_list_gets_its_first_entry(self):
        self.projects["alpha"] = {"project_id": "alpha"}
        self.assertEqual(self.put(_card())[0], 200)
        self.assertIn("attribute_not_exists(code_repos)", self.ddb.writes[0]["ConditionExpression"])
        self.assertNotIn(":b", self.ddb.writes[0]["ExpressionAttributeValues"])

    def test_an_existing_repository_is_registered_not_created(self):
        self.answers = [(200, {"full_name": REPO, "private": True, "html_url": "u"})]
        status, body = self.put(_card())
        self.assertEqual((status, body["added"]["created"]), (200, False))
        self.assertEqual([c[0] for c in self.calls], ["GET"])
        self.assertEqual(len(self.ddb.writes), 1)

    def test_a_refused_create_registers_nothing(self):
        self.answers = [(404, {}), (403, {"message": "Resource not accessible by integration"})]
        self.assertEqual(self.put(_card())[0], 409)
        self.assertEqual(self.ddb.writes, [])

    def test_a_missing_permission_is_named_in_one_plain_sentence(self):
        """Through the real mint: GitHub answers the token request with 422."""
        body = io.BytesIO(b'{"message": "The permissions requested are not granted to this installation."}')
        refused = urllib.error.HTTPError("u", 422, "x", {}, body)
        auth = sys.modules[lam._ScopedMintRefusedError.__module__]
        with mock.patch.object(lam, "_shared_get_installation_token", auth.get_installation_token), \
             mock.patch.object(lam, "GITHUB_APP_ID", "1"), mock.patch.object(lam, "GITHUB_INSTALLATION_ID", "2"), \
             mock.patch.object(auth, "generate_app_jwt", return_value="jwt"), \
             mock.patch.object(auth.urllib.request, "urlopen", side_effect=refused):
            status, answer = self.put(_card())
        self.assertEqual(status, 409)
        self.assertEqual(answer["error"], 'No repository was added: the Enceladus GitHub App does not have the "Repository creation" permission.')
        self.assertEqual((self.calls, self.ddb.writes), ([], []))

    def test_another_mint_failure_does_not_blame_the_permission(self):
        with mock.patch.object(lam, "_shared_get_installation_token", side_effect=lam._ScopedMintRefusedError("failed (500): x")):
            status, answer = self.put(_card())
        self.assertEqual(status, 502)
        self.assertNotIn("permission", answer["error"])

    def test_a_refused_token_registers_nothing(self):
        with mock.patch.object(lam, "_shared_get_installation_token", side_effect=ValueError("422")):
            self.assertEqual(self.put(_card())[0], 502)
        self.assertEqual((self.calls, self.ddb.writes), ([], []))

    def test_the_card_io_sees(self):
        diff = lam._render_escalation_diff(
            {"project_id": "alpha", "mutation_type": "repo_add", "target_record_id": "ENC-TSK-1", "payload": json.dumps({"repo": REPO})}, {"title": "t"})
        after = diff["after"]["repo_add"]
        self.assertEqual((after["repo"], after["visibility"], after["project"]), (REPO, "private", "alpha"))
        self.assertIs(lam._ESCALATION_APPLIERS["repo_add"], lam._apply_escalation_via_tracker)


if __name__ == "__main__":
    unittest.main()
