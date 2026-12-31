"""ENC-TSK-U34: filing a repo_add card, and the apply that asks coordination_api. No AWS, no network."""
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared_layer", "python"))
import lambda_function as lf  # noqa: E402

ORG = lf._repo_add_organization()
REPO = f"{ORG}/new-app"
H = lf._ESCALATION_MUTATION_HANDLERS["repo_add"]


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code, error):
    return urllib.error.HTTPError("u", code, "x", {}, io.BytesIO(json.dumps({"error": error}).encode()))


class FilingTests(unittest.TestCase):
    def test_payload(self):
        self.assertEqual(H["validate_payload"]({"repo": REPO}, "task"), "")
        self.assertNotEqual(H["validate_payload"]({"repo": REPO}, "issue"), "")
        self.assertNotEqual(H["validate_payload"]({"repo": REPO, "merge_mark": "when_green"}, "task"), "")

    def test_a_card_that_could_only_fail_is_refused_at_filing(self):
        with mock.patch.object(lf, "_repo_add_registry", return_value={f"{ORG}/old".lower(): {"project_id": "alpha", "entry": {}}}):
            check = lambda repo: H["validate_request"]("alpha", {"repo": repo}, "ENC-SES-1AA")  # noqa: E731
            self.assertEqual(check(REPO), "")
            self.assertIn("already registered", check(f"{ORG}/old"))
            self.assertIn("organization", check("someone-else/new-app"))

    def test_the_requester_cannot_write_the_title_or_hide_from_single_review(self):
        fields = {"candidates": None, "title": "Create private repo", "blastRadius": {"records": 0, "stacks": [], "irreversible": False}}
        self.assertEqual(H["gate_fields"]({"repo": REPO, "private": False}, fields), "")
        self.assertEqual(fields["title"], f"Add PUBLIC repository {REPO}")
        self.assertIs(fields["blastRadius"]["irreversible"], True)
        self.assertIn("candidates", H["gate_fields"]({"repo": REPO}, {"candidates": [{"id": "a", "label": "b"}]}))

    def test_the_write_mark_is_asked_for_a_registered_repository_of_the_same_project(self):
        """ENC-TSK-U28-0W."""
        entry = {"repo": f"{ORG}/old", "read_class": "readable", "write": False}
        with mock.patch.object(lf, "_repo_add_registry", return_value={f"{ORG}/old".lower(): {"project_id": "alpha", "entry": entry}}):
            check = lambda project, repo: H["validate_request"](project, {"repo": repo, "grant_write": True}, "ENC-SES-1AA")  # noqa: E731
            self.assertEqual(check("alpha", f"{ORG}/old"), "")
            self.assertIn("'alpha'", check("beta", f"{ORG}/old"))
            self.assertIn("not registered", check("alpha", REPO))
        fields = {"candidates": None, "title": "x", "blastRadius": None}
        self.assertEqual(H["gate_fields"]({"repo": f"{ORG}/old", "grant_write": True}, fields), "")
        self.assertEqual((fields["title"], fields["blastRadius"]["irreversible"]), (f"Let agents open pull requests in {ORG}/old", False))

    def test_two_socket_waits_fit_in_the_function(self):
        self.assertLess(2 * lf._REPO_ADD_TIMEOUT_SECONDS, 29)

    def test_without_the_module_nothing_is_filed(self):
        with mock.patch.object(lf, "_repo_add", None):
            self.assertIn("not packaged", H["validate_payload"]({"repo": REPO}, "task"))


class FiledCardTests(unittest.TestCase):
    """Through the real request handler: what is stored is what io reads."""

    def _file(self, **extra):
        ddb = mock.MagicMock()
        ddb.get_item.return_value = {"Item": {"record_id": {"S": "task#ENC-TSK-1"}, "item_id": {"S": "ENC-TSK-1"}, "sync_version": {"N": "3"}}}
        body = {"mutation_type": "repo_add", "target_record_id": "ENC-TSK-1", "payload": {"repo": REPO, "private": False},
                "justification": "the task needs it", "requested_by": {"session_id": "ENC-SES-1AA"}, **extra}
        with mock.patch.object(lf, "_get_ddb", return_value=ddb), mock.patch.object(lf, "_get_project_prefix", return_value="ENC"), \
             mock.patch.object(lf, "_next_record_id", return_value="ENC-ESC-901"), mock.patch.object(lf, "_notify_escalation_event"), \
             mock.patch.object(lf, "_repo_add_registry", return_value={}):
            resp = lf._handle_escalation_request("alpha", body)
        return resp["statusCode"], [c.kwargs["Item"] for c in ddb.put_item.call_args_list]

    def test_the_stored_card_carries_the_servers_title_and_mark(self):
        status, items = self._file(title="Create private repo", blastRadius={"records": 0, "stacks": [], "irreversible": False})
        self.assertEqual((status, len(items)), (201, 1))
        self.assertEqual(items[0]["title"]["S"], f"Add PUBLIC repository {REPO}")
        self.assertIs(json.loads(items[0]["blastRadius"]["S"])["irreversible"], True)

    def test_a_card_with_candidates_is_never_filed(self):
        self.assertEqual(self._file(candidates=[{"id": "a", "label": "b"}]), (400, []))


class ApplyTests(unittest.TestCase):
    CARD = {"item_id": "ENC-ESC-900", "payload": json.dumps({"repo": REPO})}

    def _apply(self, *answers, keys=("k1", "k2")):
        self.sent = []

        def urlopen(req, timeout=None):
            self.sent.append(req)
            answer = answers[len(self.sent) - 1]
            if isinstance(answer, Exception):
                raise answer
            return _Resp(json.dumps(answer).encode())

        with mock.patch.object(lf, "_gov_hash_keys", return_value=list(keys)), \
             mock.patch.object(lf.urllib.request, "urlopen", urlopen):
            return H["apply"]("alpha", self.CARD, {})

    def test_sends_only_the_card_id_to_the_projects_own_route(self):
        out = self._apply({"added": {"repo": REPO, "created": True}})
        self.assertEqual(out["repo_add"]["repo"], REPO)
        req = self.sent[0]
        self.assertEqual((req.get_method(), json.loads(req.data)), ("PUT", {"escalation_id": "ENC-ESC-900"}))
        self.assertTrue(req.full_url.endswith("/api/v1/coordination/projects/alpha/code-repos"))
        self.assertNotIn("amazonaws", req.full_url)

    def test_another_key_is_tried_only_after_a_401(self):
        self._apply(_http_error(401, "no"), {"added": {"repo": REPO}})
        self.assertEqual(len(self.sent), 2)
        with self.assertRaisesRegex(ValueError, "not approved"):
            self._apply(_http_error(403, "not approved"), {"added": {"repo": REPO}})
        self.assertEqual(len(self.sent), 1)

    def test_the_missing_permission_sentence_reaches_the_card_as_it_is(self):
        said = 'No repository was added: the Enceladus GitHub App does not have the "Repository creation" permission.'
        with self.assertRaises(ValueError) as ctx:
            self._apply(_http_error(409, said))
        self.assertEqual(str(ctx.exception), said)

    def test_no_confirmation_is_a_failure(self):
        for answer in ({}, {"added": None}, {"added": {}}):
            with self.assertRaises(ValueError):
                self._apply(answer)
        with self.assertRaises(ValueError):
            self._apply(keys=())


if __name__ == "__main__":
    unittest.main()
