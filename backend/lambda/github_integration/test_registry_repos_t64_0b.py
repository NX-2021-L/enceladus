"""test_registry_repos_t64_0b.py -- ENC-TSK-T64-0B (BRD DOC-DAA271DB76AF 5.2, D-17).

github_integration computes the repos it accepts from the repo registry, not from ALLOWED_REPOS:
the webhook accepts an event from a registered (readable) repo other than enceladus and drops one
from an unregistered repo, and the deploy gate handlers run for the gate repo only.

No AWS and no network: the registry is built in memory from project items.

Run: python3 -m pytest backend/lambda/github_integration/test_registry_repos_t64_0b.py -q
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")
os.environ.pop("ALLOWED_REPOS", None)  # nothing here may depend on it

_spec = importlib.util.spec_from_file_location("github_integration_t64_0b", os.path.join(HERE, "lambda_function.py"))
gi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gi)

from enceladus_shared import code_repos  # noqa: E402

ENC, FIN, RO, NANA, OTHER = (
    "NX-2021-L/enceladus",
    "NX-2021-L/finance",
    "NX-2021-L/readonly-repo",
    "NX-2021-L/nana",
    "NX-2021-L/unregistered",
)


def _reset_cache():
    gi._registry_cache.update({"at": 0.0, "value": None, "failed_at": None})


def _registry():
    items = [
        {"project_id": "enceladus", "code_repos": [{"repo": ENC, "read_class": "readable", "write": True}]},
        {"project_id": "finance", "code_repos": [{"repo": FIN, "read_class": "readable", "write": True}]},
        {"project_id": "ro", "code_repos": [{"repo": RO, "read_class": "readable", "write": False}]},
        {"project_id": "mom", "code_repos": [
            {"repo": NANA, "read_class": "excluded", "write": True, "tied_to_other_people": True}]},
    ]
    return code_repos.build_registry(items)


class AcceptedSetFromTheRegistry(unittest.TestCase):
    def setUp(self):
        self._p = patch.object(gi, "_load_registry", return_value=_registry())
        self._p.start()

    def tearDown(self):
        self._p.stop()

    def test_events_need_a_readable_registered_repo(self):
        self.assertTrue(gi._repo_accepted(FIN, "event"))
        self.assertTrue(gi._repo_accepted(RO, "event"))
        self.assertFalse(gi._repo_accepted(NANA, "event"), "an excluded repo's payloads are content")
        self.assertFalse(gi._repo_accepted(OTHER, "event"), "unclassified fails closed")

    def test_writes_need_the_write_flag(self):
        self.assertTrue(gi._repo_accepted(FIN, "write"))
        self.assertTrue(gi._repo_accepted(NANA, "write"), "write is independent of the read class (D-28)")
        self.assertFalse(gi._repo_accepted(RO, "write"))
        self.assertFalse(gi._repo_accepted(OTHER, "write"))

    def test_reads_need_readable_or_writable(self):
        self.assertTrue(gi._repo_accepted(RO, "read"))
        self.assertTrue(gi._repo_accepted(NANA, "read"))
        self.assertFalse(gi._repo_accepted(OTHER, "read"))

    def test_case_is_not_significant_and_junk_is_refused(self):
        self.assertTrue(gi._repo_accepted("nx-2021-l/FINANCE", "event"))
        for junk in ("", "finance", "NX-2021-L/finance/extra", "../x"):
            self.assertFalse(gi._repo_accepted(junk, "event"), junk)


class RegistryUnavailable(unittest.TestCase):
    def test_gate_repo_still_accepted_and_others_refused(self):
        with patch.object(gi, "_load_registry", return_value=None):
            self.assertTrue(gi._repo_accepted(ENC, "event"))
            self.assertTrue(gi._repo_accepted(ENC, "write"))
            self.assertFalse(gi._repo_accepted(FIN, "event"))

    def test_empty_registry_accepts_the_gate_repo_only(self):
        with patch.object(gi, "_load_registry", return_value={}):
            self.assertTrue(gi._repo_accepted(ENC, "read"))
            self.assertFalse(gi._repo_accepted(FIN, "read"))

    def test_loader_falls_back_to_the_last_copy_then_none(self):
        _reset_cache()
        with patch.object(gi._code_repos, "load_registry", side_effect=RuntimeError("boom")), \
             patch.object(gi, "logger") as log:
            self.assertIsNone(gi._load_registry())
            rendered = " ".join(str(a) for c in log.warning.call_args_list for a in c[0])
            self.assertIn("RuntimeError", rendered)
            self.assertNotIn("boom", rendered, "log the error class, not its text")
        gi._registry_cache["failed_at"] = -1e9  # the failure window has passed
        good = _registry()
        with patch.object(gi._code_repos, "load_registry", return_value=good):
            self.assertIs(gi._load_registry(), good)
        gi._registry_cache["at"] = -1e9  # expired
        with patch.object(gi._code_repos, "load_registry", side_effect=RuntimeError("boom")):
            self.assertIs(gi._load_registry(), good)
        _reset_cache()

    def test_a_failed_read_is_remembered_for_the_window_and_logged_once(self):
        _reset_cache()
        with patch.object(gi._code_repos, "load_registry", side_effect=PermissionError("denied")) as load, \
             patch.object(gi, "logger") as log:
            for _ in range(50):  # a busy evening of webhook deliveries from other repos
                self.assertIsNone(gi._load_registry())
                self.assertFalse(gi._repo_accepted(FIN, "event"))
                self.assertTrue(gi._repo_accepted(ENC, "event"))
        self.assertEqual(load.call_count, 1, "one denied call per window")
        self.assertEqual(log.warning.call_count, 1, "one warning per window")
        # the window passes: one more attempt, and a success clears the failure
        gi._registry_cache["failed_at"] = -1e9
        good = _registry()
        with patch.object(gi._code_repos, "load_registry", return_value=good) as load:
            self.assertIs(gi._load_registry(), good)
            self.assertTrue(gi._repo_accepted(FIN, "event"))
        self.assertEqual(load.call_count, 1)
        self.assertIsNone(gi._registry_cache["failed_at"])
        _reset_cache()

    def test_a_failure_keeps_serving_the_last_copy_through_the_window(self):
        _reset_cache()
        good = _registry()
        with patch.object(gi._code_repos, "load_registry", return_value=good):
            gi._load_registry()
        gi._registry_cache["at"] = -1e9  # the copy is stale
        with patch.object(gi._code_repos, "load_registry", side_effect=RuntimeError("x")) as load:
            for _ in range(5):
                self.assertIs(gi._load_registry(), good)
        self.assertEqual(load.call_count, 1)
        _reset_cache()

    def test_loader_caches_for_the_ttl(self):
        _reset_cache()
        with patch.object(gi._code_repos, "load_registry", return_value=_registry()) as load:
            gi._load_registry()
            gi._load_registry()
        self.assertEqual(load.call_count, 1)
        _reset_cache()


def _event(gh_event: str, repo: str, extra=None):
    payload = {"action": "opened", "repository": {"full_name": repo}}
    payload.update(extra or {})
    return {
        "headers": {"x-github-event": gh_event, "x-github-delivery": "d-1"},
        "body": json.dumps(payload),
    }


class WebhookUsesTheRegistry(unittest.TestCase):
    def setUp(self):
        self._ps = [
            patch.object(gi, "_load_registry", return_value=_registry()),
            patch.object(gi, "_verify_webhook_signature", return_value=True),
        ]
        for p in self._ps:
            p.start()

    def tearDown(self):
        for p in self._ps:
            p.stop()

    def _reason(self, ev):
        return json.loads(gi._handle_webhook(ev)["body"])

    def test_registered_repo_other_than_enceladus_is_accepted(self):
        # An issues event with no linked record is accepted past the repo filter and then reports that.
        body = self._reason(_event("issues", FIN, {"issue": {"body": "", "number": 7}}))
        self.assertEqual(body.get("reason"), "no_linked_record")

    def test_unregistered_and_excluded_repos_are_dropped(self):
        for repo in (OTHER, NANA):
            body = self._reason(_event("issues", repo, {"issue": {"body": "", "number": 7}}))
            self.assertEqual(body.get("reason"), "repo_not_allowed", repo)
            self.assertFalse(body.get("processed"))

    def test_deploy_gate_handlers_never_run_for_another_registered_repo(self):
        with patch.object(gi, "_webhook_pull_request") as pr, patch.object(gi, "_webhook_workflow_run") as wr:
            for gh_event in ("pull_request", "workflow_run"):
                body = self._reason(_event(gh_event, FIN))
                self.assertEqual(body.get("reason"), "gate_repo_only")
        pr.assert_not_called()
        wr.assert_not_called()

    def test_deploy_gate_handlers_still_run_for_the_gate_repo(self):
        ok = {"statusCode": 200, "body": "{}"}
        with patch.object(gi, "_webhook_pull_request", return_value=ok) as pr, \
             patch.object(gi, "_webhook_workflow_run", return_value=ok) as wr:
            self._reason(_event("pull_request", ENC))
            self._reason(_event("workflow_run", ENC))
        pr.assert_called_once()
        wr.assert_called_once()


class NothingReadsAllowedRepos(unittest.TestCase):
    def test_no_module_attribute_and_no_environment_read(self):
        self.assertFalse(hasattr(gi, "ALLOWED_REPOS"))
        with open(os.path.join(HERE, "lambda_function.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn('environ.get("ALLOWED_REPOS"', src)
        self.assertNotIn("environ['ALLOWED_REPOS']", src)

    def test_table_name_follows_the_plane(self):
        self.assertIn(gi.PROJECTS_TABLE, ("projects", "projects-gamma"))

    def test_code_repos_is_vendored_from_its_one_source(self):
        with open(os.path.join(HERE, ".build_extras"), encoding="utf-8") as fh:
            lines = [l.strip() for l in fh if l.strip() and not l.startswith("#")]
        self.assertIn("backend/lambda/shared_layer/python/enceladus_shared/code_repos.py", lines)


if __name__ == "__main__":
    unittest.main()
