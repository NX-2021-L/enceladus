"""test_code_repos.py -- the repo registry resolver (ENC-TSK-T64-0A, BRD DOC-DAA271DB76AF 5.2).

Run:
    python3 -m unittest discover -s backend/lambda/shared_layer -p 'test_code_repos.py' -v
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "python"))

from enceladus_shared import code_repos as cr  # noqa: E402


def _entry(repo="acme/alpha", **kw):
    e = {"repo": repo, "read_class": "readable", "write": True}
    e.update(kw)
    return e


class ValidateEntryTests(unittest.TestCase):
    def test_minimal_entry_normalizes(self):
        entry, errs = cr.validate_entry(_entry("https://github.com/acme/alpha.git"))
        self.assertEqual(errs, [])
        self.assertEqual(entry["repo"], "acme/alpha")
        self.assertIs(entry["tied_to_other_people"], False)
        self.assertNotIn("merge_mark", entry)

    def test_unknown_field_and_bad_values_refused(self):
        for bad in (
            _entry(extra=1),
            _entry(read_class="open"),
            _entry(write="yes"),
            _entry(merge_mark="always"),
            _entry(repo="not-a-repo"),
            _entry(default_ref="bad ref"),
            _entry(tied_to_other_people="no"),
        ):
            entry, errs = cr.validate_entry(bad)
            self.assertIsNone(entry)
            self.assertTrue(errs)

    def test_readable_mark_on_flagged_entry_needs_scan_run_id(self):
        entry, errs = cr.validate_entry(_entry(tied_to_other_people=True))
        self.assertIsNone(entry)
        self.assertEqual(errs[0]["code"], cr.SCAN_REQUIRED_CODE)
        self.assertIn("io's rule", errs[0]["message"])

    def test_readable_mark_on_flagged_entry_passes_with_scan_run_id(self):
        entry, errs = cr.validate_entry(_entry(tied_to_other_people=True, scan_run_id="scan-2026-12-23.1"))
        self.assertEqual(errs, [])
        self.assertEqual(entry["scan_run_id"], "scan-2026-12-23.1")

    def test_excluded_flagged_entry_needs_no_scan_and_keeps_write_flag(self):
        entry, errs = cr.validate_entry(_entry(read_class="excluded", tied_to_other_people=True))
        self.assertEqual(errs, [])
        self.assertTrue(entry["write"])  # D-28: write is independent of the read class

    def test_duplicate_repo_in_one_list(self):
        out, errs = cr.validate_entries([_entry("Acme/Alpha"), _entry("acme/alpha")])
        self.assertEqual(out, [])
        self.assertEqual(errs[0]["code"], "DUPLICATE_REPO")


class ResolverTests(unittest.TestCase):
    def setUp(self):
        self.projects = [
            {"project_id": "parent", "repo": "acme/legacy"},          # single field only
            {"project_id": "child", "parent": "parent"},               # no repo of its own
            {"project_id": "alpha", "parent": "parent", "code_repos": [_entry("acme/alpha")]},
            {"project_id": "people", "code_repos": [
                _entry("acme/people", read_class="excluded", tied_to_other_people=True)]},
        ]
        self.reg = cr.build_registry(self.projects)

    def test_no_parent_or_child_fallback(self):
        self.assertEqual(cr.project_entries(self.projects[0]), [])  # the single repo field is not read
        self.assertEqual(cr.project_entries(self.projects[1]), [])  # a child of a project with a repo
        self.assertEqual([e["repo"] for e in cr.project_entries(self.projects[2])], ["acme/alpha"])

    def test_unclassified_fails_closed(self):
        self.assertEqual(cr.classify(self.reg, "acme/legacy"), "unclassified")
        self.assertFalse(cr.may_read(self.reg, "acme/legacy"))
        self.assertFalse(cr.may_write(self.reg, "acme/legacy"))
        self.assertFalse(cr.may_read(self.reg, "garbage"))

    def test_classes_and_sets(self):
        self.assertTrue(cr.may_read(self.reg, "ACME/alpha"))
        self.assertEqual(cr.classify(self.reg, "acme/people"), "excluded")
        self.assertFalse(cr.may_read(self.reg, "acme/people"))
        self.assertTrue(cr.may_write(self.reg, "acme/people"))
        self.assertEqual(cr.readable_repos(self.reg), ["acme/alpha"])
        self.assertEqual(cr.writable_repos(self.reg), ["acme/alpha", "acme/people"])

    def test_a_repo_on_two_projects_has_no_home(self):
        reg = cr.build_registry([
            {"project_id": "a", "code_repos": [_entry("acme/x")]},
            {"project_id": "b", "code_repos": [_entry("acme/x")]},
        ])
        self.assertEqual(cr.classify(reg, "acme/x"), "unclassified")

    def test_damaged_stored_entry_is_dropped(self):
        item = {"project_id": "p", "code_repos": [{"repo": "acme/ok", "read_class": "readable", "write": True},
                                                  {"repo": "acme/bad", "read_class": "readable",
                                                   "write": True, "tied_to_other_people": True}]}
        self.assertEqual([e["repo"] for e in cr.project_entries(item)], ["acme/ok"])

    def test_effective_merge_mark_defaults_to_io_word(self):
        self.assertEqual(cr.effective_merge_mark({}), "io_word")
        self.assertEqual(cr.effective_merge_mark({"merge_mark": "when_green"}), "when_green")

    def test_refusal_text_names_the_rule_not_inability(self):
        text = cr.excluded_refusal("acme/people")
        self.assertIn("excluded by io's rule", text)
        self.assertNotIn("cannot", text)


class PlanSeedTests(unittest.TestCase):
    def _row(self, pid, **kw):
        return {"project_id": pid, "entry": _entry(**kw)}

    def test_plan_groups_by_project(self):
        plan, errs = cr.plan_seed([self._row("a", repo="o/a"), self._row("b", repo="o/b"), self._row("b", repo="o/c")],
                                  ["a", "b"], {})
        self.assertEqual(errs, [])
        self.assertEqual({k: len(v) for k, v in plan.items()}, {"a": 1, "b": 2})

    def test_refused_when_already_seeded(self):
        reg = cr.build_registry([{"project_id": "a", "code_repos": [_entry("o/a")]}])
        plan, errs = cr.plan_seed([self._row("a", repo="o/z")], ["a"], reg)
        self.assertEqual((plan, errs[0]["code"]), ({}, "ALREADY_SEEDED"))

    def test_unknown_project_and_flagged_readable_refuse_everything(self):
        plan, errs = cr.plan_seed(
            [self._row("a", repo="o/a"), self._row("ghost", repo="o/g"),
             self._row("a", repo="o/p", tied_to_other_people=True)],
            ["a"], {})
        self.assertEqual(plan, {})
        self.assertEqual({e["code"] for e in errs}, {"PROJECT_NOT_FOUND", cr.SCAN_REQUIRED_CODE})

    def test_same_repo_under_two_projects(self):
        plan, errs = cr.plan_seed([self._row("a", repo="o/a"), self._row("b", repo="o/a")], ["a", "b"], {})
        self.assertEqual(plan, {})
        self.assertEqual(errs[0]["code"], "DUPLICATE_REPO")


class ModuleShapeTests(unittest.TestCase):
    def test_module_imports_no_aws_at_import_time(self):
        src = open(cr.__file__, encoding="utf-8").read().split("# DynamoDB helpers")[0]
        self.assertNotIn("import boto3", src)
        self.assertNotIn("from boto3", src)


class TrainsMarkTests(unittest.TestCase):
    """ENC-TSK-V46: off everywhere until io marks the entry; never on for enceladus."""

    def _on(self, **kw):
        entry, errs = cr.validate_entry(_entry(**kw))
        self.assertEqual(errs, [])
        return cr.trains_enabled(entry)

    def test_off_when_absent_false_or_unknown(self):
        self.assertFalse(self._on())
        self.assertFalse(self._on(trains=False))
        self.assertFalse(cr.trains_enabled(None))
        self.assertFalse(cr.trains_enabled({}))
        self.assertFalse(cr.trains_enabled({"repo": "acme/alpha", "write": True, "trains": "true"}))

    def test_on_only_with_the_mark_and_the_write_flag(self):
        self.assertTrue(self._on(trains=True))
        self.assertFalse(self._on(trains=True, write=False))

    def test_enceladus_refuses_whatever_the_mark_says(self):
        for name in ("NX-2021-L/enceladus", "nx-2021-l/ENCELADUS", "https://github.com/NX-2021-L/enceladus.git"):
            self.assertFalse(self._on(repo=name, trains=True), name)

    def test_a_mark_that_is_not_a_boolean_is_refused(self):
        for bad in ("true", 1, "on", []):
            entry, errs = cr.validate_entry(_entry(trains=bad))
            self.assertIsNone(entry)
            self.assertEqual(errs[0]["pointer"], "/entries/0/trains")

    def test_the_mark_survives_the_stored_record(self):
        reg = cr.build_registry([{"project_id": "p", "code_repos": [_entry(trains=True), _entry("acme/beta")]}])
        self.assertTrue(cr.trains_enabled(cr.lookup(reg, "ACME/alpha")["entry"]))
        self.assertFalse(cr.trains_enabled(cr.lookup(reg, "acme/beta")["entry"]))
        self.assertNotIn("trains", cr.lookup(reg, "acme/beta")["entry"])  # an unmarked entry is stored as before

    def test_no_agent_path_sets_the_mark(self):
        from enceladus_shared import repo_add
        self.assertNotIn("trains", repo_add.PAYLOAD_FIELDS)
        self.assertNotEqual(repo_add.validate_payload({"repo": "acme/alpha", "trains": True}), "")
        self.assertNotIn("trains", repo_add.registry_entry({"repo": "acme/alpha", "trains": True}, "acme/alpha"))
        for value in (True, False):
            plan, problems = cr.plan_seed([{"project_id": "p", "entry": _entry(trains=value)}], ["p"], {})
            self.assertEqual(plan, {})
            self.assertEqual(problems[0]["pointer"], "/seed/0/entry/trains")


if __name__ == "__main__":
    unittest.main()
