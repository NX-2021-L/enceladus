"""Tests for tools/check_environment_names.py (ENC-TSK-T84)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_environment_names as C  # noqa: E402


def repo(files, entries):
    d = tempfile.TemporaryDirectory()
    root = Path(d.name)
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    (root / "tools").mkdir(exist_ok=True)
    (root / C.ALLOWLIST_PATH).write_text(json.dumps({"entries": entries}))
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    return d, root


def run(files, entries):
    d, root = repo(files, entries)
    try:
        found = C.hits(root, C.tracked_files(root))
        return C.evaluate(found, C.load_allowlist(root))[0]
    finally:
        d.cleanup()


class Guard(unittest.TestCase):
    def test_clean_repo_passes(self):
        self.assertEqual(run({"a.yml": "environment: prod\nenvironment: gamma\n"}, []), [])

    def test_each_old_spelling_fails(self):
        for token in ("v3-prod", "v4-gamma", "v4-prod", "V3Prod", "V4Gamma", "V4Prod", "v3_prod", "v4_gamma", "v4_prod"):
            problems = run({"a.yml": f"x: {token}\n"}, [])
            self.assertEqual(len(problems), 1, token)

    def test_v3_production_is_not_a_hit(self):
        self.assertEqual(run({"a.md": "see docs/v3-production-lock.md and v3_production_carryover\n"}, []), [])

    def test_allow_list_entry_with_reason_passes(self):
        entry = {"path": "a.yml", "contains": "V4Gamma", "reason": "physical role name"}
        self.assertEqual(run({"a.yml": "role: GitHubActions-V4Gamma-DeployRole\n"}, [entry]), [])

    def test_entry_without_reason_fails(self):
        entry = {"path": "a.yml", "contains": "V4Gamma", "reason": " "}
        self.assertTrue(run({"a.yml": "role: GitHubActions-V4Gamma-DeployRole\n"}, [entry]))

    def test_entry_matching_nothing_is_stale(self):
        entry = {"path": "a.yml", "contains": "V4Gamma", "reason": "r"}
        problems = run({"a.yml": "environment: prod\n"}, [entry])
        self.assertTrue(any("stale" in p for p in problems))

    def test_entry_for_another_file_does_not_cover(self):
        entry = {"path": "b.yml", "contains": "V4Gamma", "reason": "r"}
        problems = run({"a.yml": "x: V4Gamma\n", "b.yml": "y: V4Gamma\n"}, [entry])
        self.assertEqual(len([p for p in problems if p.startswith("a.yml")]), 1)

    def test_glob_path_entry(self):
        entry = {"path": "docs/*", "contains": "v3-prod", "reason": "history"}
        self.assertEqual(run({"docs/x/y.md": "v3-prod\n"}, [entry]), [])

    def test_the_guard_and_allow_list_are_not_scanned(self):
        self.assertEqual(run({"tools/check_environment_names.py": "v3-prod\n"}, []), [])


class RealRepository(unittest.TestCase):
    def test_zero_outside_the_allow_list(self):
        found = C.hits(C.ROOT, C.tracked_files(C.ROOT))
        problems, _ = C.evaluate(found, C.load_allowlist(C.ROOT))
        self.assertEqual(problems, [])

    def test_every_entry_has_a_reason(self):
        for e in C.load_allowlist(C.ROOT):
            self.assertTrue(e["reason"].strip(), e)


if __name__ == "__main__":
    unittest.main()
