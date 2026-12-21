"""Unit tests for tools/v4main_drift.py (ENC-ISS-927), against real temp git repos."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools import v4main_drift as drift  # noqa: E402

LAMBDA = "backend/lambda/feed_query/lambda_function.py"


class V4MainDriftTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")
        self.commit(LAMBDA, "v1\n")
        self.git("branch", "v4")

    def git(self, *args):
        subprocess.run(["git", *args], check=True, capture_output=True, text=True)

    def commit(self, path, content, branch=None):
        if branch:
            self.git("checkout", "-q", branch)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", path)

    def guard(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = drift.main(["guard", "--main-ref", "main", "--v4-ref", "v4"])
        return code, out.getvalue()

    def paths(self):
        return drift.drifted_paths("main", "v4")

    def test_level_branches_pass(self):
        self.assertEqual(self.paths(), [])
        self.assertEqual(self.guard()[0], 0)

    def test_main_ahead_with_lambda_change_blocks(self):
        self.commit(LAMBDA, "v2\n", "main")
        code, out = self.guard()
        self.assertEqual(code, 1)
        self.assertIn(LAMBDA, out)

    def test_diverged_v4_still_blocks(self):
        self.commit(LAMBDA, "v2\n", "main")
        self.commit("backend/lambda/other/x.py", "gamma\n", "v4")
        self.assertEqual(self.paths(), [LAMBDA])
        self.assertEqual(self.guard()[0], 1)

    def test_v4_only_work_is_not_drift(self):
        self.commit(LAMBDA, "gamma\n", "v4")
        self.assertEqual(self.paths(), [])

    def test_promote_merge_commit_is_not_drift(self):
        self.commit(LAMBDA, "gamma\n", "v4")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "promote", "v4")
        self.assertEqual(self.paths(), [])
        self.assertEqual(self.guard()[0], 0)

    def test_docs_only_drift_is_reported_but_does_not_block(self):
        self.commit("docs/a.md", "x\n", "main")
        self.assertEqual(self.paths(), ["docs/a.md"])
        self.assertEqual(self.guard()[0], 0)

    def test_change_already_ported_is_not_drift(self):
        self.commit(LAMBDA, "v2\n", "main")
        self.commit(LAMBDA, "v2\n", "v4")
        self.assertEqual(self.paths(), [])

    def test_deletion_and_rename_on_main_are_drift(self):
        self.git("checkout", "-q", "main")
        self.git("mv", LAMBDA, "moved.py")
        self.git("commit", "-q", "-m", "move")
        self.assertEqual(self.paths(), [LAMBDA, "moved.py"])
        self.assertEqual(self.guard()[0], 1)

    def test_synced_by_merge_passes(self):
        self.commit(LAMBDA, "v2\n", "main")
        self.git("checkout", "-q", "v4")
        self.git("merge", "-q", "--no-ff", "-m", "sync", "main")
        self.assertEqual(self.guard()[0], 0)

    def test_unknown_ref_fails_closed(self):
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            self.assertEqual(drift.main(["guard", "--main-ref", "nope", "--v4-ref", "v4"]), 1)


if __name__ == "__main__":
    unittest.main()
