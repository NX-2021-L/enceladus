"""Tests for tools/open_v4main_sync_pr.sh (ENC-ISS-927): real git, stubbed `gh`."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LAMBDA = "backend/lambda/a.py"

# Logs each call; creates refs in the bare origin; lists OPEN_PRS ("number ref" lines).
GH_STUB = """#!/usr/bin/env bash
echo "$*" >> "$GH_LOG"
case "$*" in
  *"/pulls?state=open"*) printf '%s' "$OPEN_PRS" ;;
  *"/git/refs "*)
    for a in "$@"; do case "$a" in ref=*) R="${a#ref=}";; sha=*) S="${a#sha=}";; esac; done
    git --git-dir="$ORIGIN" update-ref "$R" "$S" ;;
  "pr create"*) echo "https://github.com/o/r/pull/99" ;;
esac
"""


class OpenSyncPrTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.origin, self.work, self.log = root / "o.git", root / "w", root / "gh.log"
        (root / "bin").mkdir()
        gh = root / "bin" / "gh"
        gh.write_text(GH_STUB)
        gh.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
            "GH_LOG": str(self.log), "ORIGIN": str(self.origin), "OPEN_PRS": "",
            "GH_TOKEN": "x", "REPO": "o/r", "RUN_ID": "7",
        }
        subprocess.run(["git", "init", "-q", "--bare", str(self.origin)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.work)], check=True)
        self.git("config", "user.email", "human@example.com")
        self.git("config", "user.name", "h")
        self.git("config", "commit.gpgsign", "false")
        self.git("remote", "add", "origin", str(self.origin))
        for name in ("v4main_drift.py", "promote_preflight.py", "open_v4main_sync_pr.sh"):
            dest = self.work / "tools" / name
            dest.parent.mkdir(exist_ok=True)
            dest.write_text((REPO_ROOT / "tools" / name).read_text())
        self.commit(LAMBDA, "v1\n")
        self.git("branch", "v4/main")

    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.work, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, path, text, branch=None):
        if branch:
            self.git("checkout", "-q", branch)
        (self.work / path).parent.mkdir(parents=True, exist_ok=True)
        (self.work / path).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", path)

    def run_script(self, open_prs=""):
        self.git("push", "-q", "origin", "--all")
        self.git("checkout", "-q", "main")
        result = subprocess.run(
            ["bash", "tools/open_v4main_sync_pr.sh"], cwd=self.work,
            env={**self.env, "OPEN_PRS": open_prs}, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return self.log.read_text() if self.log.exists() else ""

    def sync_branch(self):
        self.git("fetch", "-q", "origin")
        return self.git("branch", "-r", "--list", "origin/auto/sync-main-to-v4main-*").strip()

    def contains(self, ancestor, ref):
        return subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor, ref], cwd=self.work
        ).returncode == 0

    def test_level_opens_nothing(self):
        self.assertEqual(self.run_script(), "")

    def test_promote_merge_opens_nothing(self):
        self.commit(LAMBDA, "gamma\n", "v4/main")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "promote", "v4/main")
        self.assertEqual(self.run_script(), "")

    def test_fast_forward_opens_a_ready_pr_at_main_and_never_merges(self):
        self.commit(LAMBDA, "v2\n", "main")
        log = self.run_script()
        self.assertIn("pr create --repo o/r --base v4/main", log)
        self.assertNotIn("--draft", log)  # ENC-TSK-U07-0F: ready, so the desk can merge it
        self.assertIn("pr-commit-gate.yml/dispatches", log)
        self.assertNotIn("pr merge", log)
        self.assertEqual(self.git("rev-parse", self.sync_branch()), self.git("rev-parse", "main"))

    def test_diverged_branch_keeps_both_sides(self):
        self.commit("backend/lambda/b.py", "gamma\n", "v4/main")
        self.commit(LAMBDA, "v2\n", "main")
        self.run_script()
        branch = self.sync_branch()
        self.assertTrue(self.contains("main", branch))
        self.assertTrue(self.contains("v4/main", branch))
        self.assertEqual(self.git("show", f"{branch}:backend/lambda/b.py"), "gamma")

    def test_conflict_falls_back_to_main_and_says_so(self):
        self.commit(LAMBDA, "gamma\n", "v4/main")
        self.commit(LAMBDA, "v2\n", "main")
        log = self.run_script()
        self.assertIn("Needs a hand", log)
        self.assertEqual(self.git("rev-parse", self.sync_branch()), self.git("rev-parse", "main"))

    def test_open_pr_already_carrying_main_is_reused(self):
        self.commit(LAMBDA, "v2\n", "main")
        ref = "auto/sync-main-to-v4main-old"
        self.git("branch", ref)
        self.assertNotIn("pr create", self.run_script(f"5 {ref}\n"))

    def test_older_pr_closed_unless_a_person_committed_to_it(self):
        self.commit(LAMBDA, "v2\n", "main")
        self.git("branch", "auto/sync-main-to-v4main-bot")
        self.git("branch", "auto/sync-main-to-v4main-human")
        self.commit("fix.txt", "x\n", "auto/sync-main-to-v4main-human")
        self.commit(LAMBDA, "v3\n", "main")
        log = self.run_script(
            "5 auto/sync-main-to-v4main-bot\n6 auto/sync-main-to-v4main-human\n"
        )
        self.assertIn("pr close 5", log)
        self.assertNotIn("pr close 6", log)


if __name__ == "__main__":
    unittest.main()
