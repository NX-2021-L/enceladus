"""Tests for tools/surgical_fix.py (ENC-TSK-T84-0X): pure decisions, then real temp git repositories for the scenarios."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import surgical_fix as S  # noqa: E402

DOC = "DOC-C0438CF9D67C"
GOOD_BRANCH = "surgical/ENC-TSK-T84-0X-fix-widget"
FN = "backend/lambda/widget/lambda_function.py"


def facts(**over):
    base = {
        "head_ref": GOOD_BRANCH, "base_ref": "main",
        "body": f"Fix widget.\n\nGoverned by {DOC}. Task ENC-TSK-T84-0X.\ngamma_commit: {'a' * 40}\nCCI-{'b' * 32}\n",
        "marker_text": json.dumps({"governed_by": DOC}),
        "commits": ["c1"], "files": [FN], "gamma_on_v4main": True, "gamma_files": [FN, "other.py"], "v4main_commits": [],
    }
    base.update(over)
    return base


class DecideTests(unittest.TestCase):
    def test_good_fix_passes(self):
        r = S.decide(facts())
        self.assertTrue(r["pass"], r)
        self.assertTrue(r["applies"])

    def test_other_heads_are_not_touched(self):
        for ref in ("agent/x", "auto/promote-v4main-to-main-abcd1234", "surgicalx/ENC-TSK-1-a", ""):
            r = S.decide(facts(head_ref=ref, body=""))
            self.assertEqual((r["applies"], r["pass"]), (False, True), ref)

    def test_base_must_be_main(self):
        self.assertFalse(S.decide(facts(base_ref="v4/main"))["pass"])

    def test_no_document_id_in_body(self):
        r = S.decide(facts(body=f"Task ENC-TSK-T84-0X.\ngamma_commit: {'a' * 40}\n"))
        self.assertFalse(r["pass"])
        self.assertTrue(any("governing document" in x for x in r["reasons"]))

    def test_a_different_document_id_is_not_enough(self):
        r = S.decide(facts(body=f"DOC-000000000000 ENC-TSK-T84-0X\ngamma_commit: {'a' * 40}\n"))
        self.assertFalse(r["pass"])

    def test_no_task_id_in_body(self):
        r = S.decide(facts(body=f"{DOC}\ngamma_commit: {'a' * 40}\n"))
        self.assertTrue(any("does not name the task" in x for x in r["reasons"]))

    def test_task_id_prefix_of_another_id_is_not_a_match(self):
        r = S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X9\ngamma_commit: {'a' * 40}\n"))
        self.assertTrue(any("does not name the task" in x for x in r["reasons"]))

    def test_no_gamma_commit_line(self):
        r = S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X\n"))
        self.assertTrue(any("one to 5" in x for x in r["reasons"]), r)

    def test_two_distinct_gamma_commit_lines_pass_when_together_they_cover(self):
        r = S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X\ngamma_commit: {'a' * 40}\ngamma_commit: {'c' * 40}\n"))
        self.assertTrue(r["pass"], r)

    def test_a_repeated_gamma_commit_line_is_refused(self):
        r = S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X\ngamma_commit: {'a' * 40}\ngamma_commit: {'a' * 40}\n"))
        self.assertFalse(r["pass"])
        self.assertTrue(any("repeats" in x for x in r["reasons"]), r)

    def test_five_gamma_commit_lines_pass_and_six_are_refused(self):
        five = "".join(f"gamma_commit: {c * 40}\n" for c in "abcde")
        self.assertTrue(S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X\n{five}"))["pass"])
        six = five + f"gamma_commit: {'f' * 40}\n"
        r = S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X\n{six}"))
        self.assertFalse(r["pass"])
        self.assertTrue(any("found 6" in x for x in r["reasons"]), r)

    def test_short_or_upper_case_gamma_commit(self):
        for bad in ("a" * 39, "A" * 40, "g" * 40):
            r = S.decide(facts(body=f"{DOC} ENC-TSK-T84-0X\ngamma_commit: {bad}\n"))
            self.assertFalse(r["pass"], bad)

    def test_bad_branch_name(self):
        for ref in ("surgical/fix-it", "surgical/enc-tsk-1-x", "surgical/ENC-TSK-T84-0X"):
            self.assertFalse(S.decide(facts(head_ref=ref))["pass"], ref)

    def test_gamma_not_on_v4main(self):
        self.assertFalse(S.decide(facts(gamma_on_v4main=False))["pass"])

    def test_gamma_does_not_touch_every_path(self):
        r = S.decide(facts(files=[FN, "backend/lambda/widget/extra.py"]))
        self.assertTrue(any("do not touch" in x for x in r["reasons"]))

    def test_v4main_history_in_the_branch(self):
        r = S.decide(facts(v4main_commits=["c1"]))
        self.assertTrue(any("merged into the fix branch" in x for x in r["reasons"]))

    def test_limits(self):
        self.assertTrue(S.decide(facts(commits=[str(i) for i in range(S.MAX_COMMITS)]))["pass"])
        self.assertFalse(S.decide(facts(commits=[str(i) for i in range(S.MAX_COMMITS + 1)]))["pass"])
        many = [f"backend/lambda/w/f{i}.py" for i in range(S.MAX_FILES)]
        self.assertTrue(S.decide(facts(files=many, gamma_files=many))["pass"])
        more = many + ["backend/lambda/w/extra.py"]
        self.assertFalse(S.decide(facts(files=more, gamma_files=more))["pass"])

    def test_empty_change_fails(self):
        self.assertFalse(S.decide(facts(files=[]))["pass"])
        self.assertFalse(S.decide(facts(commits=[]))["pass"])

    def test_forbidden_paths(self):
        for path in (".github/workflows/ci.yml", ".github/workflows/x/y.yml", ".github/production-freeze.json", S.MARKER_PATH):
            r = S.decide(facts(files=[path], gamma_files=[path]))
            self.assertTrue(any("forbidden" in x for x in r["reasons"]), path)

    def test_marker_missing_or_malformed_fails_closed(self):
        for text in (None, "", "not json", "[]", json.dumps({}), json.dumps({"governed_by": "nope"})):
            self.assertFalse(S.decide(facts(marker_text=text))["pass"], repr(text))

    def test_a_missing_fact_fails_closed(self):
        for key in ("commits", "files", "gamma_on_v4main", "gamma_files", "v4main_commits", "body", "base_ref"):
            f = facts()
            f[key] = None
            self.assertFalse(S.decide(f)["pass"], key)
            f2 = facts()
            del f2[key]
            self.assertFalse(S.decide(f2)["pass"], key)


class Bootstrap(unittest.TestCase):
    """While main has no tools/surgical_fix.py the check passes with a notice; once it has the tool nothing is relaxed."""

    def test_main_without_the_tool_passes_whatever_else_is_wrong(self):
        r = S.decide({"head_ref": GOOD_BRANCH, "main_has_tool": False, "base_ref": "v4/main", "body": "", "files": [".github/workflows/x.yml"]})
        self.assertTrue(r["pass"])
        self.assertTrue(r["bootstrap"])
        self.assertEqual(r["reasons"], [S.BOOTSTRAP_NOTICE])
        self.assertIn("main has no surgical tool yet", S.BOOTSTRAP_NOTICE)

    def test_only_an_explicit_false_is_a_bootstrap(self):
        for value in (True, None):
            f = facts(main_has_tool=value, files=[".github/workflows/x.yml"], gamma_files=[".github/workflows/x.yml"])
            r = S.decide(f)
            self.assertFalse(r["pass"], value)
            self.assertNotIn("bootstrap", r)
        f = facts(files=[".github/workflows/x.yml"], gamma_files=[".github/workflows/x.yml"])  # the key absent
        self.assertFalse(S.decide(f)["pass"])

    def test_every_refusal_stays_once_main_has_the_tool(self):
        for override in ({"base_ref": "v4/main"}, {"marker_text": None}, {"gamma_on_v4main": False}, {"v4main_commits": ["c"]},
                         {"files": [".github/workflows/ci.yml"], "gamma_files": [".github/workflows/ci.yml"]}):
            self.assertFalse(S.decide(facts(main_has_tool=True, **override))["pass"], override)

    def test_a_non_surgical_head_is_untouched_either_way(self):
        self.assertEqual(S.decide({"head_ref": "agent/x", "main_has_tool": False})["applies"], False)


def run(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout.strip()


def commit(cwd, path, text, msg):
    p = Path(cwd) / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    run(cwd, "add", path)
    run(cwd, "commit", "-q", "-m", msg)
    return run(cwd, "rev-parse", "HEAD")


class GitScenarios(unittest.TestCase):
    """The tool's own CLI against a scratch repository: main (production), v4/main (gamma) and fix branches."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        run(self.dir, "init", "-q", "-b", "main")
        commit(self.dir, S.MARKER_PATH, json.dumps({"governed_by": DOC}), "marker")
        commit(self.dir, S.TOOL_PATH, "# the tool, installed on main\n", "main has the surgical tool")
        commit(self.dir, FN, "v1\n", "widget v1")
        self.base = run(self.dir, "rev-parse", "HEAD")
        # gamma: the same fix on v4/main
        run(self.dir, "checkout", "-q", "-b", "v4/main")
        self.gamma = commit(self.dir, FN, "v2\n", "widget v2 (gamma)")
        commit(self.dir, "docs/gamma-only.md", "x\n", "gamma only")
        run(self.dir, "checkout", "-q", "main")

    def tearDown(self):
        self.tmp.cleanup()

    def body(self, doc=True, gamma="GAMMA", task=True, extra=""):
        g = self.gamma if gamma == "GAMMA" else gamma
        lines = ["Fix widget."]
        if doc:
            lines.append(f"Governed by {DOC}.")
        if task:
            lines.append("Task ENC-TSK-T84-0X.")
        if g:
            lines.append(f"gamma_commit: {g}")
        lines.append(extra)
        return "\n".join(lines) + "\n"

    def check(self, body, head="HEAD", head_ref=GOOD_BRANCH, base_ref="main"):
        bf = Path(self.dir) / "body.txt"
        bf.write_text(body)
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                code = S.main(["check", "--head-ref", head_ref, "--base-ref", base_ref, "--head-rev", head,
                               "--main-rev", "main", "--v4-rev", "v4/main", "--body-file", str(bf)])
            return code, json.loads(out.getvalue())
        finally:
            os.chdir(cwd)

    def branch(self, name="fix"):
        run(self.dir, "checkout", "-q", "-b", name, "main")

    def test_good_fix(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        code, r = self.check(self.body())
        self.assertEqual((code, r["pass"]), (0, True), r)

    def test_no_document_id(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        code, r = self.check(self.body(doc=False))
        self.assertEqual(code, 1)
        self.assertTrue(any("governing document" in x for x in r["reasons"]))

    def test_no_gamma_commit(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        code, r = self.check(self.body(gamma=""))
        self.assertEqual(code, 1)
        self.assertTrue(any("one to 5" in x for x in r["reasons"]))

    def test_gamma_commit_not_on_v4main(self):
        self.branch()
        stray = commit(self.dir, FN, "v2\n", "the fix")  # on the fix branch only
        code, r = self.check(self.body(gamma=stray))
        self.assertEqual(code, 1)
        self.assertTrue(any("not an ancestor of origin/v4/main" in x for x in r["reasons"]))

    def _gamma_merge(self, path, text, name):
        """a merged pull request on v4/main: a merge commit whose first-parent diff is the file it brought."""
        run(self.dir, "checkout", "-q", "v4/main")
        run(self.dir, "checkout", "-q", "-b", name)
        commit(self.dir, path, text, f"{name} change")
        run(self.dir, "checkout", "-q", "v4/main")
        run(self.dir, "merge", "-q", "--no-ff", "-m", f"Merge pull request {name}", name)
        sha = run(self.dir, "rev-parse", "HEAD")
        run(self.dir, "checkout", "-q", "main")
        return sha

    def test_several_gamma_merges_together_cover_every_path(self):
        a = self._gamma_merge("backend/lambda/a/lambda_function.py", "a2\n", "pr-a")
        b = self._gamma_merge("backend/lambda/b/lambda_function.py", "b2\n", "pr-b")
        self.branch()
        commit(self.dir, "backend/lambda/a/lambda_function.py", "a2\n", "fix a")
        commit(self.dir, "backend/lambda/b/lambda_function.py", "b2\n", "fix b")
        body = self.body(gamma="", extra=f"gamma_commit: {a}\ngamma_commit: {b}")
        code, r = self.check(body)
        self.assertEqual((code, r["pass"]), (0, True), r)
        # one of them alone is not enough
        code, r = self.check(self.body(gamma=a))
        self.assertEqual(code, 1)
        self.assertTrue(any("do not touch" in x for x in r["reasons"]), r)

    def test_a_path_covered_by_none_of_several_is_refused(self):
        a = self._gamma_merge("backend/lambda/a/lambda_function.py", "a2\n", "pr-a")
        b = self._gamma_merge("backend/lambda/b/lambda_function.py", "b2\n", "pr-b")
        self.branch()
        commit(self.dir, "backend/lambda/a/lambda_function.py", "a2\n", "fix a")
        commit(self.dir, "backend/lambda/c/lambda_function.py", "c2\n", "fix c, never on gamma")
        code, r = self.check(self.body(gamma="", extra=f"gamma_commit: {a}\ngamma_commit: {b}"))
        self.assertEqual(code, 1)
        self.assertTrue(any("backend/lambda/c/lambda_function.py" in x for x in r["reasons"]), r)

    def test_one_of_several_gamma_commits_not_on_v4main_is_refused(self):
        a = self._gamma_merge("backend/lambda/a/lambda_function.py", "a2\n", "pr-a")
        self.branch()
        stray = commit(self.dir, "backend/lambda/a/lambda_function.py", "a2\n", "fix a")
        code, r = self.check(self.body(gamma="", extra=f"gamma_commit: {a}\ngamma_commit: {stray}"))
        self.assertEqual(code, 1)
        self.assertTrue(any("not an ancestor" in x for x in r["reasons"]), r)

    def test_six_gamma_lines_are_refused_by_the_cli(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        lines = "\n".join(f"gamma_commit: {c * 40}" for c in "abcdef")
        code, r = self.check(self.body(gamma="", extra=lines))
        self.assertEqual(code, 1)
        self.assertTrue(any("found 6" in x for x in r["reasons"]), r)

    def test_a_repeated_gamma_line_is_refused_by_the_cli(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        code, r = self.check(self.body(extra=f"gamma_commit: {self.gamma}"))
        self.assertEqual(code, 1)
        self.assertTrue(any("repeats" in x for x in r["reasons"]), r)

    def test_gamma_commit_unknown_object(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        code, r = self.check(self.body(gamma="f" * 40))
        self.assertEqual(code, 1)

    def test_path_the_gamma_commit_does_not_touch(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        commit(self.dir, "backend/lambda/widget/other.py", "y\n", "also another file")
        code, r = self.check(self.body())
        self.assertEqual(code, 1)
        self.assertTrue(any("do not touch" in x for x in r["reasons"]))

    def test_v4main_merged_into_the_branch(self):
        self.branch()
        commit(self.dir, FN, "v2\n", "the fix")
        run(self.dir, "merge", "-q", "--no-edit", "-X", "ours", "v4/main")
        code, r = self.check(self.body())
        self.assertEqual(code, 1)
        self.assertTrue(any("merged into the fix branch" in x for x in r["reasons"]), r)

    def test_workflow_file_in_the_diff(self):
        run(self.dir, "checkout", "-q", "v4/main")
        wf = commit(self.dir, ".github/workflows/x.yml", "name: x\n", "wf on gamma")
        run(self.dir, "checkout", "-q", "main")
        self.branch()
        commit(self.dir, ".github/workflows/x.yml", "name: x\n", "the fix")
        code, r = self.check(self.body(gamma=wf))
        self.assertEqual(code, 1)
        self.assertTrue(any("forbidden" in x for x in r["reasons"]))

    def test_too_many_files(self):
        run(self.dir, "checkout", "-q", "v4/main")
        for i in range(S.MAX_FILES + 1):
            p = Path(self.dir) / f"backend/lambda/w/f{i}.py"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x\n")
        run(self.dir, "add", "-A")
        run(self.dir, "commit", "-q", "-m", "many files on gamma")
        big = run(self.dir, "rev-parse", "HEAD")
        run(self.dir, "checkout", "-q", "main")
        self.branch()
        for i in range(S.MAX_FILES + 1):
            p = Path(self.dir) / f"backend/lambda/w/f{i}.py"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x\n")
        run(self.dir, "add", "-A")
        run(self.dir, "commit", "-q", "-m", "the fix")
        code, r = self.check(self.body(gamma=big))
        self.assertEqual(code, 1)
        self.assertTrue(any("exceed the limit" in x for x in r["reasons"]))

    def test_too_many_commits(self):
        self.branch()
        for i in range(S.MAX_COMMITS + 1):
            commit(self.dir, FN, f"v{i}\n", f"c{i}")
        commit(self.dir, FN, "v2\n", "last")
        code, r = self.check(self.body())
        self.assertEqual(code, 1)

    def test_marker_missing_on_main_fails_closed(self):
        run(self.dir, "checkout", "-q", "-b", "nomarker", self.base + "^")  # before the marker commit? marker is the first commit
        run(self.dir, "rm", "-q", S.MARKER_PATH)
        run(self.dir, "commit", "-q", "-m", "no marker")
        run(self.dir, "branch", "-f", "main", "nomarker")
        run(self.dir, "checkout", "-q", "main")
        code, r = self.check(self.body(), head="main")
        self.assertEqual(code, 1)

    def test_unreadable_revision_fails_closed(self):
        code, r = self.check(self.body(), head="no-such-rev")
        self.assertEqual(code, 1)

    def test_unreadable_body_file(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = S.main(["check", "--head-ref", GOOD_BRANCH, "--base-ref", "main", "--head-rev", "HEAD",
                           "--main-rev", "main", "--v4-rev", "v4/main", "--body-file", "/nonexistent/body"])
        self.assertEqual(code, 1)

    def test_main_without_the_tool_passes_with_the_notice_from_the_cli(self):
        run(self.dir, "rm", "-q", S.TOOL_PATH)
        run(self.dir, "commit", "-q", "-m", "main loses the tool (the state before the bootstrap)")
        self.branch()
        commit(self.dir, ".github/workflows/x.yml", "name: x\n", "a release with workflow files and no document")
        code, r = self.check("no document, no gamma line\n")
        self.assertEqual((code, r["pass"], r.get("bootstrap")), (0, True, True), r)

    def test_non_surgical_head_passes_untouched(self):
        code, r = self.check("", head_ref="agent/anything")
        self.assertEqual((code, r["applies"]), (0, False))


if __name__ == "__main__":
    unittest.main()
