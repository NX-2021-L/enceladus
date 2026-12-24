"""Tests for tools/production_freeze.py (DOC-40D13241DF46 section 6)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools import production_freeze as pf  # noqa: E402

PROMOTE = "auto/promote-v4main-to-main-abcd1234"


def marker(state: str) -> str:
    return json.dumps({"state": state, "governed_by": pf.DOC_ID})


class PromoteRule(unittest.TestCase):
    def frozen(self, base, head, ref=PROMOTE):
        return pf.decide_promote(ref, base, head)["frozen"]

    def test_both_frozen_fails(self):
        self.assertTrue(self.frozen(marker("frozen"), marker("frozen")))

    def test_promote_that_first_carries_frozen_passes(self):
        self.assertFalse(self.frozen(marker("open"), marker("frozen")))
        self.assertFalse(self.frozen(None, marker("frozen")))  # base missing = open

    def test_cutover_promote_with_open_head_passes_on_frozen_base(self):
        self.assertFalse(self.frozen(marker("frozen"), marker("open")))

    def test_open_open_and_missing_missing_pass(self):
        self.assertFalse(self.frozen(marker("open"), marker("open")))
        self.assertFalse(self.frozen(None, None))
        self.assertFalse(self.frozen(None, marker("open")))
        self.assertFalse(self.frozen(marker("open"), None))

    def test_missing_on_head_while_base_frozen_fails(self):
        self.assertTrue(self.frozen(marker("frozen"), None))

    def test_malformed_or_unreadable_on_either_side_fails(self):
        bad = ("{not json", "[]", "", json.dumps({"state": "thawed", "governed_by": pf.DOC_ID}),
               json.dumps({"state": "open"}))
        for b in bad:
            self.assertTrue(self.frozen(marker("frozen"), b), b)   # malformed head, frozen base
            self.assertTrue(self.frozen(marker("open"), b), b)     # malformed head, open base
            self.assertTrue(self.frozen(None, b), b)               # malformed head, missing base
            self.assertTrue(self.frozen(b, marker("open")), b)     # malformed base, good open head
            self.assertTrue(self.frozen(b, marker("frozen")), b)
            self.assertTrue(self.frozen(b, None), b)

    def test_other_head_branches_are_not_touched(self):
        """Channel X and every other head into main pass this check, whatever the markers say."""
        bad = "{oops"
        for ref in ("agent/ENC-TSK-1-x", "hotfix/ENC-TSK-9-surgical", "auto/sync-main-to-v4main-1", "v4/main",
                    "hotfix/promote", "auto/promote-v4main-to-main"):  # last one lacks the trailing '-'
            for base, head in ((marker("frozen"), marker("frozen")), (marker("frozen"), None),
                               (bad, bad), (None, bad)):
                self.assertFalse(self.frozen(base, head, ref), (ref, base, head))


class FlipRule(unittest.TestCase):
    M = pf.MARKER_PATH

    def ok(self, base, head, body="", files=None):
        return pf.decide_flip(base, head, body, [self.M] if files is None else files)["ok"]

    def test_unchanged_needs_nothing(self):
        for files in ([], ["a.py"], [self.M, "a.py"]):
            self.assertTrue(self.ok(marker("open"), marker("open"), "", files))
            self.assertTrue(self.ok(marker("frozen"), marker("frozen"), "", files))

    def test_creating_the_file_with_state_open_is_allowed_with_other_files(self):
        self.assertTrue(self.ok(None, marker("open"), "", [self.M, "tools/x.py", ".github/workflows/y.yml"]))
        self.assertTrue(self.ok(None, None, "", ["tools/x.py"]))

    def test_state_change_needs_doc_in_body(self):
        self.assertFalse(self.ok(marker("open"), marker("frozen")))
        self.assertFalse(self.ok(marker("frozen"), marker("open"), "no id here"))
        self.assertTrue(self.ok(marker("open"), marker("frozen"), f"per {pf.DOC_ID}"))
        self.assertTrue(self.ok(marker("frozen"), marker("open"), pf.DOC_ID))
        self.assertTrue(self.ok(None, marker("frozen"), pf.DOC_ID))  # missing means open, so this is a change, alone

    def test_state_change_must_be_alone_in_its_pull_request(self):
        for base, head in ((marker("open"), marker("frozen")), (marker("frozen"), marker("open")),
                           (marker("frozen"), None), (None, marker("frozen"))):
            self.assertFalse(self.ok(base, head, pf.DOC_ID, [self.M, "README.md"]), (base, head))
            self.assertFalse(self.ok(base, head, pf.DOC_ID, ["README.md"]), (base, head))  # marker not in list
            self.assertTrue(self.ok(base, head, pf.DOC_ID, [self.M]), (base, head))

    def test_missing_file_list_fails_a_state_change(self):
        self.assertFalse(pf.decide_flip(marker("open"), marker("frozen"), pf.DOC_ID, None)["ok"])

    def test_other_doc_id_is_not_enough(self):
        self.assertFalse(self.ok(marker("open"), marker("frozen"), "DOC-3E8A49AA7305"))

    def test_malformed_head_always_fails(self):
        self.assertFalse(self.ok(marker("open"), "oops", pf.DOC_ID))

    def test_repairing_a_malformed_base_is_a_change_and_must_be_alone(self):
        self.assertFalse(self.ok("garbage", marker("open"), pf.DOC_ID, [self.M, "a"]))
        self.assertTrue(self.ok("garbage", marker("open"), pf.DOC_ID, [self.M]))


class FlipGit(unittest.TestCase):
    """Real temp repos: the flip is judged against the merge base, not the base tip."""

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.cwd = os.getcwd()
        os.chdir(self.d.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")

    def tearDown(self):
        os.chdir(self.cwd)
        self.d.cleanup()

    def git(self, *a):
        return subprocess.run(["git", *a], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, files, msg="c"):
        for path, text in files.items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                Path(path).unlink()
            else:
                Path(path).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    def test_stale_open_branch_does_not_look_like_a_flip_once_base_is_frozen(self):
        self.commit({pf.MARKER_PATH: marker("open"), "a.txt": "1"})
        self.git("checkout", "-q", "-b", "old")
        self.commit({"b.txt": "work"})  # unrelated change; marker still says open
        self.git("checkout", "-q", "main")
        self.commit({pf.MARKER_PATH: marker("frozen")})  # base moved to frozen, alone
        res = pf.decide_flip_git("main", "old", "")
        self.assertTrue(res["ok"], res)
        # the naive tip-vs-head comparison would have called it frozen -> open
        self.assertFalse(pf.decide_flip(marker("frozen"), marker("open"), "", ["b.txt"])["ok"])

    def test_own_flip_is_judged_alone_and_needs_the_doc(self):
        self.commit({pf.MARKER_PATH: marker("open")})
        self.git("checkout", "-q", "-b", "flip")
        self.commit({pf.MARKER_PATH: marker("frozen")})
        self.assertFalse(pf.decide_flip_git("main", "flip", "")["ok"])
        self.assertTrue(pf.decide_flip_git("main", "flip", pf.DOC_ID)["ok"])
        self.git("checkout", "-q", "-b", "flip2", "main")
        self.commit({pf.MARKER_PATH: marker("frozen"), "x.txt": "1"})
        self.assertFalse(pf.decide_flip_git("main", "flip2", pf.DOC_ID)["ok"])

    def test_creating_the_file_open_with_other_files_is_allowed(self):
        self.commit({"a.txt": "1"})
        self.git("checkout", "-q", "-b", "create")
        self.commit({pf.MARKER_PATH: marker("open"), "tools/x.py": "1"})
        self.assertTrue(pf.decide_flip_git("main", "create", "")["ok"])

    def test_unknown_revision_raises(self):
        self.commit({"a.txt": "1"})
        with self.assertRaises(RuntimeError):
            pf.decide_flip_git("main", "deadbeef" * 5, "")
        self.assertEqual(pf.main(["flip-git", "--base-rev", "main", "--head-rev", "nope", "--body-file", "/dev/null"]), 1)


class Cli(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = pf.main(argv)
        return code, out.getvalue()

    def test_files_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            base, head, body, files = Path(d, "b"), Path(d, "h"), Path(d, "body"), Path(d, "files")
            base.write_text(marker("frozen"))
            head.write_text(marker("frozen"))
            body.write_text("x")
            files.write_text(pf.MARKER_PATH + "\n")
            args = ["promote", "--head-ref", PROMOTE, "--base-file", str(base), "--head-file", str(head)]
            self.assertEqual(self.run_cli(args)[0], 0)  # relay mode: reports, does not fail
            self.assertEqual(self.run_cli(args + ["--fail-if-frozen"])[0], 1)
            head.unlink()  # missing head on a frozen base = fail
            self.assertEqual(self.run_cli(args + ["--fail-if-frozen"])[0], 1)
            head.write_text(marker("open"))
            self.assertEqual(self.run_cli(args + ["--fail-if-frozen"])[0], 0)
            flip = ["flip", "--base-file", str(base), "--head-file", str(head), "--body-file", str(body),
                    "--changed-files", str(files)]
            self.assertEqual(self.run_cli(flip)[0], 1)  # body lacks the doc id
            body.write_text(pf.DOC_ID)
            self.assertEqual(self.run_cli(flip)[0], 0)
            files.write_text(pf.MARKER_PATH + "\nREADME.md\n")
            self.assertEqual(self.run_cli(flip)[0], 1)  # not alone

    def test_committed_marker_is_valid(self):
        text = (Path(__file__).resolve().parent.parent / pf.MARKER_PATH).read_text()
        self.assertIn(pf.parse_marker(text)[0], (pf.OPEN, pf.FROZEN))


class MarkerPathIsNotDeployable(unittest.TestCase):
    """The marker must never start a Gen2 run or trip the promote preflight (ENC-ISS-927)."""

    def test_not_a_deployable_prefix(self):
        from tools.promote_preflight import DEPLOYABLE_PATH_PREFIXES
        self.assertFalse(pf.MARKER_PATH.startswith(DEPLOYABLE_PATH_PREFIXES))

    def test_not_cross_cutting_or_extra_source(self):
        from tools import compute_affected_targets as cat
        for pat in cat.CROSS_CUTTING_PATTERNS:
            self.assertIsNone(pat.search(pf.MARKER_PATH), pat.pattern)
        self.assertIsNone(cat.LAMBDA_DIR_RE.match(pf.MARKER_PATH))

    def test_not_in_any_workflow_push_paths(self):
        import fnmatch
        import yaml
        root = Path(__file__).resolve().parent.parent / ".github" / "workflows"
        for wf in sorted(root.glob("*.yml")):
            doc = yaml.safe_load(wf.read_text())
            on = doc.get("on", doc.get(True)) or {}
            push = on.get("push") if isinstance(on, dict) else None
            for pattern in (push or {}).get("paths", []) or []:
                glob = pattern.replace("**", "*")
                self.assertFalse(fnmatch.fnmatch(pf.MARKER_PATH, glob), f"{wf.name}: {pattern}")


ROOT = Path(__file__).resolve().parent.parent
FROZEN = json.dumps({"state": "frozen", "governed_by": pf.DOC_ID})
OPEN = json.dumps({"state": "open", "governed_by": pf.DOC_ID})


def _step(workflow, name_prefix):
    import yaml
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text())
    for job in doc["jobs"].values():
        for st in job.get("steps", []):
            if str(st.get("name", "")).startswith(name_prefix):
                return st, job
    raise AssertionError(f"{workflow}: no step {name_prefix!r}")


class OutputContract(unittest.TestCase):
    """The tool writes exactly one JSON object to stdout in every mode; annotations go to stderr."""

    def run_cli(self, *args):
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "production_freeze.py"), *args], capture_output=True, text=True)
        return proc

    def files(self, base, head):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        b, h = Path(d.name) / "base.json", Path(d.name) / "head.json"
        if base is not None:
            b.write_text(base)
        if head is not None:
            h.write_text(head)
        return str(b), str(h)

    def test_frozen_promote_prints_one_json_line_and_the_notice_on_stderr(self):
        b, h = self.files(FROZEN, FROZEN)
        for extra in ([], ["--fail-if-frozen"]):
            proc = self.run_cli("promote", "--head-ref", pf.PROMOTE_PREFIX + "abcd1234", "--base-file", b, "--head-file", h, *extra)
            self.assertEqual(len(proc.stdout.strip().splitlines()), 1, proc.stdout)
            self.assertTrue(json.loads(proc.stdout)["frozen"])
            self.assertIn("::notice::", proc.stderr)
            self.assertNotIn("::notice::", proc.stdout)
            self.assertEqual(proc.returncode, 1 if extra else 0)

    def test_flip_modes_keep_errors_off_stdout(self):
        b, h = self.files(OPEN, FROZEN)
        body = Path(b).parent / "body.txt"
        body.write_text("no document named")
        changed = Path(b).parent / "changed.txt"
        changed.write_text(pf.MARKER_PATH + "\n")
        proc = self.run_cli("flip", "--base-file", b, "--head-file", h, "--body-file", str(body), "--changed-files", str(changed))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(len(proc.stdout.strip().splitlines()), 1)
        self.assertFalse(json.loads(proc.stdout)["ok"])
        self.assertIn("::error::", proc.stderr)


class RelayFreezeStep(unittest.TestCase):
    """Run the relay's real E3 step script with stub gh: both markers frozen must end green, frozen=true, PR step skipped."""

    def run_step(self, base_marker, head_marker):
        step, _ = _step("promote-gamma-to-prod-request.yml", "Production freeze check")
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        work = Path(d.name) / "work"
        (work / "tools").mkdir(parents=True)
        (work / ".github").mkdir()
        (work / "tools" / "production_freeze.py").write_text((ROOT / "tools" / "production_freeze.py").read_text())
        if base_marker is not None:
            (work / ".github" / "production-freeze.json").write_text(base_marker)
        bin_dir = Path(d.name) / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        if head_marker is None:
            gh.write_text("#!/bin/sh\necho 'gh: Not Found (HTTP 404)' >&2\nexit 1\n")
        else:
            gh.write_text("#!/bin/sh\ncat <<'EOF'\n" + head_marker + "\nEOF\n")
        gh.chmod(0o755)
        out, summary, tmp = Path(d.name) / "out.txt", Path(d.name) / "summary.md", Path(d.name) / "tmp"
        tmp.mkdir()
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", GITHUB_OUTPUT=str(out), GITHUB_STEP_SUMMARY=str(summary),
                   RUNNER_TEMP=str(tmp), SHA="0123456789abcdef0123456789abcdef01234567", REPO="o/r", GH_TOKEN="x")
        out.write_text("")
        summary.write_text("")
        proc = subprocess.run(["bash", "-c", step["run"]], cwd=work, env=env, capture_output=True, text=True)
        return proc, out.read_text(), summary.read_text()

    def pr_step_skipped(self, output_text):
        pr_step, _ = _step("promote-gamma-to-prod-request.yml", "Open promote PR")
        self.assertEqual(pr_step["if"], "steps.freeze.outputs.frozen != 'true'")
        return "frozen=true" in output_text  # the if above is false exactly when the output is 'true'

    def test_both_markers_frozen_is_green_frozen_and_skips_the_pr_step(self):
        proc, out, summary = self.run_step(FROZEN, FROZEN)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("frozen=true", out)
        self.assertIn("Promotion frozen", summary)
        self.assertTrue(self.pr_step_skipped(out))

    def test_frozen_main_and_missing_head_marker_is_also_frozen_and_green(self):
        proc, out, _ = self.run_step(FROZEN, None)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("frozen=true", out)

    def test_both_open_opens_the_pr_step(self):
        proc, out, summary = self.run_step(OPEN, OPEN)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("frozen=false", out)
        self.assertNotIn("Promotion frozen", summary)
        self.assertFalse(self.pr_step_skipped(out))

    def test_cutover_promote_frozen_main_open_head_passes(self):
        proc, out, _ = self.run_step(FROZEN, OPEN)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("frozen=false", out)

    def test_unreadable_marker_fails_closed_as_frozen(self):
        proc, out, _ = self.run_step("not json", OPEN)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("frozen=true", out)


class GateFreezeStepDoesNotParseStdout(unittest.TestCase):
    """E2 (pr-commit-gate.yml) was never affected: it does not capture the tool's stdout, it relies on --fail-if-frozen."""

    def test_e2_step_shape(self):
        step, _ = _step("pr-commit-gate.yml", "Production freeze check (DOC-40D13241DF46 E2)")
        run = step["run"]
        self.assertIn("--fail-if-frozen", run)
        self.assertNotIn("$(python3", run)
        self.assertNotIn("json.load", run)
        self.assertNotIn("| python3", run)

    def test_e2_exit_code_is_the_tools_exit_code_when_frozen(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        b, h = Path(d.name) / "b.json", Path(d.name) / "h.json"
        b.write_text(FROZEN)
        h.write_text(FROZEN)
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "production_freeze.py"), "promote", "--head-ref",
                               pf.PROMOTE_PREFIX + "abcd1234", "--base-file", str(b), "--head-file", str(h), "--fail-if-frozen"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
