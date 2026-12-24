#!/usr/bin/env python3
"""The relay's freeze step (E3) stays green on a freeze and still fails on anything else (ENC-TSK-U03-0B).

The step's own shell script is read out of the workflow and run with a stub `gh`, so the test
follows the workflow instead of a copy of it. No network, no credentials.
"""
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "promote-gamma-to-prod-request.yml"
STEP = "- name: Production freeze check"
FROZEN = '{"state": "frozen", "governed_by": "DOC-40D13241DF46"}\n'
OPEN = '{"state": "open", "governed_by": "DOC-40D13241DF46"}\n'


def step_script() -> str:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip().startswith(STEP))
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


class RelayFreezeStepTests(unittest.TestCase):
    def run_step(self, main_marker, gh_stub, tool_source=None):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "tools").mkdir()
            (work / ".github").mkdir()
            (work / "bin").mkdir()
            if tool_source is None:
                shutil.copy(ROOT / "tools" / "production_freeze.py", work / "tools")
            else:
                (work / "tools" / "production_freeze.py").write_text(tool_source)
            (work / ".github" / "production-freeze.json").write_text(main_marker)
            gh = work / "bin" / "gh"
            gh.write_text("#!/usr/bin/env bash\n" + gh_stub + "\n")
            gh.chmod(0o755)
            env = {
                "PATH": f"{work / 'bin'}{os.pathsep}{os.environ['PATH']}",
                "SHA": "0123456789abcdef0123456789abcdef01234567",
                "REPO": "owner/repo",
                "RUNNER_TEMP": str(work / "temp"),
                "GITHUB_OUTPUT": str(work / "output"),
                "GITHUB_STEP_SUMMARY": str(work / "summary"),
            }
            done = subprocess.run(["bash", "-c", step_script()], cwd=work, env=env, capture_output=True, text=True)
            output = (work / "output").read_text() if (work / "output").exists() else ""
            return done.returncode, output

    @staticmethod
    def serves(marker):
        return f"printf '%s' '{marker.strip()}'"

    def test_frozen_ends_green_and_says_frozen(self):
        code, output = self.run_step(FROZEN, self.serves(FROZEN))
        self.assertEqual((code, output), (0, "frozen=true\n"))

    def test_open_says_not_frozen(self):
        code, output = self.run_step(OPEN, self.serves(OPEN))
        self.assertEqual((code, output), (0, "frozen=false\n"))

    def test_api_error_other_than_404_fails(self):
        code, output = self.run_step(FROZEN, "echo 'gh: Server Error (HTTP 500)' >&2; exit 1")
        self.assertNotEqual(code, 0)
        self.assertEqual(output, "")

    def test_crashing_decision_tool_fails(self):
        code, output = self.run_step(FROZEN, self.serves(FROZEN), tool_source="raise SystemExit(2)\n")
        self.assertNotEqual(code, 0)
        self.assertEqual(output, "")

    def test_unreadable_decision_fails(self):
        code, output = self.run_step(FROZEN, self.serves(FROZEN), tool_source="print('not a decision')\n")
        self.assertNotEqual(code, 0)
        self.assertEqual(output, "")


if __name__ == "__main__":
    unittest.main()
