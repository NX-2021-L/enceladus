#!/usr/bin/env python3
"""ENC-ISS-816 regression test: the UI CDN workflow's plan job has no Environment
gate, so its failed-stack recovery step may delete a gamma stack but never prod.

Extracts the recovery step's script from the workflow and runs it in bash with a
stub `aws` on PATH that records its calls. Hermetic: no network, no AWS.

Run: python3 -m unittest tools.test_ui_cdn_stack_recovery
"""
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOW = (
    Path(__file__).resolve().parents[1]
    / ".github/workflows/cloudformation-ui-cdn-stack-deploy.yml"
)
FAILED_STATES = (
    "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED",
    "CREATE_FAILED",
    "UPDATE_ROLLBACK_FAILED",
    "DELETE_FAILED",
)
AWS_STUB = """#!/usr/bin/env bash
echo "$*" >> "$AWS_CALLS"
if [ "$2" = "describe-stacks" ]; then echo "$STACK_STATUS"; fi
"""


def recovery_script() -> str:
    """Return the `run: |` body of the recovery step (stdlib only, no PyYAML)."""
    match = re.search(
        r"^      - name: Recover a failed/rolled-back stack[^\n]*\n"
        r".*?^        run: \|\n(.*?)(?=^      - name: )",
        WORKFLOW.read_text(encoding="utf-8"),
        re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError("recovery step not found in the UI CDN workflow")
    return textwrap.dedent(match.group(1))


class UiCdnStackRecoveryTests(unittest.TestCase):
    def run_step(self, suffix: str, status: str):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub = root / "aws"
            stub.write_text(AWS_STUB, encoding="utf-8")
            stub.chmod(0o755)
            calls, summary = root / "calls", root / "summary"
            calls.touch()
            summary.touch()
            proc = subprocess.run(
                ["bash", "-c", recovery_script()],
                env={
                    "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                    "AWS_CALLS": str(calls),
                    "AWS_REGION": "us-west-2",
                    "ENVIRONMENT_SUFFIX": suffix,
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "STACK": f"enceladus-ui-cdn{suffix}",
                    "STACK_STATUS": status,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            return proc, calls.read_text(encoding="utf-8"), summary.read_text(encoding="utf-8")

    def test_prod_failed_stack_is_never_deleted(self):
        for status in FAILED_STATES:
            with self.subTest(status=status):
                proc, calls, summary = self.run_step("", status)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertNotIn("delete-stack", calls)
                self.assertIn("::error::Prod stack enceladus-ui-cdn", proc.stdout)
                self.assertIn("Prod stack not deleted", summary)

    def test_gamma_failed_stack_still_self_heals(self):
        for status in FAILED_STATES:
            with self.subTest(status=status):
                proc, calls, _ = self.run_step("-gamma", status)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("cloudformation delete-stack", calls)
                self.assertIn("--stack-name enceladus-ui-cdn-gamma", calls)

    def test_healthy_or_absent_stack_is_left_alone(self):
        for suffix in ("", "-gamma"):
            for status in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "DOES_NOT_EXIST"):
                with self.subTest(suffix=suffix, status=status):
                    proc, calls, _ = self.run_step(suffix, status)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertNotIn("delete-stack", calls)


if __name__ == "__main__":
    unittest.main()
