#!/usr/bin/env python3
"""ENC-TSK-U07-0V: CI runs in parallel parts and the required check, named CI, is green only when every part succeeded."""

import json
import os
import pathlib
import subprocess
import unittest

import yaml

JOBS = yaml.safe_load((pathlib.Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml").read_text())["jobs"]
GATE = JOBS["ci"]
PARTS = sorted(j for j in JOBS if j.startswith("ci-"))


def run_gate(results):
    needs = json.dumps({name: {"result": result, "outputs": {}} for name, result in results.items()})
    return subprocess.run(["bash", "-eo", "pipefail", "-c", GATE["steps"][0]["run"]], env={**os.environ, "NEEDS": needs},
                          capture_output=True, text=True).returncode


class CiSplit(unittest.TestCase):
    def test_the_required_check_waits_for_every_part_and_always_runs(self):
        self.assertEqual(GATE["name"], "CI")
        self.assertGreaterEqual(len(PARTS), 2)
        self.assertEqual(sorted(GATE["needs"]), PARTS)
        self.assertEqual(GATE["if"], "${{ always() }}")
        self.assertEqual(len(GATE["steps"]), 1, "a new step belongs in a ci-* part, not in the gate job")
        self.assertEqual(GATE["steps"][0]["env"]["NEEDS"], "${{ toJSON(needs) }}")

    def test_no_part_can_be_skipped_or_fail_quietly(self):
        for name in PARTS:
            self.assertNotIn("if", JOBS[name], name)
            self.assertNotIn("continue-on-error", JOBS[name], name)
            for step in JOBS[name]["steps"]:
                self.assertNotIn("continue-on-error", step, f"{name}: {step.get('name')}")

    def test_one_part_that_did_not_succeed_turns_the_check_red(self):
        self.assertEqual(run_gate({p: "success" for p in PARTS}), 0)
        for part in PARTS:
            for result in ("failure", "cancelled", "skipped"):
                self.assertNotEqual(run_gate({**{p: "success" for p in PARTS}, part: result}), 0, f"{part} {result}")
        self.assertNotEqual(run_gate({}), 0)


if __name__ == "__main__":
    unittest.main()
