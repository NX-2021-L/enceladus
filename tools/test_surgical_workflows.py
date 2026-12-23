"""Guard for the surgical fix path (ENC-TSK-T84-0X): the workflow files this path adds or changes may only START the
existing production run, which stops at the v3-prod Environment for io's approval in the GitHub UI.

Fails if any of them contains an `environment` key, AWS credentials (configure-aws-credentials) or an `id-token`
permission, or dispatches anything other than _deploy.yml with target v3-prod (and pr-commit-gate.yml, which only
reports a check). ci.yml holds other jobs with such keys, so only the step this task added is checked there.
"""
import re
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
WHOLE_FILES = ("surgical-fix-request.yml", "promote-merged-dispatch.yml", "pr-commit-gate.yml")
CI_STEP = "Surgical fix decision tool and workflow guard (ENC-TSK-T84-0X)"
ALLOWED_DISPATCH = {"_deploy.yml", "pr-commit-gate.yml"}
_DISPATCH_RE = re.compile(r"/actions/workflows/([^/\s\"']+)/dispatches")


def load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text())


def walk(node):
    """Yield (key, value) for every mapping entry, depth first."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield k, v
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def run_blocks(doc):
    for key, value in walk(doc):
        if key == "run" and isinstance(value, str):
            yield value


def ci_step():
    doc = load("ci.yml")
    steps = [s for job in doc["jobs"].values() for s in (job.get("steps") or []) if s.get("name") == CI_STEP]
    return steps[0] if len(steps) == 1 else None


class SurgicalWorkflowGuard(unittest.TestCase):
    def docs(self):
        out = {n: load(n) for n in WHOLE_FILES}
        step = ci_step()
        self.assertIsNotNone(step, f"ci.yml must carry exactly one step named {CI_STEP!r}")
        out["ci.yml (the added step)"] = step
        return out

    def test_no_environment_key(self):
        for name, doc in self.docs().items():
            self.assertNotIn("environment", [k for k, _ in walk(doc)], name)

    def test_no_aws_credentials_and_no_id_token(self):
        for name, doc in self.docs().items():
            for k, v in walk(doc):
                self.assertNotEqual(k, "id-token", name)
                if k == "uses":
                    self.assertNotIn("configure-aws-credentials", str(v), name)
            blob = yaml.safe_dump(doc)
            self.assertNotIn("configure-aws-credentials", blob, name)
            self.assertNotIn("id-token", blob, name)
            self.assertNotIn("AWS_ACCESS_KEY_ID", blob, name)

    def test_dispatches_only_the_gated_run_and_the_gate(self):
        for name, doc in self.docs().items():
            for block in run_blocks(doc):
                for target in _DISPATCH_RE.findall(block):
                    self.assertIn(target, ALLOWED_DISPATCH, f"{name} dispatches {target}")
                    if target == "_deploy.yml":
                        self.assertIn("inputs[target_environment]=v3-prod", block, name)
                        self.assertNotIn("target_environment]=v4-gamma", block, name)
                self.assertNotIn("gh workflow run", block, name)
                self.assertNotIn("repository_dispatch", block, name)

    def test_request_workflow_never_dispatches_the_deploy(self):
        for block in run_blocks(load("surgical-fix-request.yml")):
            self.assertNotIn("_deploy.yml", block)

    def test_request_workflow_permissions_are_minimal(self):
        doc = load("surgical-fix-request.yml")
        self.assertEqual(doc["permissions"], {"contents": "read", "pull-requests": "write", "actions": "write"})
        for job in doc["jobs"].values():
            self.assertNotIn("permissions", job)

    def test_request_workflow_triggers_only_on_surgical_pushes(self):
        doc = load("surgical-fix-request.yml")
        on = doc.get("on", doc.get(True))
        self.assertEqual(list(on), ["push"])
        self.assertEqual(on["push"]["branches"], ["surgical/**"])

    def test_surgical_dispatch_job(self):
        job = load("promote-merged-dispatch.yml")["jobs"]["dispatch-surgical"]
        self.assertEqual(job["permissions"], {"actions": "write", "contents": "read"})
        self.assertIn("startsWith(github.event.pull_request.head.ref, 'surgical/')", job["if"])
        self.assertIn("head.repo.full_name == github.repository", job["if"])
        blocks = list(run_blocks(job))
        self.assertTrue(any("_deploy.yml" in b for b in blocks))
        for b in blocks:
            self.assertNotIn("gamma_sha", b.replace("gamma_sha empty", ""), "gamma_sha must stay empty (not passed)")

    def test_promote_job_is_still_promote_only(self):
        job = load("promote-merged-dispatch.yml")["jobs"]["dispatch"]
        self.assertIn("startsWith(github.event.pull_request.head.ref, 'auto/promote-v4main-to-main-')", job["if"])
        self.assertNotIn("surgical", job["if"])

    def test_the_gate_class_runs_mains_copy_and_is_not_cci_exempt(self):
        text = (WORKFLOWS / "pr-commit-gate.yml").read_text()
        self.assertIn('git show "origin/main:tools/surgical_fix.py"', text)
        doc = load("pr-commit-gate.yml")
        steps = doc["jobs"]["commit-gate"]["steps"]
        for s in steps:
            if s.get("name", "").startswith(("Extract commit-complete-id", "Validate commit-complete-id")):
                self.assertNotIn("surgical", s["if"])


if __name__ == "__main__":
    unittest.main()
