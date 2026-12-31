"""Guard for the surgical fix path (ENC-TSK-T84-0X): the workflow files this path adds or changes may only START the
existing production run, which stops at the prod Environment for io's approval in the GitHub UI.

Fails if any of them contains an `environment` key, AWS credentials (configure-aws-credentials) or an `id-token`
permission, or dispatches anything other than _deploy.yml with target prod (and pr-commit-gate.yml, which only
reports a check). ci.yml holds other jobs with such keys, so only the step this task added is checked there.

PrCommitGateScope (ENC-TSK-U28-0M) runs the step of pr-commit-gate.yml that asks the checkout service, with a
stand-in for curl: which answers of the component scope check pass the gate and which fail it. No network.
"""
import json
import os
import re
import subprocess
import tempfile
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
                        self.assertIn("inputs[target_environment]=prod", block, name)
                        self.assertNotIn("target_environment]=gamma", block, name)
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

    def test_bootstrap_notice_in_the_gate_step_and_the_request_workflow(self):
        notice = "main has no surgical tool yet: nothing to check, this pull request installs it"
        for name in ("pr-commit-gate.yml", "surgical-fix-request.yml"):
            text = (WORKFLOWS / name).read_text()
            self.assertIn(notice, text, name)
            # the bootstrap branch exits 0, it does not fall through to the tool and does not fail
            i = text.index(notice)
            self.assertIn("exit 0", text[i:i + 160], name)
            self.assertNotIn("exit 1", text[max(0, i - 160):i + 160], name)

    def test_the_gate_class_runs_mains_copy_and_is_not_cci_exempt(self):
        text = (WORKFLOWS / "pr-commit-gate.yml").read_text()
        self.assertIn('git show "origin/main:tools/surgical_fix.py"', text)
        doc = load("pr-commit-gate.yml")
        steps = doc["jobs"]["commit-gate"]["steps"]
        for s in steps:
            if s.get("name", "").startswith(("Extract commit-complete-id", "Validate commit-complete-id")):
                self.assertNotIn("surgical", s["if"])


class PrCommitGateScope(unittest.TestCase):
    """The step's own shell, run as GitHub runs it (bash -e), on answers for a valid commit id."""

    STEP = "Validate commit-complete-id with checkout service"
    UNREADABLE = "has no scope result this check can read"
    MISSING = object()

    @classmethod
    def setUpClass(cls):
        steps = load("pr-commit-gate.yml")["jobs"]["commit-gate"]["steps"]
        (step,) = [s for s in steps if s.get("name") == cls.STEP]
        cls.run_block = step["run"]

    def gate(self, scope=MISSING, *, code=200, body=None, broken_helper=False):
        """(exit code, output, curl's arguments) for one answer of the checkout service."""
        if body is None:
            answer = {"valid": True, "token_id": "CCI-" + "0" * 32, "task_id": "PRJ-TSK-1"}
            if scope is not self.MISSING:
                answer["scope"] = scope
            body = json.dumps(answer)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "bin").mkdir()
            tools = {
                "curl": 'printf "%s\\n" "$@" > "$FAKE_ARGS"; printf "%s\\n%s" "$FAKE_BODY" "$FAKE_CODE"',
                # `head -n -1` is GNU only; the runner has it, a Mac does not
                "head": 'if [ "$*" = "-n -1" ]; then exec sed "\\$d"; fi; exec /usr/bin/head "$@"',
            }
            if broken_helper:
                real = subprocess.run(["bash", "-c", "command -v python3"], capture_output=True, text=True).stdout.strip()
                tools["python3"] = f'case "$*" in *would_refuse*) echo ok; exit 1 ;; esac; exec "{real}" "$@"'
            for name, text in tools.items():
                (tmp / "bin" / name).write_text(f"#!/bin/bash\n{text}\n")
                (tmp / "bin" / name).chmod(0o755)
            (tmp / "step.sh").write_text(self.run_block)
            done = subprocess.run(
                ["bash", "-e", str(tmp / "step.sh")], capture_output=True, text=True, timeout=60,
                env={
                    **os.environ, "PATH": f"{tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
                    "FAKE_BODY": body, "FAKE_CODE": str(code), "FAKE_ARGS": str(tmp / "args"),
                    "GITHUB_OUTPUT": str(tmp / "output"), "CCI_ID": "CCI-" + "0" * 32,
                    "CHECKOUT_SERVICE_BASE": "https://checkout.invalid", "COORDINATION_INTERNAL_API_KEY": "made-up",
                    "REPO": "example-org/example-repo", "HEAD_SHA": "a" * 40, "BASE_REF": "v4/main",
                },
            )
            return done.returncode, done.stdout + done.stderr, (tmp / "args").read_text().splitlines()

    def test_the_question_names_repo_head_and_base(self):
        """Without repo and head the service answers without a scope key, which now fails the check."""
        _, _, args = self.gate({"mode": "observe", "would_refuse": False})
        for value in ("repo=example-org/example-repo", "head=" + "a" * 40, "base=v4/main"):
            self.assertIn(value, args)

    def test_a_readable_answer_is_judged_by_mode_and_verdict(self):
        for mode in ("off", "observe", "enforce"):
            for refuse in (False, True):
                with self.subTest(mode=mode, would_refuse=refuse):
                    code, out, _ = self.gate({"mode": mode, "would_refuse": refuse, "message": "b/two.py\n is 100% foreign"})
                    failed = refuse and mode == "enforce"
                    self.assertEqual(code, 1 if failed else 0, out)
                    self.assertNotIn(self.UNREADABLE, out)
                    self.assertEqual("::error::Component scope: b/two.py is 100%25 foreign" in out, failed)
                    self.assertEqual("::notice::Component scope (observe, not refused): b/two.py" in out,
                                     refuse and not failed)
                    self.assertEqual("commit-complete-id is valid" in out, not failed)

    def test_an_answer_without_a_readable_verdict_fails(self):
        cases = {
            "no scope key": self.MISSING, "null": None, "empty object": {}, "text": "pass", "list": [], "number": 0,
            "true": True, "no mode": {"would_refuse": False}, "no verdict": {"mode": "observe"},
            "unknown mode": {"mode": "Enforce", "would_refuse": False}, "null mode": {"mode": None, "would_refuse": False},
            "list as mode": {"mode": ["observe"], "would_refuse": False},
            "verdict as text": {"mode": "observe", "would_refuse": "false"},
            "verdict as number": {"mode": "observe", "would_refuse": 0},
            "null verdict": {"mode": "enforce", "would_refuse": None},
        }
        for name, scope in cases.items():
            with self.subTest(name):
                code, out, _ = self.gate(scope)
                self.assertEqual(code, 1, out)
                self.assertIn(f"::error::Component scope: the checkout service's answer {self.UNREADABLE}", out)
                self.assertNotIn("commit-complete-id is valid", out)

    def test_the_gate_knows_every_mode_the_service_has(self):
        """A mode the service gains and this step does not know would fail every pull request."""
        source = (REPO / "backend" / "lambda" / "checkout_service" / "scope_store.py").read_text()
        (served,) = re.findall(r"^MODES = \((.*)\)$", source, re.M)
        (known,) = re.findall(r"s\['mode'\] not in \((.*?)\)", self.run_block)
        self.assertEqual(re.findall(r"\w+", known), re.findall(r"\w+", served))

    def test_a_helper_that_fails_is_not_a_pass(self):
        code, out, _ = self.gate({"mode": "observe", "would_refuse": False}, broken_helper=True)
        self.assertEqual(code, 1, out)
        self.assertIn(self.UNREADABLE, out)

    def test_an_id_that_is_not_valid_fails_for_its_own_reason(self):
        for code_in, body in ((200, '{"valid": false, "reason": "x"}'), (200, "not json"), (404, "{}"), (409, "{}"), (500, "")):
            with self.subTest(code=code_in, body=body):
                code, out, _ = self.gate(code=code_in, body=body)
                self.assertEqual(code, 1, out)
                self.assertNotIn("Component scope", out)


if __name__ == "__main__":
    unittest.main()


class NoProdStackCreateOnMainPush(unittest.TestCase):
    """ENC-PLN-114: stack workflows whose production stack does not exist must not plan on a push to main (a plan
    would create a REVIEW_IN_PROGRESS stack and ask io for an approval). Push on v4 and dispatch stay as they are."""

    NAMES = ("cloudformation-appconfig-governance-stack-deploy.yml", "cloudformation-rhythm-tenants-stack-deploy.yml")

    def test_plan_skipped_on_main_push(self):
        for name in self.NAMES:
            d = load(name)
            on = d.get("on", d.get(True))
            self.assertIn("main", on["push"]["branches"], name)
            self.assertIn("v4/**", on["push"]["branches"], name)
            self.assertIn("workflow_dispatch", on, name)
            cond = str(d["jobs"]["plan"].get("if", ""))
            self.assertIn("github.event_name != 'push'", cond, name)
            self.assertIn("github.ref_name != 'main'", cond, name)
            self.assertEqual(d["jobs"]["apply"]["needs"], "plan", name)
            self.assertIn("ENC-PLN-114", (WORKFLOWS / name).read_text(), name)

    def test_branch_only_stacks_do_not_fire_on_main(self):
        for name in ("cloudformation-agent-auth-stack-deploy.yml", "cloudformation-opensearch-node-stack-deploy.yml"):
            d = load(name)
            on = d.get("on", d.get(True))
            self.assertNotIn("main", on["push"]["branches"], name)
