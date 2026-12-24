"""ENC-TSK-U07-0M: the Environment of every production job the desk may start is statically provable, and means what the
playbook says: gamma for a push to v4/** or an explicit gamma input, prod only on main or with an explicit prod input.

Evaluates the real expressions in .github/workflows with the desk's own evaluator (backend/lambda/checkout_service/desk_gates.py).
"""
import os
import sys
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "backend" / "lambda" / "checkout_service"))
sys.path.insert(0, str(REPO / "backend" / "lambda" / "shared_layer" / "python"))

import desk_gates as dg  # noqa: E402

WORKFLOWS = REPO / ".github" / "workflows"


class _NoVars:
    def get(self, name):
        raise dg.Unprovable(f"variable {name}")


def environment_of(workflow, job, ref, event, inputs):
    doc = yaml.safe_load((WORKFLOWS / workflow).read_text())
    raw = doc["jobs"][job]["environment"]
    raw = raw["name"] if isinstance(raw, dict) else raw
    return dg.resolve_environment(str(raw), dg.Context(ref, event, inputs, _NoVars()), f"{workflow} {job}")


# (workflow, job, input name)
CASES = (
    ("_deploy.yml", "deploy", "target_environment"),
    ("cloudformation-compute-stack-deploy.yml", "apply", "target_environment"),
    ("cloudformation-ui-cdn-stack-deploy.yml", "apply", "target_environment"),
)


class EnvironmentExpressions(unittest.TestCase):
    def test_gamma_on_v4_main_pushes_and_gamma_inputs_prod_only_on_main_or_an_explicit_prod_input(self):
        for wf, job, name in CASES:
            with self.subTest(wf=wf):
                self.assertEqual(environment_of(wf, job, "v4/main", "push", {}), "gamma")
                self.assertEqual(environment_of(wf, job, "v4/main", "workflow_dispatch", {}), "gamma")
                self.assertEqual(environment_of(wf, job, "v4/main", "workflow_dispatch", {name: "gamma"}), "gamma")
                self.assertEqual(environment_of(wf, job, "main", "workflow_dispatch", {name: "prod"}), "prod")
        # the stack workflows have no default input: a dispatch on main with none is prod; a gamma input is gamma anywhere
        for wf, job, name in CASES[1:]:
            with self.subTest(wf=wf):
                self.assertEqual(environment_of(wf, job, "main", "workflow_dispatch", {}), "prod")
                self.assertEqual(environment_of(wf, job, "main", "push", {}), "prod")
                self.assertEqual(environment_of(wf, job, "main", "workflow_dispatch", {name: "gamma"}), "gamma")
        # _deploy.yml defaults the target to gamma on every ref, and only an explicit prod input reaches prod
        self.assertEqual(environment_of("_deploy.yml", "deploy", "main", "push", {}), "gamma")
        self.assertEqual(environment_of("_deploy.yml", "deploy", "main", "workflow_dispatch", {}), "gamma")
        self.assertEqual(environment_of("_deploy.yml", "deploy", "v4/main", "workflow_dispatch", {"target_environment": "prod"}), "prod")

    def test_no_value_of_the_input_other_than_prod_reaches_prod_in_deploy_yml(self):
        for value in ("", "gamma", "production", "v3-prod", "PROD ", "prod2", "gamma,prod"):
            self.assertEqual(environment_of("_deploy.yml", "deploy", "main", "workflow_dispatch", {"target_environment": value}), "gamma", value)

    def test_shared_layer_publish_is_prod_only_on_main(self):
        self.assertEqual(environment_of("shared-layer-build.yml", "publish", "main", "workflow_dispatch", {}), "prod")
        for ref in ("v4/main", "agent/x", "v4/feature"):
            self.assertEqual(environment_of("shared-layer-build.yml", "publish", ref, "workflow_dispatch", {}), "gamma")

    def test_the_build_role_trust_carries_the_environment_subjects_the_publish_job_now_uses(self):
        text = (REPO / "infrastructure" / "cloudformation" / "04-github-roles.yaml").read_text()
        block = text[text.index("GitHubActions-Build-Role"):]
        for subject in (":environment:prod", ":environment:gamma"):
            self.assertIn(subject, block[:6000])


if __name__ == "__main__":
    unittest.main()
