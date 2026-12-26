#!/usr/bin/env python3
"""ENC-ISS-973: a narrowed gamma deploy must never skip a changed function.

Four groups: (1) every file that goes into any function's zip selects that function; (2) the build workflow reads
no repository path this module does not know about; (3) real git history (renames, deletions) and real deploy
history (failed, cancelled, unreadable); (4) the _deploy.yml wiring. No network, no AWS, no gh.

Run: python3 -m unittest tools.test_gamma_affected_deploy -v
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("compute_affected_targets", ROOT / "tools" / "compute_affected_targets.py")
cat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cat)

SERVER = "tools/enceladus-mcp-server"


def tracked(*paths: str) -> list:
    out = subprocess.run(["git", "ls-files", "-z", "--", *paths], cwd=ROOT, capture_output=True, text=True, check=True)
    return [p for p in out.stdout.split("\0") if p]


def zip_inputs() -> dict:
    """{repo file: functions whose zip holds it}, by the packaging rules of .github/workflows/_build.yml."""
    inputs: dict = {}
    functions = cat.function_dirs(ROOT)
    runtime = set(cat.mcp_runtime_functions(ROOT))
    for fn in functions:
        files = set(tracked(f"backend/lambda/{fn}"))
        extras = ROOT / "backend" / "lambda" / fn / ".build_extras"
        if extras.is_file():
            for line in extras.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    files.add(line.split(" => ")[0].strip())
        if fn in runtime:
            for path in tracked(SERVER):
                rel = path[len(SERVER) + 1:]
                top_level_module = "/" not in rel and rel.endswith(".py") and not rel.startswith("test_")
                if top_level_module or rel.startswith("mcp_server/"):
                    files.add(path)
        if fn == "mcp_code":  # the dedicated build-mcp-code job
            files.add("backend/lambda/shared_layer/python/enceladus_shared/appconfig_flags.py")
        for path in files:
            inputs.setdefault(path, set()).add(fn)
    return inputs


def scope_for(changed: list) -> dict:
    with patch.object(cat, "diff_changed_files", lambda base, head: list(changed)):
        return cat.compute("gamma", "org/repo", "head", base_sha_override="base")


class EveryPackagedFileSelectsItsFunction(unittest.TestCase):
    def test_no_file_of_any_zip_can_be_skipped(self):
        inputs = zip_inputs()
        self.assertGreater(len(inputs), 300, "the packaging walk found too little to mean anything")
        missed = {}
        for path, functions in inputs.items():
            result = scope_for([path])
            if not result["full_scope"]:
                lost = functions - set(result["affected_functions"])
                if lost:
                    missed[path] = sorted(lost)
        self.assertEqual(missed, {})

    def test_vendored_line_with_a_destination_selects_the_packager(self):
        with tempfile.TemporaryDirectory() as tmp:
            fn = Path(tmp) / "backend" / "lambda" / "a"
            fn.mkdir(parents=True)
            (fn / ".build_extras").write_text("backend/lambda/lib/x.py => pkg/x.py\n")
            result = cat.compute_from_changed_files(["backend/lambda/lib/x.py"], Path(tmp))
            self.assertIn("a", result["affected_functions"])

    def test_a_non_python_file_of_the_mcp_package_selects_the_runtime_functions(self):
        result = scope_for([f"{SERVER}/mcp_server/schema.json"])
        for fn in cat.mcp_runtime_functions(ROOT):
            self.assertIn(fn, result["affected_functions"])


class TheBuildReadsOnlyKnownPaths(unittest.TestCase):
    """A new way of getting a file into a zip must be taught to the scope tool first. If this fails: add the path
    to zip_inputs() above and to compute_affected_targets.py, then list it here."""

    KNOWN = {
        "tools/enceladus-mcp-server",
        "tools/enceladus-mcp-server/",
        "tools/enceladus-mcp-server/*.py",
        "tools/enceladus-mcp-server/mcp_server",
        "tools/enceladus-mcp-server/mcp_server/",
        "tools/mcp_runtime_functions.txt",
        "tools/assert_lambda_artifact_contents.py",
        "tools/verify_lambda_package_arch.py",
        "tools/assert_deploy_lane_parity.py",
        "backend/lambda",
        "backend/lambda/",
        "backend/lambda/mcp_code/requirements.txt",
        "backend/lambda/shared_layer/python/enceladus_shared/appconfig_flags.py",
    }

    def test_build_workflow_reads_no_unknown_path(self):
        workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "_build.yml").read_text())
        found = set()
        for job in workflow["jobs"].values():
            for step in job["steps"]:
                for text in (step.get("run", ""), str((step.get("with") or {}).get("sparse-checkout", ""))):
                    code = "\n".join(line for line in text.splitlines() if not line.strip().startswith("#"))
                    found.update(re.findall(r"(?<![\w.-])(?:tools|backend|infrastructure|envs|frontend|contracts)/[\w./*-]*", code))
        self.assertEqual(found - self.KNOWN, set())

    def test_build_runtime_condition_equals_the_runtime_list(self):
        text = (ROOT / ".github" / "workflows" / "_build.yml").read_text()
        lines = [l for l in text.splitlines() if l.strip().startswith('if [ "$fn" = ')]
        self.assertTrue(lines)
        for line in lines:
            self.assertEqual(sorted(re.findall(r'"\$fn" = "(\w+)"', line)), sorted(cat.mcp_runtime_functions(ROOT)))

    def test_no_requirements_file_pulls_in_a_local_path(self):
        for path in tracked("backend/lambda"):
            if path.endswith("requirements.txt"):
                for line in (ROOT / path).read_text().splitlines():
                    self.assertNotRegex(line.strip(), r"^(-r|-e|-c|\.|/|file:)", f"{path}: {line}")


class GitHistory(unittest.TestCase):
    def _repo(self, tmp):
        def git(*args):
            return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                   "-c", "commit.gpgsign=false", *args],
                                  cwd=tmp, capture_output=True, text=True, check=True).stdout.strip()
        git("init", "-q")
        return git

    def test_a_move_names_both_the_old_and_the_new_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            git = self._repo(tmp)
            old = Path(tmp) / "backend" / "lambda" / "a"
            old.mkdir(parents=True)
            (old / "helper.py").write_text("VALUE = 1\n" * 20)
            (old / "naïve.txt").write_text("x\n")
            git("add", "-A")
            git("commit", "-qm", "one")
            base = git("rev-parse", "HEAD")
            (Path(tmp) / "backend" / "lambda" / "b").mkdir()
            git("mv", "backend/lambda/a/helper.py", "backend/lambda/b/helper.py")
            git("rm", "-q", "backend/lambda/a/naïve.txt")
            git("commit", "-qm", "two")
            with patch.object(cat, "REPO_ROOT", Path(tmp)):
                changed = cat.diff_changed_files(base, git("rev-parse", "HEAD"))
            self.assertEqual(sorted(changed), ["backend/lambda/a/helper.py", "backend/lambda/a/naïve.txt",
                                               "backend/lambda/b/helper.py"])


class DeployHistory(unittest.TestCase):
    """Deployments are newest first. Each diff is keyed by its base sha."""

    def _compute(self, deployments, statuses, diffs, head="head", named=()):
        named = {i: cat.NAMED_FUNCTION_DEPLOY_TASK for i in named}
        def run(cmd):
            if cmd[:2] == ["gh", "api"] and "deployments?environment=gamma" in cmd[2]:
                return json.dumps([{"id": i, "sha": s, "task": named.get(i, cat.LAMBDA_CODE_DEPLOY_TASK)}
                                   for i, s in deployments])
            if cmd[:2] == ["gh", "api"] and "/statuses" in cmd[2]:
                dep_id = int(cmd[2].split("/deployments/")[1].split("/")[0])
                states = statuses[dep_id]
                return None if states is None else json.dumps([{"state": s} for s in states])
            if cmd[:2] == ["gh", "api"]:
                return "[]"
            base = cmd[-1].split("..")[0]
            return None if base not in diffs else "\0".join(diffs[base])
        with patch.object(cat, "_run", run):
            return cat.compute("gamma", "org/repo", head)

    A = "backend/lambda/tracker_mutation/lambda_function.py"
    B = "backend/lambda/feed_query/lambda_function.py"

    def test_a_cancelled_deploy_is_added_to_the_scope(self):
        # feed_query changed in the cancelled commit and was reverted since: only base..head would miss it.
        result = self._compute([(2, "cancelled"), (1, "good")], {2: ["in_progress"], 1: ["success"]},
                               {"good": [self.A], "cancelled": [self.B]})
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertEqual(result["affected_functions"], ["feed_query", "tracker_mutation"])

    def test_a_one_function_deploy_is_never_the_baseline(self):
        for states in (["success"], ["in_progress"]):
            result = self._compute([(2, "named"), (1, "good")], {2: states, 1: ["success"]},
                                   {"good": [self.A], "named": [self.B]}, named=(2,))
            self.assertEqual(result["base_sha"], "good", states)
            self.assertEqual(result["affected_functions"], ["feed_query", "tracker_mutation"], states)

    def test_a_failed_one_function_deploy_widens(self):
        result = self._compute([(2, "named"), (1, "good")], {2: ["failure"], 1: ["success"]},
                               {"good": [self.A], "named": [self.B]}, named=(2,))
        self.assertTrue(result["full_scope"], result["reason"])

    def test_unreadable_status_counts_as_unfinished(self):
        result = self._compute([(2, "unknown"), (1, "good")], {2: None, 1: ["success"]},
                               {"good": [self.A], "unknown": [self.B]})
        self.assertEqual(result["affected_functions"], ["feed_query", "tracker_mutation"])

    def test_a_rerun_after_a_cancel_of_the_same_commit_still_deploys_it(self):
        result = self._compute([(2, "head"), (1, "good")], {2: ["in_progress"], 1: ["success"]}, {"good": [self.A]})
        self.assertEqual(result["affected_functions"], ["tracker_mutation"])

    def test_a_failed_deploy_forces_everything(self):
        result = self._compute([(2, "bad"), (1, "good")], {2: ["failure", "in_progress"], 1: ["success"]},
                               {"good": [self.A], "bad": []})
        self.assertTrue(result["full_scope"], result["reason"])

    def test_an_unfinished_commit_that_cannot_be_diffed_forces_everything(self):
        result = self._compute([(2, "gone"), (1, "good")], {2: [], 1: ["success"]}, {"good": [self.A]})
        self.assertTrue(result["full_scope"], result["reason"])

    def test_a_success_later_marked_inactive_is_still_the_base(self):
        result = self._compute([(1, "good")], {1: ["inactive", "success"]}, {"good": [self.A]})
        self.assertEqual(result["base_sha"], "good")


class FullScopeRules(unittest.TestCase):
    def test_config_shared_code_and_the_pipeline_deploy_everything(self):
        for path in ("envs/gamma.yaml", "envs/architecture.yaml",
                     "backend/lambda/shared_layer/python/enceladus_shared/content_store.py",
                     ".github/workflows/_deploy.yml", ".github/workflows/_build.yml",
                     "infrastructure/cloudformation/02-compute.yaml",
                     "infrastructure/cloudformation/08-agent-auth.yaml",
                     "infrastructure/cloudformation/removed.yaml",
                     "infrastructure/lambda_workflow_manifest.json",
                     "tools/compute_affected_targets.py", "tools/mcp_runtime_functions.txt",
                     "tools/arch_declaration.py", "tools/verify_lambda_package_arch.py"):
            self.assertTrue(scope_for([path])["full_scope"], path)

    def test_the_relay_gate_is_not_widened_by_the_narrowing_rules(self):
        # promote-merged-dispatch.yml asks compute_from_changed_files whether to dispatch a prod deploy at all.
        for path in ("tools/arch_declaration.py", "infrastructure/cloudformation/08-agent-auth.yaml"):
            self.assertFalse(cat.compute_from_changed_files([path])["full_scope"], path)

    def test_only_directories_the_pipeline_deploys_are_listed(self):
        result = scope_for(["backend/lambda/mcp_signin/app.py", "backend/lambda/feed_query/lambda_function.py"])
        self.assertEqual(result["affected_functions"], ["feed_query"])


class WorkflowWiring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "_deploy.yml").read_text())["jobs"]

    def _step(self, name):
        return next(s for s in self.jobs["scope"]["steps"] if s.get("name", "").startswith(name))

    def _outputs(self, step_name, env):
        with tempfile.NamedTemporaryFile("r") as out:
            subprocess.run(["bash", "-c", self._step(step_name)["run"]], cwd=ROOT, check=True, capture_output=True,
                           env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": out.name, **env})
            return dict(line.split("=", 1) for line in out.read().splitlines())

    def test_the_scope_checkout_has_full_history(self):
        self.assertEqual(self.jobs["scope"]["steps"][0]["with"]["fetch-depth"], 0)

    def test_production_and_manual_runs_deploy_everything(self):
        for target, event in (("prod", "workflow_dispatch"), ("prod", "push"), ("gamma", "workflow_dispatch")):
            outputs = self._outputs("Compute affected-set", {"TARGET": target, "EVENT_NAME": event})
            self.assertEqual(outputs["full_scope"], "true", (target, event))

    def test_a_named_function_is_the_whole_scope(self):
        for target in ("gamma", "prod"):
            outputs = self._outputs("Compute affected-set",
                                    {"TARGET": target, "EVENT_NAME": "workflow_dispatch", "FUNCTION": "feed_query"})
            self.assertEqual((outputs["full_scope"], outputs["affected_functions_json"]), ("false", '["feed_query"]'))

    def test_an_unknown_function_is_refused(self):
        for name in ("no_such_function", "__none__", "feed_query,tracker_mutation", "../lambda/feed_query"):
            with self.assertRaises(subprocess.CalledProcessError, msg=name):
                self._outputs("Compute affected-set",
                              {"TARGET": "gamma", "EVENT_NAME": "workflow_dispatch", "FUNCTION": name})

    def test_build_list(self):
        for full, affected, expected in (("true", "[]", ""), ("false", "[]", "__none__"),
                                         ("false", '["a", "b"]', "a,b")):
            outputs = self._outputs("List the functions to build", {"FULL_SCOPE": full, "AFFECTED_JSON": affected})
            self.assertEqual(outputs["lambdas_to_build"], expected)
        self.assertNotIn("__none__", cat.function_dirs(ROOT))

    def test_build_and_resolve_use_the_one_scope(self):
        self.assertEqual(self.jobs["build"]["with"]["lambdas_to_build"], "${{ needs.scope.outputs.lambdas_to_build }}")
        self.assertIn("needs.scope.result == 'success'", self.jobs["build"]["if"])
        for key in ("full_scope", "affected_functions_json"):
            self.assertEqual(self.jobs["resolve"]["outputs"][key], "${{ needs.scope.outputs.%s }}" % key)


if __name__ == "__main__":
    unittest.main()
