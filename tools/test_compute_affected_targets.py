#!/usr/bin/env python3
"""ENC-TSK-J40 AC-5 verification: a single-function change deploys only that
function, and a shared-layer change fans out to all. Mocks the `_run`
subprocess seam in compute_affected_targets.py -- no live git/gh/AWS calls.

Run: python3 tools/test_compute_affected_targets.py
"""
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).resolve().parent / "compute_affected_targets.py"
spec = importlib.util.spec_from_file_location("compute_affected_targets", MODULE_PATH)
cat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cat)


def _fake_run_factory(diff_lines, deployments_json="[]"):
    def _fake_run(cmd):
        if cmd[:2] == ["git", "diff"]:
            return "\n".join(diff_lines) + "\n"
        if cmd[:2] == ["gh", "api"] and "deployments?environment=" in cmd[2]:
            return deployments_json
        if cmd[:2] == ["gh", "api"] and "/statuses" in cmd[2]:
            return '[{"state": "success"}]'
        return None
    return _fake_run


class ComputeAffectedTargetsTest(unittest.TestCase):
    def test_single_function_change_is_narrow(self):
        with patch.object(cat, "_run", _fake_run_factory([
            "backend/lambda/tracker_mutation/lambda_function.py",
        ])):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertEqual(result["affected_functions"], ["tracker_mutation"])

    def test_multi_file_same_function_dedupes(self):
        with patch.object(cat, "_run", _fake_run_factory([
            "backend/lambda/tracker_mutation/lambda_function.py",
            "backend/lambda/tracker_mutation/helpers.py",
            "README.md",
        ])):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertFalse(result["full_scope"])
        self.assertEqual(result["affected_functions"], ["tracker_mutation"])

    def test_shared_layer_change_forces_full_scope(self):
        with patch.object(cat, "_run", _fake_run_factory([
            "backend/lambda/shared_layer/python/enceladus_shared/appconfig_flags.py",
            "backend/lambda/tracker_mutation/lambda_function.py",
        ])):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertTrue(result["full_scope"], result["reason"])

    def test_deploy_workflow_change_forces_full_scope(self):
        with patch.object(cat, "_run", _fake_run_factory([
            ".github/workflows/_deploy.yml",
        ])):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertTrue(result["full_scope"])

    def test_diff_failure_forces_full_scope(self):
        with patch.object(cat, "_run", lambda cmd: None):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertTrue(result["full_scope"])

    def test_no_prior_deployment_forces_full_scope(self):
        nothing = {"base_sha": None, "unfinished_shas": [], "failed_sha": None}
        with patch.object(cat, "resolve_deploy_history", lambda env, repo: nothing):
            result = cat.compute("gamma", "org/repo", "headsha")
        self.assertTrue(result["full_scope"])

    def test_non_lambda_only_change_is_narrow_and_empty(self):
        with patch.object(cat, "_run", _fake_run_factory([
            "README.md",
            "docs/foo.md",
        ])):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertFalse(result["full_scope"])
        self.assertEqual(result["affected_functions"], [])


class ResolveLastDeployedShaDiscriminatorTest(unittest.TestCase):
    """ENC-ISS-519: a CFN stack-deploy workflow's `environment: gamma` job
    attribute makes GitHub Actions auto-create a Deployment + success status
    for the same environment/sha as _deploy.yml's own Lambda code-deploy --
    racing ahead of it. resolve_last_deployed_sha must never treat that
    raced, non-code-deploy record as evidence a real Lambda deploy happened."""

    @staticmethod
    def _fake_run(deployments, statuses_by_id, diff_lines=None):
        def _run(cmd):
            if cmd[:2] == ["gh", "api"] and "deployments?environment=" in cmd[2]:
                return json.dumps(deployments)
            if cmd[:2] == ["gh", "api"] and "/statuses" in cmd[2]:
                for dep_id, statuses in statuses_by_id.items():
                    if f"/deployments/{dep_id}/statuses" in cmd[2]:
                        return json.dumps(statuses)
                return "[]"
            if cmd[:2] == ["git", "diff"] and diff_lines is not None:
                return "\n".join(diff_lines) + "\n"
            return None
        return _run

    def test_skips_deployment_record_lacking_discriminator(self):
        # id=2 (no task, i.e. a GitHub-managed CFN environment deployment) is
        # newest and races ahead; id=1 carries the real code-deploy task.
        deployments = [
            {"id": 2, "sha": "racedsha"},
            {"id": 1, "sha": "realsha", "task": cat.LAMBDA_CODE_DEPLOY_TASK},
        ]
        statuses = {2: [{"state": "success"}], 1: [{"state": "success"}]}
        with patch.object(cat, "_run", self._fake_run(deployments, statuses)):
            sha = cat.resolve_last_deployed_sha("gamma", "org/repo")
        self.assertEqual(sha, "realsha")

    def test_no_discriminated_record_forces_full_scope(self):
        # Only a raced, non-discriminated (CFN-auto-created) record exists --
        # never treat it as "a real deploy happened here"; fail-open.
        deployments = [{"id": 9, "sha": "cfnraced", "task": "deploy"}]
        statuses = {9: [{"state": "success"}]}
        with patch.object(cat, "_run", self._fake_run(deployments, statuses)):
            result = cat.compute("gamma", "org/repo", "headsha")
        self.assertTrue(result["full_scope"], result["reason"])
        self.assertIn("no prior successful deployment", result["reason"])

    def test_base_sha_equals_head_short_circuit_only_from_real_code_deploy(self):
        # id=3 races in at head_sha with no discriminator (the ENC-ISS-519
        # bug case: base_sha == head_sha would wrongly short-circuit to
        # "nothing to diff" if this record were trusted). The real prior
        # code-deploy (id=2) sits at an older sha -- the resolver must skip
        # the raced head_sha record and diff against the real prior deploy.
        deployments = [
            {"id": 3, "sha": "headsha", "task": "deploy"},
            {"id": 2, "sha": "priorsha", "task": cat.LAMBDA_CODE_DEPLOY_TASK},
        ]
        statuses = {3: [{"state": "success"}], 2: [{"state": "success"}]}
        diff_lines = ["backend/lambda/tracker_mutation/lambda_function.py"]
        with patch.object(cat, "_run", self._fake_run(deployments, statuses, diff_lines)):
            result = cat.compute("gamma", "org/repo", "headsha")
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertEqual(result["base_sha"], "priorsha")
        self.assertEqual(result["affected_functions"], ["tracker_mutation"])

    def test_legit_same_sha_redeploy_noop_still_short_circuits(self):
        # A real code-deploy record (correct discriminator) already sits at
        # head_sha -- this IS legitimate "nothing to diff, already deployed
        # here" and must still short-circuit (candidate 3 must not become
        # fail-closed-to-full-scope for the true no-op case).
        deployments = [{"id": 1, "sha": "headsha", "task": cat.LAMBDA_CODE_DEPLOY_TASK}]
        statuses = {1: [{"state": "success"}]}
        with patch.object(cat, "_run", self._fake_run(deployments, statuses)):
            result = cat.compute("gamma", "org/repo", "headsha")
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertEqual(result["base_sha"], "headsha")
        self.assertEqual(result["affected_functions"], [])


class TestComputeTemplateWidensScope(unittest.TestCase):
    """ENC-ISS-663 / ENC-TSK-P03.

    02-compute.yaml DECLARES the Lambda functions, and CloudFormation creates
    each one carrying a placeholder body that only deploy.sh replaces. So a
    template-only change can CREATE a function while touching no
    backend/lambda/ directory -- and before this rule that produced
    affected_functions=[], a deploy that logged "nothing to deploy", a GREEN
    run, and a function permanently stuck on the placeholder.

    Reproduced live: PR #1140 changed ONLY 02-compute.yaml and left
    devops-governance-mart-gamma, enceladus-convergence-telemetry-gamma and
    escalation-decision-authorizer-gamma dead for 90 minutes.
    """

    def _fake_run(self, changed_files):
        def run(cmd):
            if cmd[:2] == ["gh", "api"]:
                return json.dumps([{"id": 1, "sha": "priorsha",
                                    "task": cat.LAMBDA_CODE_DEPLOY_TASK}])
            if "diff" in cmd:
                return "\n".join(changed_files)
            return ""
        return run

    def test_compute_template_change_alone_forces_full_scope(self):
        with patch.object(cat, "_run", self._fake_run(
                ["infrastructure/cloudformation/02-compute.yaml"])):
            result = cat.compute("gamma", "org/repo", "headsha",
                                 base_sha_override="priorsha")
        self.assertTrue(
            result["full_scope"],
            "a change to the file that declares the fleet must widen the deploy "
            f"to the fleet; got reason={result['reason']!r}")
        self.assertIn("02-compute.yaml", result["reason"])

    def test_api_template_alone_does_not_widen(self):
        # 03-api.yaml declares no Lambda functions, so it must NOT widen -- the
        # narrowing optimisation still has to be worth having.
        with patch.object(cat, "_run", self._fake_run(
                ["infrastructure/cloudformation/03-api.yaml"])):
            result = cat.compute("gamma", "org/repo", "headsha",
                                 base_sha_override="priorsha")
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertEqual(result["affected_functions"], [])


class TestExtraSourceMapMcpCode(unittest.TestCase):
    """ENC-ISS-778: the mcp_code Lambda's source lives in
    tools/enceladus-mcp-server/, not backend/lambda/mcp_code/ (which holds
    only requirements/config) -- so LAMBDA_DIR_RE alone never marks mcp_code
    affected for a server-source change. Exercises compute_from_changed_files
    directly (no _run/subprocess faking needed for pure mapping logic)."""

    def test_mcp_server_source_change_marks_mcp_code_affected(self):
        result = cat.compute_from_changed_files([
            "tools/enceladus-mcp-server/server.py",
        ])
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertIn("mcp_code", result["affected_functions"])

    def test_mcp_code_lambda_dir_still_works(self):
        result = cat.compute_from_changed_files([
            "backend/lambda/mcp_code/requirements.txt",
        ])
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertIn("mcp_code", result["affected_functions"])

    def test_unrelated_tools_path_does_not_mark_mcp_code_or_full_scope(self):
        result = cat.compute_from_changed_files([
            "tools/elr/elr_lib/config.py",
        ])
        self.assertFalse(result["full_scope"], result["reason"])
        self.assertNotIn("mcp_code", result["affected_functions"])

    def test_scoping_script_change_forces_full_scope(self):
        result = cat.compute_from_changed_files([
            "tools/compute_affected_targets.py",
        ])
        self.assertTrue(result["full_scope"], result["reason"])

    def test_scoping_script_change_forces_full_scope_via_compute(self):
        # Same case through the full compute() seam (with git/gh faked), to
        # confirm the CLI path (compute -> compute_from_changed_files) also
        # widens rather than narrows on a change to itself.
        with patch.object(cat, "_run", _fake_run_factory([
            "tools/compute_affected_targets.py",
        ])):
            result = cat.compute("gamma", "org/repo", "headsha", base_sha_override="basesha")
        self.assertTrue(result["full_scope"], result["reason"])


class TestFollowsWhatFunctionsPackage(unittest.TestCase):
    """ENC-ISS-973 / ENC-TSK-T85-0C: a changed file selects every function that packages it."""

    def _tree(self, tmp):
        root = Path(tmp)
        for fn, extras in (("a", ["backend/lambda/lib/shared_one.py"]), ("b", ["backend/lambda/lib/shared_one.py",
                                                                             "backend/lambda/lib/shared_two.py"]),
                           ("c", ["# a comment", "", "backend/lambda/lib/shared_two.py"]), ("lib", [])):
            d = root / "backend" / "lambda" / fn
            d.mkdir(parents=True)
            (d / ".build_extras").write_text("\n".join(extras) + "\n")
        (root / "tools").mkdir()
        (root / "tools" / "mcp_runtime_functions.txt").write_text("# list\nmcp_code\nm1\nm2\n")
        return root

    def test_a_vendored_file_selects_its_owner_and_every_packager(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp)
            r = cat.compute_from_changed_files(["backend/lambda/lib/shared_one.py"], root)
            self.assertEqual(r["affected_functions"], ["a", "b", "lib"])
            r = cat.compute_from_changed_files(["backend/lambda/lib/shared_two.py"], root)
            self.assertEqual(r["affected_functions"], ["b", "c", "lib"])

    def test_a_file_nobody_vendors_selects_only_its_own_directory(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp)
            r = cat.compute_from_changed_files(["backend/lambda/lib/private.py"], root)
            self.assertEqual(r["affected_functions"], ["lib"])
            r = cat.compute_from_changed_files(["docs/readme.md"], root)
            self.assertEqual(r["affected_functions"], [])

    def test_mcp_server_source_selects_every_runtime_function(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = self._tree(tmp)
            r = cat.compute_from_changed_files(["tools/enceladus-mcp-server/server.py"], root)
            self.assertEqual(r["affected_functions"], ["m1", "m2", "mcp_code"])
            # a test file under the server folder keeps the old mapping (mcp_code only), not the runtime list
            r = cat.compute_from_changed_files(["tools/enceladus-mcp-server/test_server_x.py"], root)
            self.assertEqual(r["affected_functions"], ["mcp_code"])

    def test_real_repo_graph_repo_selects_graph_sync_and_the_five_packagers(self):
        r = cat.compute_from_changed_files(["backend/lambda/graph_sync/graph_repo.py"])
        for fn in ("graph_sync", "graph_query_api", "graph_health_metrics", "neo4j_backup",
                   "prod_health_monitor", "titan_embedding_backfill"):
            self.assertIn(fn, r["affected_functions"])

    def test_real_repo_cookie_write_guard_selects_its_packagers(self):
        r = cat.compute_from_changed_files(["backend/lambda/coordination_api/cookie_write_guard.py"])
        for fn in ("coordination_api", "auth_refresh", "deploy_decide", "deploy_intake", "tracker_mutation"):
            self.assertIn(fn, r["affected_functions"])

    def test_real_repo_server_py_selects_the_mcp_runtime_functions(self):
        r = cat.compute_from_changed_files(["tools/enceladus-mcp-server/server.py"])
        for fn in ("mcp_code", "coordination_api", "mcp_streamable", "mcp_streaming_gateway"):
            self.assertIn(fn, r["affected_functions"])


if __name__ == "__main__":
    unittest.main()
