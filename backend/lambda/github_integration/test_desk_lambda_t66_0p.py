"""ENC-TSK-T66-0P lane D, G1: github.deploy.lambda reads the Lambda deploy evidence from the Gen2 deploy job log.

No network: the GitHub API and the log stream are fakes. The evidence it returns is checked against the REAL
validator of the checkout service, so the object passes deploy-success unchanged.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
import desk_lambda as dl  # noqa: E402

_CS = os.path.join(HERE, "..", "checkout_service")
sys.path.insert(0, _CS)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
_spec = importlib.util.spec_from_file_location("checkout_service_for_g1", os.path.join(_CS, "lambda_function.py"))
checkout_service = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = checkout_service
_spec.loader.exec_module(checkout_service)

REPO = "NX-2021-L/enceladus"
FN = "enceladus-checkout-service-gamma"
BRANCHES = ["v4/main", "main"]
GAMMA_LOG = (
    "2026-12-23T10:44:01.1000000Z [deploy] checkout_service -> enceladus-checkout-service-gamma  s3://x\n"
    "2026-12-23T10:46:17.7142218Z   + enceladus-checkout-service-gamma \u2192 live:716 (direct)\n"
    "2026-12-23T10:46:18.0000000Z   + enceladus-checkout-service-auto-gamma \u2192 live:12 (direct)\n"
    "2026-12-23T10:49:00.7858363Z   OK enceladus-checkout-service-gamma: LastModified=2026-12-23T10:46:06.000+0000\n"
    "2026-12-23T10:49:00.9000000Z   OK enceladus-checkout-service-auto-gamma: LastModified=2026-12-23T10:46:07.000+0000\n"
)


def job(**over):
    base = {"id": 158515181630, "run_id": 77, "status": "completed", "conclusion": "success"}
    base.update(over)
    return base


def run(**over):
    base = {"id": 77, "path": ".github/workflows/_deploy.yml", "event": "push", "head_branch": "v4/main",
            "head_sha": "a" * 40, "head_repository": {"full_name": REPO}}
    base.update(over)
    return base


class Fakes:
    def __init__(self, log=GAMMA_LOG, job_=None, run_=None, chunk=64):
        self.job = job_ or job()
        self.run = run_ or run()
        self.log = log
        self.chunk = chunk
        self.calls = []

    def get_json(self, path, what):
        self.calls.append(path)
        return self.job if "/jobs/" in path else self.run

    def read_log(self, job_id, fn):
        data = self.log.encode("utf-8")
        for i in range(0, len(data), self.chunk):
            yield data[i:i + self.chunk]

    def go(self, function_name=FN, job_id=158515181630, branches=BRANCHES):
        return dl.lambda_deploy(repo=REPO, job_id=job_id, function_name=function_name, allowed_branches=branches,
                                get_json=self.get_json, read_log=self.read_log)


class HappyPath(unittest.TestCase):
    def test_the_four_fields_come_from_the_lines_that_name_the_function(self):
        out = Fakes().go()
        self.assertEqual(out["lambda_deploy_evidence"], {
            "function_name": FN, "version": "716", "updated_at": "2026-12-23T10:46:06+00:00", "status": "Success"})
        self.assertEqual((out["head_sha"], out["run_id"], out["job_id"], out["environment"]), ("a" * 40, 77, 158515181630, "v4-gamma"))

    def test_the_evidence_passes_the_real_deploy_success_validator_unchanged(self):
        ok, msg = checkout_service._validate_lambda_deploy_evidence(Fakes().go()["lambda_deploy_evidence"])
        self.assertTrue(ok, msg)

    def test_the_longer_name_with_the_same_prefix_is_its_own_function(self):
        out = Fakes().go("enceladus-checkout-service-auto-gamma")
        self.assertEqual(out["lambda_deploy_evidence"]["version"], "12")
        self.assertEqual(out["lambda_deploy_evidence"]["updated_at"], "2026-12-23T10:46:07+00:00")

    def test_without_a_lastmodified_line_the_live_lines_timestamp_is_used_in_a_form_the_validator_takes(self):
        log = "2026-12-23T10:46:17.7142218Z   + enceladus-x-gamma \u2192 live:9 (direct)\n"
        out = Fakes(log=log).go("enceladus-x-gamma")
        self.assertEqual(out["lambda_deploy_evidence"]["updated_at"], "2026-12-23T10:46:17Z")
        self.assertTrue(checkout_service._validate_lambda_deploy_evidence(out["lambda_deploy_evidence"])[0])

    def test_a_log_split_into_tiny_chunks_reads_the_same(self):
        for size in (1, 3, 7, 4096):
            self.assertEqual(Fakes(chunk=size).go()["lambda_deploy_evidence"]["version"], "716", size)

    def test_no_log_text_is_returned(self):
        body = json.dumps(Fakes().go())
        self.assertNotIn("LastModified", body)
        self.assertNotIn("s3://", body)
        self.assertEqual(sorted(Fakes().go()), ["environment", "head_sha", "job_id", "lambda_deploy_evidence", "repo", "run_id", "source", "success"])

    def test_the_environment_follows_the_function_name(self):
        self.assertEqual(dl.environment_of("enceladus-x-gamma"), "v4-gamma")
        self.assertEqual(dl.environment_of("enceladus-x"), "v3-prod")


class Refusals(unittest.TestCase):
    def fail(self, fakes, code, status=None, **kw):
        with self.assertRaises(dl.LambdaDeployError) as ctx:
            fakes.go(**kw)
        self.assertEqual(ctx.exception.code, code)
        if status:
            self.assertEqual(ctx.exception.status, status)
        return ctx.exception

    def test_a_job_that_is_not_finished_and_green(self):
        for j in (job(status="in_progress", conclusion=None), job(conclusion="failure"), job(conclusion="cancelled"), job(conclusion=None)):
            self.fail(Fakes(job_=j), "JOB_NOT_GREEN", 409)

    def test_the_run_path_may_carry_the_ref_after_an_at_sign(self):
        for path in (".github/workflows/_deploy.yml@refs/heads/v4/main", ".github/workflows/_deploy.yml@main"):
            self.assertEqual(Fakes(run_=run(path=path)).go()["lambda_deploy_evidence"]["version"], "716")

    def test_a_run_of_another_workflow_is_not_a_source(self):
        for path in (".github/workflows/ci.yml", ".github/workflows/_ui_deploy.yml", ".github/workflows/deploy.yml", "", None,
                     ".github/workflows/_deploy.yml.evil.yml@main", "x/.github/workflows/_deploy.yml@main"):
            self.fail(Fakes(run_=run(path=path)), "NO_LAMBDA_SOURCE", 403)

    def test_a_run_from_an_event_that_is_not_a_push_or_dispatch(self):
        for ev in ("pull_request", "pull_request_target", "schedule", "workflow_run", ""):
            self.fail(Fakes(run_=run(event=ev)), "RUN_EVENT_NOT_ALLOWED", 403)

    def test_a_fork_run(self):
        self.fail(Fakes(run_=run(head_repository={"full_name": "evil/enceladus"})), "RUN_FROM_A_FORK", 403)

    def test_a_branch_that_is_not_the_working_or_production_branch(self):
        for br in ("agent/enc-tsk-1-x", "feature/y", "v4/main-evil", "", None):
            self.fail(Fakes(run_=run(head_branch=br)), "BRANCH_NOT_ALLOWED", 403)

    def test_the_production_branch_is_accepted(self):
        self.assertEqual(Fakes(run_=run(head_branch="main", event="workflow_dispatch")).go()["lambda_deploy_evidence"]["version"], "716")

    def test_a_job_of_another_run(self):
        self.fail(Fakes(job_=job(run_id=99)), "UPSTREAM_GITHUB", 502)

    def test_a_function_that_was_not_deployed(self):
        self.fail(Fakes(), "FUNCTION_NOT_IN_DEPLOY", 404, function_name="enceladus-other-gamma")
        self.fail(Fakes(), "FUNCTION_NOT_IN_DEPLOY", 404, function_name="enceladus-checkout-service")  # a prefix is not a match
        self.fail(Fakes(), "FUNCTION_NOT_IN_DEPLOY", 404, function_name="checkout-service-gamma")

    def test_a_function_that_is_not_in_the_job_says_the_job_may_be_the_wrong_one(self):
        exc = self.fail(Fakes(), "FUNCTION_NOT_IN_DEPLOY", 404, function_name="enceladus-other-gamma")
        self.assertIn("may not be the deploy job", exc.message)
        self.assertIn('starts with "Deploy"', exc.message)
        self.assertIn("github.run.jobs", exc.message)
        self.assertIn("full name", exc.message)

    def test_more_than_one_version_line_is_refused(self):
        log = GAMMA_LOG + "2026-12-23T10:50:00.0000000Z   + enceladus-checkout-service-gamma \u2192 live:717 (direct)\n"
        exc = self.fail(Fakes(log=log), "AMBIGUOUS_VERSION", 409)
        self.assertEqual(exc.details["versions"], ["716", "717"])

    def test_the_codedeploy_path_prints_no_version_and_says_so(self):
        log = "2026-12-23T10:46:17Z   + enceladus-checkout-service \u2192 CodeDeploy deployment d-ABC123XYZ (canary)\n"
        exc = self.fail(Fakes(log=log), "NO_VERSION_IN_LOG", 409, function_name="enceladus-checkout-service")
        self.assertIn("Nothing is guessed", exc.message)
        self.assertIn("github_pr_deploy arc, with the job object", exc.message)

    def test_a_version_line_with_no_timestamp_and_no_lastmodified(self):
        self.fail(Fakes(log="  + enceladus-x-gamma \u2192 live:9 (direct)\n"), "NO_TIMESTAMP_IN_LOG", 409, function_name="enceladus-x-gamma")

    def test_a_log_read_that_hit_its_cap_returns_nothing(self):
        f = Fakes()
        old = dl.LOG_READ_CAP_BYTES
        dl.LOG_READ_CAP_BYTES = 50
        try:
            orig = dl.matching_lines
            dl.matching_lines = lambda chunks, name, cap_bytes=50: orig(chunks, name, 50)
            self.fail(f, "LOG_READ_INCOMPLETE", 502)
        finally:
            dl.matching_lines = orig
            dl.LOG_READ_CAP_BYTES = old

    def test_a_line_that_only_looks_like_a_deploy_line_is_not_one(self):
        for line in (
            "echo '+ enceladus-checkout-service-gamma \u2192 live:999 (direct)'",
            "+ enceladus-checkout-service-gamma-extra \u2192 live:999 (direct)",
            "  + enceladus-checkout-service-gamma \u2192 live:abc (direct)",
            "  + enceladus-checkout-service-gamma \u2192 live:716 (direct) and more",
        ):
            exc = None
            try:
                Fakes(log=line + "\n").go()
            except dl.LambdaDeployError as e:
                exc = e
            self.assertIsNotNone(exc, line)
            self.assertEqual(exc.code, "FUNCTION_NOT_IN_DEPLOY", line)

    def test_bad_input_is_refused_before_any_call(self):
        f = Fakes()
        for fn in ("", "a b", "../x", "x" * 200, None, 5):
            with self.assertRaises(dl.LambdaDeployError) as ctx:
                f.go(function_name=fn)
            self.assertEqual(ctx.exception.code, "INVALID_INPUT")
        for jid in (0, -1, "12", None, True):
            with self.assertRaises(dl.LambdaDeployError) as ctx:
                f.go(job_id=jid)
            self.assertEqual(ctx.exception.code, "INVALID_INPUT")
        self.assertEqual(f.calls, [])


class LogFilter(unittest.TestCase):
    def test_only_lines_naming_the_function_are_kept_and_the_list_is_bounded(self):
        data = [("x%d\n" % i).encode() for i in range(10)] + [b"keep fn-a line\n"] * 500
        lines, cut = dl.matching_lines(data, "fn-a")
        self.assertEqual(len(lines), dl.MAX_MATCHING_LINES)
        self.assertFalse(cut)

    def test_a_last_line_without_a_newline_is_read(self):
        lines, _ = dl.matching_lines([b"a\nfn-a last"], "fn-a")
        self.assertEqual(lines, ["fn-a last"])

    def test_lastmodified_forms(self):
        self.assertEqual(dl._iso_from_lastmodified("2026-12-23T10:46:06.000+0000"), "2026-12-23T10:46:06+00:00")
        self.assertEqual(dl._iso_from_lastmodified("2026-12-23T10:46:06Z"), "2026-12-23T10:46:06+00:00")
        self.assertIsNone(dl._iso_from_lastmodified("yesterday"))


if __name__ == "__main__":
    unittest.main()
