"""Tests for graph_plane_deploy.py (ENC-TSK-T84-0M). Run: python3 -m unittest infrastructure/graph-plane/test_graph_plane_deploy.py"""
import importlib.util
import io
import contextlib
import json
import pathlib
import types
import unittest

_spec = importlib.util.spec_from_file_location("gpd", pathlib.Path(__file__).with_name("graph_plane_deploy.py"))
gpd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gpd)

SHA = "a" * 64
IMG = "sha256:" + "b" * 64
LAYER = "arn:aws:lambda:us-west-2:123456789012:layer:io-kit-graph:5"


def ns(**kw):
    base = dict(part="network", plane="gamma", cost_pr="", engine_image_tag="", image_sha256="", expected_image_id="",
                release_tag="", image_source="release", image_digest="", asset_name="", layer_arn="", caller_roles="", host_endpoint="", ami_id="", alarm_topic_arn="")
    base.update(kw)
    return types.SimpleNamespace(**base)


def run(fn, a):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        rc = fn(a)
    return rc, out.getvalue()


class ValidateTests(unittest.TestCase):
    def test_billed_parts_need_a_cost_pr(self):
        self.assertEqual(run(gpd.validate, ns(part="network"))[0], 1)
        self.assertEqual(run(gpd.validate, ns(part="network", cost_pr="1994"))[0], 0)

    def test_latest_and_old_tags_refused(self):
        for tag in ("latest", "6.0.2", "v5.9.0", "6.0", ""):
            a = ns(part="image", cost_pr="1", engine_image_tag=tag, image_sha256=SHA, release_tag="r", asset_name="x.tar.gz")
            self.assertEqual(run(gpd.validate, a)[0], 1, tag)
        for tag in ("6.0.3", "v6.0.3", "6.1.0", "7.0.0"):
            a = ns(part="image", engine_image_tag=tag, image_sha256=SHA, release_tag="r", asset_name="x.tar.gz")
            self.assertEqual(run(gpd.validate, a)[0], 0, tag)

    def test_host_with_both_image_values_empty_reads_them_from_the_pointer(self):
        a = ns(part="host", cost_pr="1", engine_image_tag="6.0.3", asset_name="e.tar.gz")
        self.assertEqual(run(gpd.validate, a)[0], 0)

    def test_host_with_only_one_image_value_is_refused(self):
        for kw in (dict(image_sha256=SHA), dict(expected_image_id=IMG)):
            a = ns(part="host", cost_pr="1", engine_image_tag="6.0.3", asset_name="e.tar.gz", **kw)
            self.assertNotEqual(run(gpd.validate, a)[0], 0, kw)

    def test_host_with_both_values_still_validates_them(self):
        a = ns(part="host", cost_pr="1", engine_image_tag="6.0.3", asset_name="e.tar.gz", image_sha256="zz", expected_image_id=IMG)
        self.assertNotEqual(run(gpd.validate, a)[0], 0)

    def test_the_image_part_writes_the_pointer_and_the_plan_job_reads_it(self):
        import pathlib
        wf = (pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml").read_text()
        self.assertIn('"s3://${bucket}/image/latest.json"', wf)
        self.assertIn("Read the image values from the pointer object", wf)
        self.assertIn("inputs.image_sha256 == '' && inputs.expected_image_id == ''", wf)

    def test_function_wants_names_not_arns(self):
        ok = ns(part="function", layer_arn=LAYER, caller_roles="a-role,b-role")
        self.assertEqual(run(gpd.validate, ok)[0], 0)
        self.assertEqual(run(gpd.validate, ns(part="function", layer_arn=LAYER, caller_roles="arn:aws:iam::1:role/x"))[0], 1)
        self.assertEqual(run(gpd.validate, ns(part="function", layer_arn=LAYER, caller_roles=",".join("r%d" % i for i in range(7))))[0], 1)
        self.assertEqual(run(gpd.validate, ns(part="function", layer_arn="latest", caller_roles="a"))[0], 1)


class PublicSourceTests(unittest.TestCase):
    def test_public_image_needs_a_pinned_digest_not_a_sha(self):
        base = dict(part="image", cost_pr="", engine_image_tag="v6.0.3", asset_name="x.tar.gz", image_source="public")
        self.assertEqual(run(gpd.validate, ns(**base, image_digest=IMG))[0], 0)
        self.assertEqual(run(gpd.validate, ns(**base, image_digest="latest"))[0], 1)
        self.assertEqual(run(gpd.validate, ns(**base))[0], 1)

    def test_release_source_still_needs_sha_and_release(self):
        self.assertEqual(run(gpd.validate, ns(part="image", engine_image_tag="6.0.3", asset_name="x.tar.gz"))[0], 1)


class LabelStateTests(unittest.TestCase):
    def ev(self, kind, name="cost-approved", actor="Bot"):
        return {"event": kind, "label": {"name": name}, "actor": {"type": actor, "login": "x"}, "created_at": "t"}

    def test_present_label_counts_whoever_applied_it(self):
        self.assertIsNotNone(gpd.label_state([self.ev("labeled", actor="Bot")]))
        self.assertIsNotNone(gpd.label_state([self.ev("labeled", actor="User")]))

    def test_removed_or_other_label_does_not_count(self):
        self.assertIsNone(gpd.label_state([]))
        self.assertIsNone(gpd.label_state([self.ev("labeled"), self.ev("unlabeled")]))
        self.assertIsNone(gpd.label_state([self.ev("labeled", name="other")]))
        self.assertIsNotNone(gpd.label_state([self.ev("labeled"), self.ev("unlabeled"), self.ev("labeled")]))


class PlaneLabelTests(unittest.TestCase):
    def ev(self, name):
        return {"event": "labeled", "label": {"name": name}, "actor": {"type": "Bot", "login": "x"}, "created_at": "t"}

    def test_required_label_per_plane(self):
        self.assertEqual(gpd.required_label("gamma"), "cost-approved")
        self.assertEqual(gpd.required_label("prod"), "cost-approved-prod")

    def test_gamma_label_does_not_satisfy_production(self):
        events = [self.ev("cost-approved")]
        self.assertIsNotNone(gpd.label_state(events, gpd.required_label("gamma")))
        self.assertIsNone(gpd.label_state(events, gpd.required_label("prod")))

    def test_production_label_is_not_needed_for_gamma(self):
        self.assertIsNotNone(gpd.label_state([self.ev("cost-approved")], gpd.required_label("gamma")))
        self.assertIsNotNone(gpd.label_state([self.ev("cost-approved-prod")], gpd.required_label("prod")))
        self.assertIsNone(gpd.label_state([self.ev("cost-approved-prod")], gpd.required_label("gamma")))


class ParamsTests(unittest.TestCase):
    def test_host_params_have_no_default_slots(self):
        rc, out = run(gpd.params, ns(part="host", engine_image_tag="v6.0.3", image_sha256=SHA, expected_image_id=IMG, asset_name="e.tar.gz"))
        self.assertEqual(rc, 0)
        self.assertIn("Plane=gamma", out)
        self.assertIn("EngineImageTag=v6.0.3", out)
        self.assertIn("ImageTarballKey=image/falkordb-engine-6.0.3-" + SHA[:12] + "-e.tar.gz", out)
        self.assertNotIn("AmiId", out)

    def test_function_params_number_the_roles(self):
        _, out = run(gpd.params, ns(part="function", layer_arn=LAYER, caller_roles="x, y", host_endpoint="h.internal"))
        self.assertIn("CallerRoleName1=x", out)
        self.assertIn("CallerRoleName2=y", out)
        self.assertIn("HostEndpoint=h.internal", out)


class OpsWorkflowTests(unittest.TestCase):
    """ENC-TSK-T84-1F: the ops workflow is gamma only, gated by the gamma Environment, and writes to a log group the network stack owns."""

    @classmethod
    def setUpClass(cls):
        import pathlib
        root = pathlib.Path(__file__).resolve().parents[2]
        cls.root = root
        cls.wf = (root / ".github" / "workflows" / "graph-plane-ops.yml").read_text()

    def test_gamma_only_and_v4_main_only(self):
        self.assertIn("environment: gamma", self.wf)
        self.assertNotIn("environment: prod", self.wf)
        self.assertIn('refs/heads/v4/main', self.wf)
        self.assertIn("--plane gamma", self.wf)
        self.assertNotIn("inputs.plane", self.wf)

    def test_evidence_goes_through_the_function_and_the_function_logs_what_it_serves(self):
        fn = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        self.assertIn("--evidence-sink function", self.wf)
        self.assertNotIn("evidence-log-group", self.wf)
        self.assertIn('GRAPH_EVIDENCE ', fn)
        self.assertIn('[GRAPH-OP]', fn)
        self.assertIn("_MAX_EVIDENCE", fn)
        self.assertIn("bad evidence chunk", fn)

    def test_the_inline_function_code_fits_the_lambda_limit(self):
        import textwrap
        fn = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        code = fn.split("ZipFile: |\n", 1)[1].split("      Tags:", 1)[0]
        self.assertLess(len(textwrap.dedent(code)), 4096)

    def _handler(self):
        import textwrap
        fn = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        code = textwrap.dedent(fn.split("ZipFile: |\n", 1)[1].split("      Tags:", 1)[0]).replace("import boto3", "boto3 = None")
        ns = {}
        exec(code, ns)
        return ns["handler"]

    def test_the_evidence_op_prints_one_prefixed_line_and_refuses_bad_chunks(self):
        import contextlib
        h = self._handler()
        good = {"op": "evidence", "doc": '{"a":1}', "seq": 0, "total": 1, "run_id": "a" * 32, "command": "probe"}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(h(dict(good), None), {"ok": True})
        self.assertTrue(buf.getvalue().startswith("GRAPH_EVIDENCE {"))
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 1)
        for bad in (dict(good, doc={"a": 1}), dict(good, seq=1), dict(good, doc="x" * 200001), dict(good, run_id="zz"), dict(good, command="query")):
            with self.assertRaises(ValueError):
                h(bad, None)

    def test_the_function_never_logs_parameters_or_rows(self):
        fn = (self.root / "infrastructure" / "graph-plane" / "graph-function.yaml").read_text()
        served = fn.split("def _served", 1)[1].split("def handler", 1)[0]
        served = "\n".join(line for line in served.splitlines() if not line.strip().startswith("#"))
        for forbidden in ("params", "cypher", "rows", "result_set"):
            self.assertNotIn(forbidden, served)

    def test_a_real_load_needs_a_vector_mode(self):
        self.assertIn("a real export-load needs vectors", self.wf)


class WorkflowConditionTests(unittest.TestCase):
    """A job whose needs chain contains a job that can be skipped (it has an `if`) is itself skipped by the implicit
    success() unless its own `if` carries an explicit status function. That made the apply job skip on every gamma run,
    because health_gate (production only) is always skipped there (ENC-TSK-T84-0S)."""

    STATUS = ("always()", "!cancelled()", "success()", "failure()")

    def test_jobs_downstream_of_skippable_jobs_have_a_status_function(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        path = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml"
        jobs = yaml.safe_load(path.read_text())["jobs"]

        def needs(name):
            n = jobs[name].get("needs", [])
            return [n] if isinstance(n, str) else list(n)

        def closure(name, seen=None):
            seen = set() if seen is None else seen
            for d in needs(name):
                if d not in seen:
                    seen.add(d)
                    closure(d, seen)
            return seen

        for name in jobs:
            if any("if" in jobs[d] for d in closure(name)):
                cond = str(jobs[name].get("if", ""))
                self.assertTrue(any(s in cond for s in self.STATUS), f"job {name} needs a skippable job but has no status function in its if")

    def test_apply_does_not_read_the_string_form_of_plan_only(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        path = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml"
        apply_if = str(yaml.safe_load(path.read_text())["jobs"]["apply"]["if"])
        self.assertIn("!inputs.plan_only", apply_if)
        self.assertNotIn("github.event.inputs.plan_only", apply_if)


    def _jobs(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        path = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows" / "graph-plane-deploy.yml"
        return yaml.safe_load(path.read_text())["jobs"]

    def test_health_gate_result_is_named_by_plan_and_apply(self):
        jobs = self._jobs()
        self.assertIn("health_gate", jobs["apply"]["needs"])
        for name in ("plan", "apply"):
            cond = str(jobs[name]["if"])
            # success always passes the gate; skipped passes only on gamma; failed, cancelled and skipped-on-prod do not
            self.assertIn("needs.health_gate.result == 'success'", cond, name)
            self.assertIn("(inputs.plane == 'gamma' && needs.health_gate.result == 'skipped')", cond, name)
            self.assertNotIn("needs.health_gate.result == 'skipped')", cond.replace("(inputs.plane == 'gamma' && needs.health_gate.result == 'skipped')", ""), name)

    def test_apply_names_every_other_result(self):
        cond = str(self._jobs()["apply"]["if"])
        for part in ("!cancelled()", "needs.prepare.result == 'success'", "needs.plan.result == 'success'", "!inputs.plan_only"):
            self.assertIn(part, cond)
        # has_changes gates the EXECUTE step only: termination protection must also run when the plan shows no changes
        self.assertNotIn("has_changes", cond)

    def test_execute_step_needs_changes_and_protection_step_does_not(self):
        steps = {s.get("name", ""): s for s in self._jobs()["apply"]["steps"]}
        execute = next(v for k, v in steps.items() if k.startswith("Execute the reviewed change set"))
        self.assertIn("has_changes == 'true'", str(execute["if"]))
        protect = next(v for k, v in steps.items() if k.startswith("Termination protection on"))
        self.assertNotIn("has_changes", str(protect["if"]))
        self.assertIn("inputs.part == 'network'", str(protect["if"]))
        self.assertIn("inputs.part == 'host'", str(protect["if"]))
        self.assertIn("protect", protect["run"])
        self.assertIn("wait-stack", execute["run"])
        self.assertNotIn("stack-update-complete", execute["run"])
        self.assertNotIn("stack-create-complete", execute["run"])

    def test_prepare_refuses_production_by_manifest(self):
        steps = self._jobs()["prepare"]["steps"]
        gate = [s for s in steps if "engine-gate" in str(s.get("run", ""))]
        self.assertEqual(len(gate), 1)

    def test_no_condition_reads_the_string_form_of_an_input(self):
        def walk(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == "if":
                        yield str(v)
                    yield from walk(v)
            elif isinstance(node, list):
                for v in node:
                    yield from walk(v)

        for cond in walk(self._jobs()):
            self.assertNotIn("github.event.inputs", cond, cond)


class StackWaitTests(unittest.TestCase):
    def run_wait(self, statuses, es=None, **kw):
        it = iter(statuses)
        last = [statuses[-1]]
        def read():
            try:
                last[0] = next(it)
            except StopIteration:
                pass
            return last[0]
        clock = [0]
        def now():
            return clock[0]
        def sleep(n):
            clock[0] += n
        es_it = iter(es or [])
        def read_es():
            try:
                return next(es_it)
            except StopIteration:
                return "EXECUTE_COMPLETE"
        return gpd.wait_for_stack(read, read_es, sleep=sleep, now=now, log=lambda *_: None, **kw)

    def test_classify_puts_rollback_before_in_progress(self):
        for s in ("ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE", "CREATE_FAILED", "UPDATE_ROLLBACK_IN_PROGRESS", "DELETE_COMPLETE", "NONE"):
            self.assertEqual(gpd.classify_stack(s), "failed", s)
        for s in ("CREATE_COMPLETE", "UPDATE_COMPLETE"):
            self.assertEqual(gpd.classify_stack(s), "done", s)
        for s in ("CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS", "REVIEW_IN_PROGRESS"):
            self.assertEqual(gpd.classify_stack(s), "wait", s)

    def test_create_completes_with_no_dependence_on_change_set_type(self):
        ok, status = self.run_wait(["CREATE_IN_PROGRESS", "CREATE_IN_PROGRESS", "CREATE_COMPLETE"])
        self.assertTrue(ok)
        self.assertEqual(status, "CREATE_COMPLETE")

    def test_update_completes(self):
        ok, _ = self.run_wait(["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE"])
        self.assertTrue(ok)

    def test_rollback_is_a_failure_at_once(self):
        ok, status = self.run_wait(["CREATE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE"])
        self.assertFalse(ok)
        self.assertEqual(status, "ROLLBACK_IN_PROGRESS")

    def test_a_stale_complete_before_the_change_set_starts_is_not_accepted(self):
        # UPDATE_COMPLETE (the old state) is read while the change set still says AVAILABLE; then it starts and finishes
        ok, status = self.run_wait(["UPDATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE"],
                                   es=["AVAILABLE", "AVAILABLE", "EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE"])
        self.assertTrue(ok)

    def test_a_complete_stack_with_an_unreadable_change_set_is_accepted_after_the_grace(self):
        ok, _ = self.run_wait(["CREATE_COMPLETE"] * 10, es=[""] * 10, grace=60, interval=20)
        self.assertTrue(ok)

    def test_the_wait_is_capped(self):
        ok, status = self.run_wait(["CREATE_IN_PROGRESS"] * 200, timeout=100, interval=20)
        self.assertFalse(ok)
        self.assertIn("timed out", status)


class EngineGateTests(unittest.TestCase):
    def gate(self, plane, manifest):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "m.json"
            p.write_text(json.dumps(manifest))
            ns_ = types.SimpleNamespace(plane=plane, manifest=str(p))
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    return gpd.engine_gate(ns_)
            except SystemExit as e:
                return e.code

    def test_prod_is_refused_while_the_manifest_says_neo4j(self):
        self.assertEqual(self.gate("prod", {"expected_graph_engine": {"prod": "neo4j", "gamma": "neo4j"}}), 1)

    def test_gamma_is_never_refused_here(self):
        self.assertEqual(self.gate("gamma", {"expected_graph_engine": {"prod": "neo4j", "gamma": "neo4j"}}), 0)

    def test_prod_is_allowed_once_the_manifest_names_falkordb(self):
        self.assertEqual(self.gate("prod", {"expected_graph_engine": {"prod": "falkordb", "gamma": "falkordb"}}), 0)

    def test_a_manifest_without_the_key_refuses_prod(self):
        self.assertEqual(self.gate("prod", {}), 1)

    def test_the_repo_manifest_refuses_prod_today(self):
        real = pathlib.Path(__file__).resolve().parents[2] / "infrastructure" / "lambda_workflow_manifest.json"
        ns_ = types.SimpleNamespace(plane="prod", manifest=str(real))
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            gpd.engine_gate(ns_)
        self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
