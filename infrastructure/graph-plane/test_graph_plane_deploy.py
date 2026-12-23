"""Tests for graph_plane_deploy.py (ENC-TSK-T84-0M). Run: python3 -m unittest infrastructure/graph-plane/test_graph_plane_deploy.py"""
import importlib.util
import io
import contextlib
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
        for part in ("!cancelled()", "needs.prepare.result == 'success'", "needs.plan.result == 'success'",
                     "needs.plan.outputs.has_changes == 'true'", "!inputs.plan_only"):
            self.assertIn(part, cond)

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


if __name__ == "__main__":
    unittest.main()
