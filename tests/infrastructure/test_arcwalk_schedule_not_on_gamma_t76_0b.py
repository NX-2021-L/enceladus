"""ENC-TSK-T76-0B (criterion 0): no arc-walk schedule on gamma.

ArcWalkMetricsSchedule and ArcWalkMetricsPermission of 02-compute.yaml exist only on the production plane (condition
NotGamma, empty EnvironmentSuffix). On gamma the rendered template no longer holds them, so gamma's own stack removes the
disabled rule; on production the rendered template is exactly what it was before the change (same resources, same resolved
properties). No AWS::Events::EventInvokeConfig is added (the role lacks the permission).
"""
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import cfn_env_resolver as r  # noqa: E402

TEMPLATE = ROOT / "infrastructure" / "cloudformation" / "02-compute.yaml"
BASELINE_REV = "0339476e48025634e39883ef205868e89bc3fa72"  # v4/main before this change
GATED = {"ArcWalkMetricsSchedule", "ArcWalkMetricsPermission"}


def _render(t, suffix):
    ctx = r.ResolveContext(r.build_params(t, {"EnvironmentSuffix": suffix}), region=r.DEFAULT_REGION, imports={})
    r.evaluate_conditions(t, ctx)
    out = {}
    for lid, res in (t.get("Resources") or {}).items():
        c = res.get("Condition")
        if c and not ctx.conditions.get(c, False):
            continue
        out[lid] = (res.get("Type"), r.resolve(res.get("Properties"), ctx))
    return out


def _without_u45_0a(rendered, namespace):
    """Drop what ENC-TSK-U45-0A added to the function's environment, after checking its value."""
    env = rendered["ArcWalkMetricsFunction"][1]["Environment"]["Variables"]
    env.pop("ARC_WALK_STATE_TABLE")
    assert env["CLOUDWATCH_NAMESPACE"] == namespace, env["CLOUDWATCH_NAMESPACE"]
    env["CLOUDWATCH_NAMESPACE"] = "Enceladus/ArcWalk"
    return rendered


def _baseline():
    try:
        raw = subprocess.run(
            ["git", "show", f"{BASELINE_REV}:infrastructure/cloudformation/02-compute.yaml"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
    except Exception:
        return None
    path = ROOT / ".t76_0b_baseline_tmp.yaml"
    path.write_text(raw)
    try:
        return r.load_template(path)
    finally:
        path.unlink()


class ArcWalkNotOnGammaTest(unittest.TestCase):
    def setUp(self):
        self.t = r.load_template(TEMPLATE)

    def test_both_resources_carry_the_condition(self):
        for lid in GATED:
            self.assertEqual(self.t["Resources"][lid].get("Condition"), "NotGamma", lid)

    def test_gamma_render_has_neither(self):
        g = _render(self.t, "-gamma")
        for lid in GATED:
            self.assertNotIn(lid, g)
        self.assertIn("ArcWalkMetricsFunction", g)  # the function itself stays on both planes

    def test_production_render_has_both_with_the_same_properties(self):
        p = _render(self.t, "")
        self.assertEqual(p["ArcWalkMetricsSchedule"][1]["ScheduleExpression"], "rate(1 hour)")
        self.assertEqual(p["ArcWalkMetricsSchedule"][1]["Name"], "enceladus-arc-walk-metrics-hourly")
        self.assertEqual(p["ArcWalkMetricsSchedule"][1]["State"], "ENABLED")
        self.assertEqual(p["ArcWalkMetricsPermission"][1]["Principal"], "events.amazonaws.com")

    def test_production_render_is_identical_to_before_and_gamma_loses_exactly_the_two(self):
        base = _baseline()
        if base is None:
            self.skipTest("baseline revision not available in this checkout")
        # production: identical rendered resources, apart from the state table's name (U45-0A)
        self.assertEqual(_without_u45_0a(_render(self.t, ""), "Enceladus/ArcWalk"), _render(base, ""))
        before_g = _render(base, "-gamma")
        after_g = _without_u45_0a(_render(self.t, "-gamma"), "Enceladus/ArcWalkGamma")
        self.assertEqual(set(before_g) - set(after_g), GATED)
        self.assertEqual(set(after_g) - set(before_g), set())
        for lid in after_g:
            self.assertEqual(before_g[lid], after_g[lid], lid)

    def test_each_plane_names_its_own_state_table(self):
        for suffix in ("", "-gamma"):
            env = _render(self.t, suffix)["ArcWalkMetricsFunction"][1]["Environment"]["Variables"]
            self.assertEqual(env["ARC_WALK_STATE_TABLE"], "enceladus-feed-publish-state" + suffix)

    def test_no_event_invoke_config_in_the_template(self):
        types = {res.get("Type") for res in self.t["Resources"].values()}
        self.assertNotIn("AWS::Lambda::EventInvokeConfig", types)


if __name__ == "__main__":
    unittest.main()
