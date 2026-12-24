"""Tests for tools/verify_graph_engine_contract.py (ENC-TSK-T84-0T)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_graph_engine_contract as G  # noqa: E402

LAYER = "arn:aws:lambda:us-west-2:000000000000:layer:io-kit-graph:7"


def copy_of(x):
    import copy
    return copy.deepcopy(x)


def fns(**per):
    return {n: {"env": e.get("env", {}), "layers": e.get("layers", [])} for n, e in per.items()}


class EvaluatePlaneTests(unittest.TestCase):
    def test_neo4j_plane_with_no_signal_agrees(self):
        f, _ = G.evaluate_plane("prod", "neo4j", fns(a={}, b={"env": {"X": "1"}}))
        self.assertEqual(f, [])

    def test_explicit_neo4j_value_is_not_a_disagreement(self):
        f, _ = G.evaluate_plane("prod", "neo4j", fns(a={"env": {"GRAPH_ENGINE": "neo4j"}}))
        self.assertEqual(f, [])

    def test_each_signal_fails_a_neo4j_plane(self):
        for label, fn in (
            ("engine", {"env": {"GRAPH_ENGINE": "falkordb"}}),
            ("layer", {"layers": [LAYER]}),
            ("connection", {"env": {"FALKORDB_HOST": "h"}}),
        ):
            f, _ = G.evaluate_plane("prod", "neo4j", fns(a=fn))
            self.assertEqual(len(f), 1, label)

    def test_stage_plane_needs_a_matching_signal(self):
        ok, _ = G.evaluate_plane("gamma", "dual-write", fns(a={"env": {"GRAPH_ENGINE": "dual-write"}}, b={}))
        self.assertEqual(ok, [])
        wrong, _ = G.evaluate_plane("gamma", "dual-write", fns(a={"env": {"GRAPH_ENGINE": "neo4j"}}))
        self.assertEqual(len(wrong), 1)
        none, _ = G.evaluate_plane("gamma", "dual-write", fns(a={}))
        self.assertEqual(len(none), 1)


class NegativeControlTests(unittest.TestCase):
    def test_control_passes_when_the_gate_bites(self):
        self.assertEqual(G.negative_control({"prod": "neo4j", "gamma": "neo4j"}, fns(a={}, b={})), [])

    def test_control_reports_a_blind_gate(self):
        orig = G.evaluate_plane
        try:
            G.evaluate_plane = lambda *a, **k: ([], [])
            self.assertEqual(len(G.negative_control({"prod": "neo4j"}, fns(a={}))), 3)
        finally:
            G.evaluate_plane = orig


class LiveTests(unittest.TestCase):
    def test_missing_functions_are_counted_not_failed(self):
        rendered = fns(a={}, b={})
        live, missing = G.live_plane(rendered, fetch=lambda n: None if n == "b" else {"env": {}, "layers": []})
        self.assertEqual(sorted(live), ["a"])
        self.assertEqual(missing, ["b"])


class ManifestTests(unittest.TestCase):
    def test_repo_manifest_pins_both_planes_and_production_is_neo4j(self):
        exp = G.load_expected()
        self.assertEqual(exp["prod"], "neo4j")
        self.assertIn("gamma", exp)

    def test_manifest_without_the_key_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"
            p.write_text(json.dumps({"functions": []}))
            with self.assertRaises(ValueError):
                G.load_expected(p)

    def test_the_real_templates_agree_with_the_manifest_today(self):
        exp = G.load_expected()
        for plane in ("prod", "gamma"):
            f, _ = G.evaluate_plane(plane, exp[plane], G.render_plane(G.COMPUTE_TEMPLATE, plane))
            self.assertEqual(f, [], plane)


if __name__ == "__main__":
    unittest.main()


class TemplateShapeTests(unittest.TestCase):
    """ENC-TSK-T84-0U: how the engine is selected."""

    PLANE = {"Fn::Not": [{"Fn::Equals": [{"Ref": "EnvironmentSuffix"}, ""]}]}

    def tpl(self, **over):
        t = {
            "Parameters": {"GraphEngineStage": {"Type": "String"}},
            "Conditions": {"IsFalkorDB": self.PLANE, "FalkorDBStageOn": {"Fn::And": [self.PLANE, {"Fn::Not": []}]}},
            "Resources": {
                "F": {"Type": "AWS::Lambda::Function", "Properties": {"Environment": {"Variables": {
                    "GRAPH_ENGINE": {"Fn::If": ["FalkorDBStageOn", {"Ref": "GraphEngineStage"}, {"Ref": "AWS::NoValue"}]}}}}},
            },
        }
        t.update(over)
        return t

    DUAL = {"Fn::If": ["FalkorDBStageOn", {"Ref": "GraphDualWriteGraph"}, {"Ref": "AWS::NoValue"}]}

    def with_callers(self, t):
        for name in G.GRAPH_CALLERS:
            t["Resources"][name] = copy_of(t["Resources"].pop("F")) if "F" in t["Resources"] else copy_of(t["Resources"][next(iter(G.GRAPH_CALLERS))])
        for name in G.DUAL_WRITE_CALLERS:  # ENC-TSK-T84-1G: the dual-write graph key rides three callers
            t["Resources"][name]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = copy_of(self.DUAL)
        return t

    def test_the_dual_write_key_must_sit_under_the_stage_condition_on_exactly_three_callers(self):
        t = self.with_callers(self.tpl())
        self.assertEqual(G.check_template_shape(t), [])
        t["Resources"]["GraphSyncFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = "bare"
        self.assertTrue(any("GRAPH_DUAL_WRITE_GRAPH is set outside a plane-keyed condition" in x for x in G.check_template_shape(t)))
        t = self.with_callers(self.tpl())
        del t["Resources"]["GraphHealthMetricsFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"]
        self.assertTrue(any("GRAPH_DUAL_WRITE_GRAPH sites are on" in x for x in G.check_template_shape(t)))
        t = self.with_callers(self.tpl())
        other = sorted(G.GRAPH_CALLERS - G.DUAL_WRITE_CALLERS)[0]  # a graph caller that is not one of the three
        t["Resources"][other]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = copy_of(self.DUAL)
        self.assertTrue(any("GRAPH_DUAL_WRITE_GRAPH sites are on" in x for x in G.check_template_shape(t)))

    def test_the_functions_with_the_stage_and_no_sink_are_two_pinned_sets(self):
        self.assertEqual(G.NO_SINK_CALLERS, G.GRAPH_CALLERS - G.DUAL_WRITE_CALLERS)
        self.assertEqual(G.NO_SINK_NO_WRITES & G.NO_SINK_KNOWN_GAP, frozenset())
        t = self.with_callers(self.tpl())
        self.assertEqual(G.check_template_shape(t), [])
        gone = sorted(G.NO_SINK_CALLERS)[0]  # a pinned function that gains a sink fails: the pin changes on purpose
        t["Resources"][gone]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = copy_of(self.DUAL)
        self.assertTrue(any("no-sink set" in f or "sites are on" in f for f in G.check_template_shape(t)))
        line = G.no_sink_line(G.GRAPH_CALLERS, G.DUAL_WRITE_CALLERS)
        self.assertIn("known gap, owner ENC-TSK-T85-0K): GraphQueryApiFunction", line)
        self.assertIn("lambda_function.py:2109", line)
        self.assertIn("flow_weight_refresh.py:295", line)
        self.assertTrue(line.endswith("no writes: ProdHealthMonitorFunction"))
        self.assertIn("UNPINNED: ExtraFunction", G.no_sink_line(G.GRAPH_CALLERS | {"ExtraFunction"}, G.DUAL_WRITE_CALLERS))

    def test_a_known_gap_without_an_owner_or_sites_fails(self):
        from unittest import mock
        t = self.with_callers(self.tpl())
        with mock.patch.object(G, "NO_SINK_KNOWN_GAP_OWNER", " "):
            self.assertTrue(any("no owner" in f for f in G.check_template_shape(t)))
        with mock.patch.object(G, "NO_SINK_KNOWN_GAP_SITES", ()):
            self.assertTrue(any("no owner" in f for f in G.check_template_shape(t)))

    def test_the_real_template_passes(self):
        import cfn_env_resolver as R
        self.assertEqual(G.check_template_shape(R.load_template(G.COMPUTE_TEMPLATE)), [])

    def test_well_formed_template_passes(self):
        t = self.with_callers(self.tpl())
        self.assertEqual(G.check_template_shape(t), [])

    def test_a_missing_or_extra_caller_fails(self):
        t = self.with_callers(self.tpl())
        gone = t["Resources"].pop("Neo4jBackupFunction")
        self.assertTrue(any("missing=['Neo4jBackupFunction']" in x for x in G.check_template_shape(t)))
        t["Resources"]["Neo4jBackupFunction"] = gone
        t["Resources"]["Other"] = copy_of(gone)
        self.assertTrue(any("extra=['Other']" in x for x in G.check_template_shape(t)))

    def test_ifalkordb_as_parameter_fails(self):
        t = self.tpl()
        t["Parameters"]["IsFalkorDB"] = {"Type": "String"}
        self.assertTrue(any("never a Parameter" in x for x in G.check_template_shape(t)))

    def test_not_the_plane_expression_fails(self):
        t = self.tpl()
        t["Conditions"]["IsFalkorDB"] = {"Fn::Equals": [{"Ref": "Environment"}, "gamma"]}
        self.assertTrue(any("exactly" in x for x in G.check_template_shape(t)))

    def test_bare_engine_value_fails(self):
        t = self.tpl()
        t["Resources"]["F"]["Properties"]["Environment"]["Variables"]["GRAPH_ENGINE"] = "falkordb"
        self.assertTrue(any("outside a plane-keyed condition" in x for x in G.check_template_shape(t)))

    def test_bare_connection_variable_and_layer_fail(self):
        t = self.tpl()
        t["Resources"]["F"]["Properties"]["Environment"]["Variables"]["FALKORDB_HOST"] = "h"
        t["Resources"]["F"]["Properties"]["Layers"] = [LAYER]
        out = G.check_template_shape(t)
        self.assertEqual(len([x for x in out if "outside a plane-keyed condition" in x or "layer is attached" in x]), 2)

    def test_if_on_a_non_plane_condition_fails(self):
        t = self.tpl()
        t["Resources"]["F"]["Properties"]["Environment"]["Variables"]["GRAPH_ENGINE"] = {"Fn::If": ["IsProduction", "x", "y"]}
        self.assertTrue(any("outside a plane-keyed condition" in x for x in G.check_template_shape(t)))

    def test_conditioned_resource_may_carry_the_layer(self):
        t = self.tpl()
        t = self.with_callers(t)
        t["Resources"]["P"] = {"Condition": "FalkorDBStageOn", "Type": "X", "Properties": {"Layers": [LAYER]}}
        self.assertEqual(G.check_template_shape(t), [])


class StageDeclarationTests(unittest.TestCase):
    def check(self, text, gamma="neo4j"):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "gamma.yaml"
            p.write_text(text)
            return G.check_stage_declaration(p, {"gamma": gamma, "prod": "neo4j"})

    def test_matching_value_passes(self):
        self.assertEqual(self.check('graph_engine_stage: "neo4j"\ngraph_dual_write_graph: ""\n'), [])

    def test_mismatch_fails(self):
        self.assertEqual(len(self.check('graph_engine_stage: "dual-write"\n')), 1)

    def test_missing_key_fails(self):
        self.assertEqual(len(self.check("env_name: x\n")), 1)

    def test_the_dual_write_key_must_match_the_script_pattern(self):
        for bad in ("1graph", "has.dot", "x" * 65):
            self.assertEqual(len(self.check('graph_engine_stage: "dual-write"\ngraph_dual_write_graph: "%s"\n' % bad, gamma="dual-write")), 1, bad)
        self.assertEqual(self.check('graph_engine_stage: "dual-write"\ngraph_dual_write_graph: "enceladus"\n', gamma="dual-write"), [])

    def test_the_dual_write_key_is_required_and_non_empty_off_neo4j(self):
        self.assertEqual(self.check('graph_engine_stage: "neo4j"\ngraph_dual_write_graph: ""\n'), [])
        self.assertEqual(len(self.check('graph_engine_stage: "neo4j"\n')), 1)  # the key line is missing
        self.assertEqual(self.check('graph_engine_stage: "dual-write"\ngraph_dual_write_graph: "g1"\n', gamma="dual-write"), [])
        self.assertEqual(len(self.check('graph_engine_stage: "dual-write"\ngraph_dual_write_graph: ""\n', gamma="dual-write")), 1)

    def test_the_real_file_agrees_with_the_manifest(self):
        self.assertEqual(G.check_stage_declaration(G.GAMMA_ENV_FILE, G.load_expected()), [])
