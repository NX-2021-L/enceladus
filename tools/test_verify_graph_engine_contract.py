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


# ENC-TSK-T87-0G: the gate tests below judge the plane STAGE, so they read an all-empty reader file of their own. The committed
# reader-engines.gamma.yaml changes with every reader flip and must not turn these tests red (a flip is judged in test_reader_flip_gate_t87_0g).
_EMPTY_READERS = "".join(f'{k}: ""\n' for k in G.READERS)


def _empty_reader_file(directory) -> Path:
    p = Path(directory) / "reader-engines.empty.yaml"
    p.write_text(_EMPTY_READERS)
    return p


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
            self.assertEqual(len(G.negative_control({"prod": "neo4j"}, fns(a={}))), 5)   # 3 poisons, a flipped reader on production, a flip at stage neo4j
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
        with tempfile.TemporaryDirectory() as d:
            readers = _empty_reader_file(d)
            for plane in ("prod", "gamma"):
                f, _ = G.evaluate_plane(plane, exp[plane], G.render_plane(G.COMPUTE_TEMPLATE, plane, reader_file=readers))
                self.assertEqual(f, [], plane)


if __name__ == "__main__":
    unittest.main()


class TemplateShapeTests(unittest.TestCase):
    """ENC-TSK-T84-0U: how the engine is selected."""

    PLANE = {"Fn::Not": [{"Fn::Equals": [{"Ref": "EnvironmentSuffix"}, ""]}]}

    def tpl(self, **over):
        stage = {"Fn::Not": [{"Fn::Equals": [{"Ref": "GraphEngineStage"}, "neo4j"]}]}
        t = {
            "Parameters": {"GraphEngineStage": {"Type": "String"},
                           **{v[1]: {"Type": "String", "Default": "", "AllowedValues": ["", "falkordb"]} for v in G.READERS.values()}},
            "Conditions": {G.PRODUCTION_SWITCH: {"Fn::Equals": ["closed", "open"]},
                           "IsFalkorDB": {"Fn::Or": [self.PLANE, {"Condition": G.PRODUCTION_SWITCH}]},
                           "FalkorDBStageOn": {"Fn::And": [{"Condition": "IsFalkorDB"}, stage]},
                           **{v[2]: {"Fn::And": [{"Condition": "IsFalkorDB"}, stage, {"Fn::Equals": [{"Ref": v[1]}, "falkordb"]}]}
                              for v in G.READERS.values()}},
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
        for name in G.DUAL_WRITE_CALLERS:  # ENC-TSK-T84-1G / T85-0K: the dual-write graph key rides four callers
            t["Resources"][name]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = copy_of(self.DUAL)
        for name in G.DUAL_WRITE_WAIT_CALLERS:  # ENC-TSK-T85-0K: the replay budget of the refresh, under the stage
            t["Resources"][name]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_WAIT_S"] = {
                "Fn::If": ["FalkorDBStageOn", "15", {"Ref": "AWS::NoValue"}]}
        for key, (res, _param, cond, _base) in G.READERS.items():  # ENC-TSK-T87-0G: each reader's engine sits under its own flip
            v = t["Resources"][res]["Properties"]["Environment"]["Variables"]
            v["GRAPH_ENGINE"] = {"Fn::If": [cond, "falkordb", copy_of(v["GRAPH_ENGINE"])]}
        for name in G.DUAL_WRITE_FLIP_CALLERS:  # the key only under the flip, on the two readers that have no key at the stage
            cond = next(c for r, _p, c, _b in G.READERS.values() if r == name)
            t["Resources"][name]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = {
                "Fn::If": [cond, {"Ref": "GraphDualWriteGraph"}, {"Ref": "AWS::NoValue"}]}
        return t

    def test_the_dual_write_key_must_sit_under_the_stage_condition_on_exactly_four_callers(self):
        t = self.with_callers(self.tpl())
        self.assertEqual(G.check_template_shape(t), [])
        t["Resources"]["GraphSyncFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = "bare"
        self.assertTrue(any("GRAPH_DUAL_WRITE_GRAPH is set outside a plane-keyed condition" in x for x in G.check_template_shape(t)))
        t = self.with_callers(self.tpl())
        del t["Resources"]["GraphHealthMetricsFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"]
        self.assertTrue(any("GRAPH_DUAL_WRITE_GRAPH sites under the stage are on" in x for x in G.check_template_shape(t)))
        t = self.with_callers(self.tpl())
        other = sorted(G.GRAPH_CALLERS - G.DUAL_WRITE_CALLERS - G.DUAL_WRITE_FLIP_CALLERS)
        self.assertEqual(other, [])        # the five callers are exactly the four with the key and the one with it under the flip
        t = self.with_callers(self.tpl())
        t["Resources"]["ProdHealthMonitorFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = copy_of(self.DUAL)
        self.assertTrue(any("under a reader's own flip" in x for x in G.check_template_shape(t)))   # the key at the stage on a reader

    def test_the_replay_wait_must_sit_under_the_stage_condition_on_graph_query_api_only(self):  # ENC-TSK-T85-0K
        t = self.with_callers(self.tpl())
        self.assertEqual(G.check_template_shape(t), [])
        del t["Resources"]["GraphQueryApiFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_WAIT_S"]
        self.assertTrue(any("GRAPH_DUAL_WRITE_WAIT_S must be an !If on FalkorDBStageOn" in x for x in G.check_template_shape(t)))
        t = self.with_callers(self.tpl())
        t["Resources"]["GraphQueryApiFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_WAIT_S"] = "15"
        self.assertTrue(any("GRAPH_DUAL_WRITE_WAIT_S must be an !If on FalkorDBStageOn" in x for x in G.check_template_shape(t)))
        t = self.with_callers(self.tpl())
        t["Resources"]["GraphSyncFunction"]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_WAIT_S"] = copy_of(self.DUAL)
        self.assertTrue(any("GRAPH_DUAL_WRITE_WAIT_S must be an !If on FalkorDBStageOn" in x for x in G.check_template_shape(t)))

    def test_the_functions_with_the_stage_and_no_sink_are_two_pinned_sets(self):
        self.assertEqual(G.NO_SINK_CALLERS, G.GRAPH_CALLERS - G.DUAL_WRITE_CALLERS)
        self.assertEqual(G.NO_SINK_NO_WRITES & G.NO_SINK_KNOWN_GAP, frozenset())
        t = self.with_callers(self.tpl())
        self.assertEqual(G.check_template_shape(t), [])
        gone = sorted(G.NO_SINK_CALLERS)[0]  # a pinned function that gains a sink fails: the pin changes on purpose
        t["Resources"][gone]["Properties"]["Environment"]["Variables"]["GRAPH_DUAL_WRITE_GRAPH"] = copy_of(self.DUAL)
        self.assertTrue(any("no-sink set" in f or "sites are on" in f for f in G.check_template_shape(t)))
        line = G.no_sink_line(G.GRAPH_CALLERS, G.DUAL_WRITE_CALLERS)
        self.assertEqual(G.NO_SINK_KNOWN_GAP, frozenset())   # ENC-TSK-T85-0K closed the only known gap
        self.assertNotIn("known gap", line)
        self.assertTrue(line.endswith("no writes: ProdHealthMonitorFunction"))
        self.assertIn("UNPINNED: ExtraFunction", G.no_sink_line(G.GRAPH_CALLERS | {"ExtraFunction"}, G.DUAL_WRITE_CALLERS))

    def test_a_known_gap_without_an_owner_or_sites_fails(self):
        from unittest import mock
        t = self.with_callers(self.tpl())
        with mock.patch.object(G, "NO_SINK_KNOWN_GAP", frozenset({"ProdHealthMonitorFunction"})), \
                mock.patch.object(G, "NO_SINK_NO_WRITES", frozenset()), \
                mock.patch.object(G, "NO_SINK_KNOWN_GAP_OWNER", " "):
            self.assertTrue(any("no owner" in f for f in G.check_template_shape(t)))
        with mock.patch.object(G, "NO_SINK_KNOWN_GAP", frozenset({"ProdHealthMonitorFunction"})), \
                mock.patch.object(G, "NO_SINK_NO_WRITES", frozenset()), \
                mock.patch.object(G, "NO_SINK_KNOWN_GAP_SITES", ()):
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


class ProductionSwitchTests(unittest.TestCase):
    """ENC-TSK-V42-0A: a production graph plane can be opened by one line, and until then production renders nothing of the engine."""

    CLOSED = 'ProductionGraphEngineOpen: !Equals ["closed", "open"]'
    OPEN = 'ProductionGraphEngineOpen: !Equals ["open", "open"]'
    FUNCTION_YAML = G.REPO_ROOT / "infrastructure" / "graph-plane" / "graph-function.yaml"

    def render(self, plane, opened, stage="dual-write", flips=()):
        """Every resource of the compute template as the plane would receive it: name -> resolved resource."""
        import cfn_env_resolver as R
        text = G.COMPUTE_TEMPLATE.read_text()
        self.assertEqual(text.count(self.CLOSED), 1)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "02-compute.yaml"
            p.write_text(text.replace(self.CLOSED, self.OPEN) if opened else text)
            t = R.load_template(p)
        params = dict(G.PLANES[plane], GraphEngineStage=stage, GraphDualWriteGraph="enceladus")
        params.update({G.READERS[k][1]: "falkordb" for k in flips})
        ctx = R.ResolveContext(R.build_params(t, params))
        ctx.conditions = R.evaluate_conditions(t, ctx)
        return {k: R.resolve(v, ctx) for k, v in t["Resources"].items()
                if not v.get("Condition") or ctx.conditions[v["Condition"]]}

    def env(self, resources, logical_id):
        return resources[logical_id]["Properties"]["Environment"]["Variables"]

    def plane_function_name(self, plane):
        """The name the graph-plane function stack of this plane creates."""
        import cfn_env_resolver as R
        name = R.load_template(self.FUNCTION_YAML)["Resources"]["GraphFunction"]["Properties"]["FunctionName"]["Fn::Sub"]
        return name.replace("${Plane}", plane)

    def test_closed_production_takes_nothing_from_any_stage_or_reader_setting(self):
        base = self.render("prod", False, stage="neo4j")
        for stage in ("dual-write", "falkordb"):
            r = self.render("prod", False, stage=stage, flips=tuple(G.READERS))
            self.assertNotIn("GraphCallersInvokeGraphFunction", r)
            self.assertNotIn("Neo4jBackupSecondSchedule", r)
            for lid in G.GRAPH_CALLERS:
                self.assertEqual(r[lid]["Properties"], base[lid]["Properties"], lid)

    def test_open_production_at_neo4j_renders_as_closed_production(self):
        self.assertEqual(json.dumps(self.render("prod", True, stage="neo4j"), sort_keys=True, default=str),
                         json.dumps(self.render("prod", False, stage="neo4j"), sort_keys=True, default=str))

    REPLAY = ("GraphReplayQueue", "GraphReplayDeadLetterQueue", "GraphReplaySchedule", "GraphReplayPermission",
              "GraphReplayWriterAccess", "GraphReplayDepthRead")

    def test_closed_production_takes_nothing_of_the_replay_and_an_open_plane_takes_all_of_it(self):  # ENC-TSK-V41-0G
        for stage in ("neo4j", "dual-write", "falkordb"):
            r = self.render("prod", False, stage=stage, flips=tuple(G.READERS))
            self.assertFalse(set(self.REPLAY) & set(r), stage)
            for lid in ("GraphSyncFunction", "Neo4jBackupFunction"):
                self.assertNotIn("GRAPH_REPLAY", json.dumps(r[lid], default=str), lid)
        r = self.render("gamma", False)
        self.assertEqual(set(self.REPLAY), set(self.REPLAY) & set(r))
        self.assertIn("GRAPH_REPLAY_QUEUE_URL", self.env(r, "GraphSyncFunction"))

    def test_both_planes_name_the_function_their_graph_plane_stack_creates(self):
        for plane, opened in (("prod", True), ("gamma", False), ("gamma", True)):
            r = self.render(plane, opened)
            want = self.plane_function_name(plane)
            for lid in G.GRAPH_CALLERS:
                self.assertEqual(self.env(r, lid)["FALKORDB_FUNCTION_NAME"], want, (plane, lid))
                self.assertEqual(self.env(r, lid)["GRAPH_ENGINE"], "dual-write", (plane, lid))
            arn = r["GraphCallersInvokeGraphFunction"]["Properties"]["PolicyDocument"]["Statement"][0]["Resource"]
            self.assertTrue(arn.endswith(f":function:{want}"), arn)
        self.assertEqual(self.plane_function_name("prod"), "enceladus-graph-prod-fn")

    def test_each_reader_can_be_flipped_on_open_production(self):
        for key, (res, _param, _cond, _base) in G.READERS.items():
            r = self.render("prod", True, flips=(key,))
            self.assertEqual(self.env(r, res)["GRAPH_ENGINE"], "falkordb", key)
            self.assertEqual(self.env(r, res)["GRAPH_DUAL_WRITE_GRAPH"], "enceladus", key)
            self.assertEqual(self.env(r, "GraphSyncFunction")["GRAPH_ENGINE"], "dual-write", key)

    def test_the_read_comparison_target_stays_on_gamma(self):
        ids = lambda r: [t["Id"] for t in r["Neo4jBackupSecondSchedule"]["Properties"]["Targets"]]
        self.assertEqual(ids(self.render("prod", True)), ["neo4j-backup-second"])
        self.assertEqual(ids(self.render("gamma", False)), ["neo4j-backup-second", "neo4j-read-compare"])

    def test_the_switch_and_the_manifest_must_move_together(self):
        t = {"Conditions": {G.PRODUCTION_SWITCH: {"Fn::Equals": ["closed", "open"]}}}
        self.assertEqual(G.check_production_switch(t, {"prod": "neo4j"}), [])
        self.assertTrue(G.check_production_switch(t, {"prod": "dual-write"}))
        t["Conditions"][G.PRODUCTION_SWITCH] = {"Fn::Equals": ["open", "open"]}
        self.assertEqual(G.check_production_switch(t, {"prod": "dual-write"}), [])
        self.assertTrue(G.check_production_switch(t, {"prod": "neo4j"}))

    def test_a_switch_that_reads_a_parameter_fails(self):
        t = {"Parameters": {G.PRODUCTION_SWITCH: {"Type": "String"}},
             "Conditions": {G.PRODUCTION_SWITCH: {"Fn::Equals": [{"Ref": G.PRODUCTION_SWITCH}, "open"]}}, "Resources": {}}
        out = G.check_template_shape(t)
        self.assertTrue(any("never a Parameter" in x for x in out))
        self.assertTrue(any("two literal strings" in x for x in out))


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


class StageFromTheEnvFileTests(unittest.TestCase):
    """ENC-TSK-U60: gamma is rendered with the stage and key the compute workflow really passes (envs/gamma.yaml), and the whole gate is
    run on COPIES of the manifest and the env file, so every combination is tested whatever the repo says today."""

    def run_gate(self, manifest_stage, env_text, argv_extra=()):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "manifest.json"
            manifest = json.loads(G.MANIFEST_PATH.read_text())
            manifest["expected_graph_engine"] = {"prod": "neo4j", "gamma": manifest_stage}
            m.write_text(json.dumps(manifest))
            e = Path(d) / "gamma.yaml"
            if env_text is not None:
                e.write_text(env_text)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = G.main(["--manifest", str(m), "--env-file", str(e), "--reader-file", str(_empty_reader_file(d)),
                             "--negative-control", *argv_extra])
            return rc, out.getvalue()

    NEO4J = 'graph_engine_stage: "neo4j"\ngraph_dual_write_graph: ""\n'
    DUAL = 'graph_engine_stage: "dual-write"\ngraph_dual_write_graph: "enceladus"\n'

    def test_both_at_neo4j_passes_as_today(self):
        rc, out = self.run_gate("neo4j", self.NEO4J)
        self.assertEqual(rc, 0, out)
        self.assertIn("render gamma: expected=neo4j", out)
        self.assertIn("carrying_signal=0", out)

    def test_both_at_dual_write_passes_with_exactly_the_five_callers_and_production_zero(self):
        rc, out = self.run_gate("dual-write", self.DUAL)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"render gamma: expected=dual-write functions=\d+ carrying_signal=5")
        self.assertRegex(out, r"render prod: expected=neo4j functions=\d+ carrying_signal=0")
        self.assertIn("negative control: the gate fails a poisoned production render (3 of 3)", out)

    def test_the_env_file_at_dual_write_with_the_manifest_at_neo4j_fails(self):
        rc, out = self.run_gate("neo4j", self.DUAL)
        self.assertEqual(rc, 1, out)

    def test_the_manifest_at_dual_write_with_the_env_file_at_neo4j_fails(self):
        rc, out = self.run_gate("dual-write", self.NEO4J)
        self.assertEqual(rc, 1, out)

    def test_dual_write_with_an_empty_key_fails(self):
        rc, out = self.run_gate("dual-write", 'graph_engine_stage: "dual-write"\ngraph_dual_write_graph: ""\n')
        self.assertEqual(rc, 1, out)

    def test_an_unreadable_or_missing_value_is_a_failure_never_a_default(self):
        for label, text in (("no stage", 'graph_dual_write_graph: ""\n'), ("no key", 'graph_engine_stage: "dual-write"\n'),
                            ("bad stage", 'graph_engine_stage: "bogus"\ngraph_dual_write_graph: "g"\n'), ("empty file", ""),
                            ("no file", None)):
            for manifest in ("neo4j", "dual-write"):
                rc, out = self.run_gate(manifest, text)
                self.assertNotEqual(rc, 0, (label, manifest, out))

    def test_the_render_parameters_come_from_the_file_for_gamma_only(self):
        with tempfile.TemporaryDirectory() as d:
            e = Path(d) / "gamma.yaml"
            e.write_text(self.DUAL)
            p = G.plane_parameters("gamma", e)
            self.assertEqual((p["GraphEngineStage"], p["GraphDualWriteGraph"]), ("dual-write", "enceladus"))
            self.assertNotIn("GraphEngineStage", G.plane_parameters("prod", e))

    def test_the_real_repo_renders_with_the_stage_its_files_state(self):
        exp = G.load_expected()
        stage, _key = G.read_gamma_declaration(G.GAMMA_ENV_FILE)
        self.assertEqual(stage, exp["gamma"])
        with tempfile.TemporaryDirectory() as d:
            f, _ = G.evaluate_plane("gamma", exp["gamma"],
                                    G.render_plane(G.COMPUTE_TEMPLATE, "gamma", reader_file=_empty_reader_file(d)))
        self.assertEqual(f, [])


class PreDeployTransitionTests(unittest.TestCase):
    """ENC-TSK-U60: the compute plan job's health gate reads the LIVE planes BEFORE the change set that moves the stage exists. The live
    gamma plane may be one stage away from the declared stage; nothing else is accepted, and production is never relaxed."""

    @classmethod
    def setUpClass(cls):
        cls.callers = G.caller_function_names(G.COMPUTE_TEMPLATE)
        cls.others = ["devops-tracker-mutation-gamma", "devops-coordination-api-gamma"]

    def live(self, stage=None, **override):
        """Live gamma at one stage: stage None or neo4j = no signal; dual-write/falkordb = GRAPH_ENGINE + layer + FALKORDB_ var."""
        def cfg(st):
            if st in (None, "neo4j"):
                return {"env": {}, "layers": []}
            return {"env": {"GRAPH_ENGINE": st, "FALKORDB_HOST": "h.internal"}, "layers": [LAYER]}
        out = {n: cfg(stage) for n in self.callers}
        out.update({n: cfg(None) for n in self.others})
        for n, c in override.items():
            out[n.replace("_", "-")] = c
        return out

    def judge(self, declared, live, missing=(), pre=True, flips=()):
        exp = {"gamma": declared, "prod": "neo4j"}
        return G.evaluate_live_plane("gamma", exp, live, list(missing), pre, flips=frozenset(flips))

    def reader_names(self):
        return sorted(G.reader_function_name(k) for k in G.READERS)

    def flipped(self, *names):
        """Live gamma at dual-write with the named readers flipped to falkordb (both settings, as the flip deploys them)."""
        live = self.live("dual-write")
        for n in names:
            live[n] = {"env": {"GRAPH_ENGINE": "falkordb", "FALKORDB_FUNCTION_NAME": "f", "GRAPH_DUAL_WRITE_GRAPH": "g"}, "layers": [LAYER]}
        return live

    # ENC-TSK-T87-0H: the two cases main carries from pull request 2265, in v4/main's rule (each reader is judged by itself; a flipped reader
    # needs both settings; one deploy moves the stage or at most one reader).
    def test_readers_flipped_to_falkordb_pass_while_the_writer_is_at_dual_write(self):
        readers = self.reader_names()
        self.assertEqual(len(readers), 4)
        self.assertTrue(all(r in self.callers for r in readers))
        for some in (readers[:1], readers):
            for pre in (True, False):
                f, line = self.judge("dual-write", self.flipped(*some), pre=pre, flips=some)
                self.assertEqual(f, [], (some, pre))
            self.assertTrue(self.judge("dual-write", self.flipped(*some), flips=some)[1].endswith("move: no move"))
        # a flip needs the stage dual-write or falkordb: a reader flipped while the plane declares neo4j is refused
        self.assertTrue(self.judge("neo4j", self.live("neo4j"), pre=False, flips=readers[:1])[0])

    def test_no_other_mix_passes(self):
        readers = self.reader_names()
        writer = [n for n in self.callers if n not in readers][0]
        live = self.live("dual-write")
        live[writer] = {"env": {"GRAPH_ENGINE": "falkordb", "FALKORDB_HOST": "h.internal"}, "layers": [LAYER]}
        self.assertTrue(self.judge("falkordb", live)[0])                   # the writer ahead of the readers
        live = self.flipped(readers[0])
        live[readers[1]] = {"env": {}, "layers": []}
        self.assertTrue(self.judge("dual-write", live, flips=readers[:1])[0])   # a neo4j reader next to a falkordb one, writer at dual-write
        live = self.flipped(readers[0])
        del live[readers[0]]["env"]["GRAPH_DUAL_WRITE_GRAPH"]
        self.assertTrue(self.judge("dual-write", live, flips=readers[:1])[0])   # a flipped reader without its graph key
        live = self.flipped(readers[0])
        live[self.others[0]] = {"env": {"GRAPH_ENGINE": "falkordb"}, "layers": []}
        self.assertTrue(self.judge("dual-write", live, flips=readers[:1])[0])   # a function that is not a graph caller carrying falkordb
        # v4/main only: one deploy flips at most one reader
        f, _line = self.judge("dual-write", self.live("dual-write"), flips=readers[:2])    # live has neither flipped; the file names two
        self.assertTrue(any("one reader per deploy" in x for x in f), f)

    def test_forward_declared_dual_write_live_still_neo4j_is_a_transition(self):
        f, line = self.judge("dual-write", self.live("neo4j"))
        self.assertEqual(f, [])
        self.assertEqual(line, "TRANSITION gamma live=neo4j declared=dual-write move: stage neo4j->dual-write")

    def test_backward_declared_neo4j_live_still_dual_write_is_a_transition(self):
        f, line = self.judge("neo4j", self.live("dual-write"))
        self.assertEqual(f, [])
        self.assertEqual(line, "TRANSITION gamma live=dual-write declared=neo4j move: stage dual-write->neo4j")

    def test_declared_equals_live_passes_at_every_stage(self):
        for st in G.STAGE_ORDER:
            f, line = self.judge(st, self.live(st))
            self.assertEqual(f, [], st)
            self.assertEqual(line, f"TRANSITION gamma live={st} declared={st} move: no move")

    def test_the_next_step_from_dual_write_to_falkordb_is_a_transition_both_ways(self):
        self.assertEqual(self.judge("falkordb", self.live("dual-write"))[0], [])
        self.assertEqual(self.judge("dual-write", self.live("falkordb"))[0], [])

    def test_a_mix_of_stages_fails(self):
        live = self.live("neo4j")
        live[self.callers[0]] = {"env": {"GRAPH_ENGINE": "dual-write"}, "layers": [LAYER]}
        for declared in ("neo4j", "dual-write"):
            f, line = self.judge(declared, live)
            self.assertTrue(f, declared)
            self.assertIn("while graph_sync is at 'neo4j'", " ".join(f))   # a reader that is not at the plane's live stage

    def test_a_jump_over_a_stage_fails_both_ways(self):
        self.assertTrue(self.judge("falkordb", self.live("neo4j"))[0])
        self.assertTrue(self.judge("neo4j", self.live("falkordb"))[0])

    def test_an_unknown_value_fails(self):
        live = self.live("neo4j")
        live[self.callers[0]] = {"env": {"GRAPH_ENGINE": "banana"}, "layers": []}
        self.assertTrue(self.judge("neo4j", live)[0])
        live[self.callers[0]] = {"env": {}, "layers": [LAYER]}  # a layer with no stage
        self.assertTrue(self.judge("dual-write", live)[0])

    def test_a_signal_on_a_sixth_function_fails(self):
        for stage in ("neo4j", "dual-write"):
            live = self.live(stage)
            live[self.others[0]] = {"env": {"GRAPH_ENGINE": stage if stage != "neo4j" else "dual-write"}, "layers": []}
            f, _ = self.judge("dual-write", live)
            self.assertTrue(any("not a graph caller" in x for x in f), stage)

    def test_a_caller_that_cannot_be_read_fails(self):
        live = self.live("neo4j")
        gone = self.callers[0]
        del live[gone]
        self.assertTrue(self.judge("dual-write", live, missing=[gone])[0])

    def test_production_is_as_strict_as_ever_in_every_mode(self):
        exp = {"gamma": "dual-write", "prod": "neo4j"}
        clean = {"p-fn": {"env": {}, "layers": []}}
        for pre in (True, False):
            self.assertEqual(G.evaluate_live_plane("prod", exp, clean, [], pre)[0], [], pre)
            for poison in ({"GRAPH_ENGINE": "dual-write"}, {"GRAPH_ENGINE": "falkordb"}, {"FALKORDB_HOST": "x"}):
                bad = {"p-fn": {"env": poison, "layers": []}}
                self.assertTrue(G.evaluate_live_plane("prod", exp, bad, [], pre)[0], (pre, poison))
            self.assertTrue(G.evaluate_live_plane("prod", exp, {"p-fn": {"env": {}, "layers": [LAYER]}}, [], pre)[0], pre)

    def test_without_the_flag_gamma_is_strict_so_the_proof_after_the_apply_means_something(self):
        # declared dual-write, live neo4j: tolerated only before the apply (--pre-deploy); strict mode must fail it
        self.assertTrue(self.judge("dual-write", self.live("neo4j"), pre=False)[0])
        self.assertTrue(self.judge("neo4j", self.live("dual-write"), pre=False)[0])
        # declared == live passes strict mode only once every caller really carries the stage
        self.assertEqual(self.judge("neo4j", self.live("neo4j"), pre=False)[0], [])

    def test_the_gate_end_to_end_with_a_fake_live_plane(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "manifest.json"
            manifest = json.loads(G.MANIFEST_PATH.read_text())
            manifest["expected_graph_engine"] = {"prod": "neo4j", "gamma": "dual-write"}
            m.write_text(json.dumps(manifest))
            e = Path(d) / "gamma.yaml"
            e.write_text('graph_engine_stage: "dual-write"\ngraph_dual_write_graph: "enceladus"\n')
            orig = G.live_plane
            try:
                def fake(rendered, fetch=None):
                    if any("-gamma" in n for n in rendered):
                        return self.live("neo4j"), []
                    return {n: {"env": {}, "layers": []} for n in rendered}, []
                G.live_plane = fake
                results = {}
                for flag in ((), ("--pre-deploy",)):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        rc = G.main(["--manifest", str(m), "--env-file", str(e), "--reader-file", str(_empty_reader_file(d)),
                                    "--live", "--negative-control", *flag])
                    results[flag] = (rc, out.getvalue())
            finally:
                G.live_plane = orig
        self.assertEqual(results[()][0], 1, results[()][1])  # strict: live neo4j vs declared dual-write
        rc, out = results[("--pre-deploy",)]
        self.assertEqual(rc, 0, out)
        self.assertIn("TRANSITION gamma live=neo4j declared=dual-write", out)
        self.assertIn("a poisoned live production plane under --pre-deploy (3 of 3)", out)

