"""ENC-TSK-T87-0G: one reader moves to FalkorDB alone. The gate, the rendering and the proofs the lead asked for."""
import copy
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_graph_engine_contract as G  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIVE = tuple(G.READERS)


def env_file(d, stage, graph="enceladus"):
    text = (ROOT / "envs" / "gamma.yaml").read_text()
    text = re.sub(r'^graph_engine_stage:.*$', f'graph_engine_stage: "{stage}"', text, flags=re.M)
    text = re.sub(r'^graph_dual_write_graph:.*$', f'graph_dual_write_graph: "{graph}"', text, flags=re.M)
    p = Path(d) / "gamma.yaml"
    p.write_text(text)
    return p


def reader_file(d, **vals):
    v = {k: "" for k in FIVE}
    v.update(vals)
    p = Path(d) / "reader-engines.gamma.yaml"
    p.write_text("".join(f'{k}: "{x}"\n' for k, x in v.items()))
    return p


class ReaderFileGateTests(unittest.TestCase):
    def test_the_repo_file_is_all_empty_and_valid(self):
        values, problems = G.read_reader_declaration(G.READER_FILE)
        self.assertEqual((problems, set(values.values())), ([], {""}))

    def test_what_is_wrong_inside_the_file_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as d:
            bad = {"a value other than empty or falkordb": 'graph_query_api: "dual-write"\n',
                   "a reader named twice": 'graph_query_api: ""\n',
                   "an unknown reader (graph_sync has none)": 'graph_sync: "falkordb"\n'}
            for label, extra in bad.items():
                p = Path(d) / "r.yaml"
                p.write_text(reader_file(d).read_text() + extra if "dual" not in extra else reader_file(d).read_text().replace('graph_query_api: ""', extra.strip()))
                self.assertTrue(G.check_reader_declaration(p, {"gamma": "dual-write"}), label)
            p = Path(d) / "m.yaml"
            p.write_text('graph_query_api: ""\n')
            self.assertTrue(any("is not named" in x for x in G.check_reader_declaration(p, {"gamma": "dual-write"})))
            with self.assertRaises(ValueError):
                G.read_reader_declaration(Path(d) / "absent.yaml")

    def test_a_flip_while_the_stage_is_neo4j_fails(self):
        with tempfile.TemporaryDirectory() as d:
            p = reader_file(d, graph_query_api="falkordb")
            self.assertTrue(any("while expected_graph_engine.gamma is 'neo4j'" in x for x in G.check_reader_declaration(p, {"gamma": "neo4j"})))
            self.assertEqual(G.check_reader_declaration(p, {"gamma": "dual-write"}), [])

    def test_production_never_reads_the_file_and_always_passes_empty_values(self):
        with tempfile.TemporaryDirectory() as d:
            p = reader_file(d, graph_query_api="falkordb", neo4j_backup="falkordb")
            prod = G.plane_parameters("prod", None, p)
            self.assertEqual({prod[v[1]] for v in G.READERS.values()}, {""})
            self.assertEqual(G.flipped_functions("prod", None, p), frozenset())
            gamma = G.plane_parameters("gamma", env_file(d, "dual-write"), p)
            self.assertEqual(gamma["GraphQueryApiReadEngine"], "falkordb")
            self.assertEqual(G.flipped_functions("gamma", None, p), {"devops-graph-query-api-gamma", "enceladus-neo4j-backup-gamma"})


class RenderedPlaneTests(unittest.TestCase):
    """The proofs: the template renders exactly what the settings say and nothing else."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        cls.empty = reader_file(d)
        cls.render = {}
        for stage in ("neo4j", "dual-write", "falkordb"):
            cls.render[stage] = G.render_plane(G.COMPUTE_TEMPLATE, "gamma", env_file(d, stage), cls.empty)
        cls.prod = G.render_plane(G.COMPUTE_TEMPLATE, "prod", None, cls.empty)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def flipped(self, stage, **vals):
        d = self.tmp.name
        rf = Path(d) / "flip.yaml"
        v = {k: "" for k in FIVE}
        v.update(vals)
        rf.write_text("".join(f'{k}: "{x}"\n' for k, x in v.items()))
        return G.render_plane(G.COMPUTE_TEMPLATE, "gamma", env_file(d, stage), rf)

    def test_production_and_gamma_at_neo4j_carry_no_engine_signal_with_defaults(self):
        for plane in (self.prod, self.render["neo4j"]):
            self.assertFalse([n for n, f in plane.items() if G.has_signal(G.signals(f["env"], f["layers"]))])

    def test_with_defaults_the_stage_renders_no_graph_key_on_the_two_readers(self):
        for stage in ("dual-write", "falkordb"):
            r = self.render[stage]
            for key in ("graph_query_api", "prod_health_monitor"):
                self.assertNotIn("GRAPH_DUAL_WRITE_GRAPH", r[G.reader_function_name(key)]["env"], (stage, key))
            for key in ("graph_health_metrics", "neo4j_backup"):
                self.assertIn("GRAPH_DUAL_WRITE_GRAPH", r[G.reader_function_name(key)]["env"], (stage, key))
            self.assertEqual({f["env"]["GRAPH_ENGINE"] for n, f in r.items() if "GRAPH_ENGINE" in f["env"]}, {stage})

    def test_a_single_flip_changes_only_that_functions_settings(self):
        for stage in ("dual-write", "falkordb"):
            base = self.render[stage]
            for key in FIVE:
                fl = self.flipped(stage, **{key: "falkordb"})
                target = G.reader_function_name(key)
                diff = {}
                for name in base:
                    if base[name] != fl[name]:
                        diff[name] = {k: (base[name]["env"].get(k), fl[name]["env"].get(k))
                                      for k in set(base[name]["env"]) | set(fl[name]["env"]) if base[name]["env"].get(k) != fl[name]["env"].get(k)}
                self.assertEqual(set(diff), {target} if stage == "dual-write" or key in ("graph_query_api", "prod_health_monitor") else set(diff), (stage, key))
                if stage == "dual-write":
                    self.assertEqual(set(diff), {target}, (stage, key))
                    self.assertEqual(fl[target]["env"]["GRAPH_ENGINE"], "falkordb")
                    self.assertTrue(set(diff[target]) <= {"GRAPH_ENGINE", "GRAPH_DUAL_WRITE_GRAPH"}, (key, diff[target]))
                    self.assertIn("GRAPH_DUAL_WRITE_GRAPH", fl[target]["env"])
                    self.assertIn("FALKORDB_FUNCTION_NAME", fl[target]["env"])
                else:  # at stage falkordb the engine value is already falkordb: only the graph key of the two readers appears
                    self.assertTrue(set(diff) <= {target}, (stage, key, sorted(diff)))
                    self.assertTrue(all(set(v) <= {"GRAPH_DUAL_WRITE_GRAPH"} for v in diff.values()), (key, diff))

    def test_a_flip_at_stage_neo4j_renders_nothing(self):
        fl = self.flipped("neo4j", graph_query_api="falkordb")
        self.assertEqual(fl, self.render["neo4j"])                                      # inert, and the gate and the workflow refuse it

    def test_the_gate_judges_a_flipped_render_and_refuses_a_wrong_one(self):
        fl = self.flipped("dual-write", graph_query_api="falkordb")
        flips = frozenset({"devops-graph-query-api-gamma"})
        self.assertEqual(G.evaluate_plane("gamma", "dual-write", fl, flips)[0], [])
        self.assertTrue(G.evaluate_plane("gamma", "dual-write", fl)[0])                  # engine falkordb where the file says nothing
        wrong = copy.deepcopy(fl)
        del wrong["devops-graph-query-api-gamma"]["env"]["GRAPH_DUAL_WRITE_GRAPH"]
        self.assertTrue(any("does not carry both" in x for x in G.evaluate_plane("gamma", "dual-write", wrong, flips)[0]))
        key = copy.deepcopy(self.render["dual-write"])
        key["devops-graph-query-api-gamma"]["env"]["GRAPH_DUAL_WRITE_GRAPH"] = "enceladus"
        self.assertTrue(any("without its flip" in x for x in G.evaluate_plane("gamma", "dual-write", key)[0]))
        self.assertTrue(G.evaluate_plane("gamma", "neo4j", {}, flips)[0])                # a flip at stage neo4j
        self.assertTrue(G.evaluate_plane("gamma", "dual-write", fl, frozenset({"devops-graph-sync-gamma"}))[0])   # graph_sync cannot flip
        prod = copy.deepcopy(self.prod)
        v = next(iter(prod))
        prod[v]["env"].update({"GRAPH_ENGINE": "falkordb", "GRAPH_DUAL_WRITE_GRAPH": "x", "FALKORDB_FUNCTION_NAME": "x"})
        self.assertTrue(G.evaluate_plane("prod", "neo4j", prod)[0])

    def test_the_live_transition_accepts_a_flipped_reader_one_step_ahead_of_the_rest(self):
        names = G.caller_function_names(G.COMPUTE_TEMPLATE, env_file(self.tmp.name, "dual-write"), self.empty)
        live = {n: {"env": {"GRAPH_ENGINE": "dual-write"}, "layers": []} for n in names}
        flips = frozenset({"devops-graph-query-api-gamma"})
        live["devops-graph-query-api-gamma"]["env"]["GRAPH_ENGINE"] = "falkordb"
        self.assertEqual(G.evaluate_gamma_transition("dual-write", names, live, [], flips)[0], [])
        self.assertTrue(G.evaluate_gamma_transition("dual-write", names, live, [])[0])   # without the flip it is a mix of stages
        live["devops-graph-query-api-gamma"]["env"]["GRAPH_ENGINE"] = "neo4j"           # the flipped reader two steps behind its declared stage
        self.assertTrue(any("jump" in x for x in G.evaluate_gamma_transition("dual-write", names, live, [], flips)[0]))

    def test_the_shape_check_passes_on_the_real_template(self):
        import cfn_env_resolver as R
        self.assertEqual(G.check_template_shape(R.load_template(G.COMPUTE_TEMPLATE)), [])


if __name__ == "__main__":
    unittest.main()
