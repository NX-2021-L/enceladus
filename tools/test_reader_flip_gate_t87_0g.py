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
        # valid only: which reader is flipped is the point of the file and changes with every flip
        values, problems = G.read_reader_declaration(G.READER_FILE)
        self.assertEqual(problems, [])
        self.assertEqual(set(values), set(G.READERS))
        self.assertTrue(set(values.values()) <= {"", "falkordb"})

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

    def test_with_defaults_the_stage_renders_no_graph_key_on_the_one_reader_that_writes_nothing(self):
        # ENC-TSK-T85-0K: graph_query_api carries the key (and the replay wait) with the stage now; only prod_health_monitor has it under its flip
        for stage in ("dual-write", "falkordb"):
            r = self.render[stage]
            self.assertNotIn("GRAPH_DUAL_WRITE_GRAPH", r[G.reader_function_name("prod_health_monitor")]["env"], stage)
            for key in ("graph_query_api", "graph_health_metrics", "neo4j_backup"):
                self.assertIn("GRAPH_DUAL_WRITE_GRAPH", r[G.reader_function_name(key)]["env"], (stage, key))
            self.assertIn("GRAPH_DUAL_WRITE_WAIT_S", r[G.reader_function_name("graph_query_api")]["env"], stage)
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
                self.assertEqual(set(diff), {target} if stage == "dual-write" or key == "prod_health_monitor" else set(diff), (stage, key))
                if stage == "dual-write":
                    self.assertEqual(set(diff), {target}, (stage, key))
                    self.assertEqual(fl[target]["env"]["GRAPH_ENGINE"], "falkordb")
                    self.assertTrue(set(diff[target]) <= {"GRAPH_ENGINE"} | ({"GRAPH_DUAL_WRITE_GRAPH"} if key == "prod_health_monitor" else set())
                                    | ({"GRAPH_WALK_FIXED"} if key == "graph_query_api" else set()),   # ENC-TSK-T87-1X: the search function's walk setting rides its flip
                                    (key, diff[target]))
                    self.assertIn("GRAPH_DUAL_WRITE_GRAPH", fl[target]["env"])
                    self.assertIn("FALKORDB_FUNCTION_NAME", fl[target]["env"])
                else:  # at stage falkordb the engine value is already falkordb: only the graph key of the two readers appears
                    self.assertTrue(set(diff) <= {target}, (stage, key, sorted(diff)))
                    self.assertTrue(all(set(v) <= {"GRAPH_DUAL_WRITE_GRAPH", "GRAPH_WALK_FIXED"} for v in diff.values()), (key, diff))
                    if key == "graph_query_api":
                        self.assertEqual(diff, {target: {"GRAPH_WALK_FIXED": (None, "on")}}, (stage, key))   # ENC-TSK-T87-1X: only the walk setting
                    elif key != "prod_health_monitor":
                        self.assertEqual(diff, {}, (stage, key))   # the key already arrives with the stage

    def test_a_flip_at_stage_neo4j_renders_nothing(self):
        fl = self.flipped("neo4j", graph_query_api="falkordb")
        self.assertEqual(fl, self.render["neo4j"])                                      # inert, and the gate and the workflow refuse it

    def test_the_gate_judges_a_flipped_render_and_refuses_a_wrong_one(self):
        fl = self.flipped("dual-write", prod_health_monitor="falkordb")
        flips = frozenset({"enceladus-prod-health-monitor-gamma"})
        self.assertEqual(G.evaluate_plane("gamma", "dual-write", fl, flips)[0], [])
        self.assertTrue(G.evaluate_plane("gamma", "dual-write", fl)[0])                  # engine falkordb where the file says nothing
        wrong = copy.deepcopy(fl)
        del wrong["enceladus-prod-health-monitor-gamma"]["env"]["GRAPH_DUAL_WRITE_GRAPH"]
        self.assertTrue(any("does not carry both" in x for x in G.evaluate_plane("gamma", "dual-write", wrong, flips)[0]))
        key = copy.deepcopy(self.render["dual-write"])
        key["enceladus-prod-health-monitor-gamma"]["env"]["GRAPH_DUAL_WRITE_GRAPH"] = "enceladus"
        self.assertTrue(any("without its flip" in x for x in G.evaluate_plane("gamma", "dual-write", key)[0]))
        self.assertTrue(G.evaluate_plane("gamma", "neo4j", {}, flips)[0])                # a flip at stage neo4j
        self.assertTrue(G.evaluate_plane("gamma", "dual-write", fl, frozenset({"devops-graph-sync-gamma"}))[0])   # graph_sync cannot flip
        prod = copy.deepcopy(self.prod)
        v = next(iter(prod))
        prod[v]["env"].update({"GRAPH_ENGINE": "falkordb", "GRAPH_DUAL_WRITE_GRAPH": "x", "FALKORDB_FUNCTION_NAME": "x"})
        self.assertTrue(G.evaluate_plane("prod", "neo4j", prod)[0])

    def test_the_shape_check_passes_on_the_real_template(self):
        import cfn_env_resolver as R
        self.assertEqual(G.check_template_shape(R.load_template(G.COMPUTE_TEMPLATE)), [])


if __name__ == "__main__":
    unittest.main()


class ReaderTransitionTests(unittest.TestCase):
    """The compute plan job runs the live gate BEFORE the change set. A flip, a second flip and a flip back must all be deployable,
    one reader per deploy, and never together with a stage move (ENC-TSK-T87-0G, the lead's rules)."""

    @classmethod
    def setUpClass(cls):
        cls.names = G.caller_function_names(G.COMPUTE_TEMPLATE)
        cls.writer = "devops-graph-sync-gamma"
        cls.readers = {k: G.reader_function_name(k) for k in G.READERS}

    def live(self, stage, flipped=(), **at):
        """Live gamma: every caller at `stage`; the readers in `flipped` at falkordb with both settings; `at` overrides a function's stage."""
        def cfg(st, both=False):
            env = {"GRAPH_ENGINE": st, "FALKORDB_FUNCTION_NAME": "enceladus-graph-gamma-fn"}
            if both:
                env["GRAPH_DUAL_WRITE_GRAPH"] = "enceladus"
            return {"env": env, "layers": []} if st != "neo4j" else {"env": {}, "layers": []}
        out = {n: cfg(stage) for n in self.names}
        for k in flipped:
            out[self.readers[k]] = cfg("falkordb", both=True)
        for n, st in at.items():
            out[n] = cfg(st)
        return out

    def judge(self, declared, live, flips=()):
        return G.evaluate_gamma_transition(declared, self.names, live, [], frozenset(self.readers[k] for k in flips))

    def test_the_first_flip_and_a_redeploy_while_flipped_pass(self):
        f, line = self.judge("dual-write", self.live("dual-write"), flips=["graph_query_api"])
        self.assertEqual(f, [])
        self.assertIn("reader devops-graph-query-api-gamma flip", line)
        f, line = self.judge("dual-write", self.live("dual-write", flipped=["graph_query_api"]), flips=["graph_query_api"])
        self.assertEqual((f, line.endswith("move: no move")), ([], True))

    def test_a_second_flip_passes_while_the_first_stays_flipped(self):
        f, line = self.judge("dual-write", self.live("dual-write", flipped=["graph_query_api"]), flips=["graph_query_api", "graph_health_metrics"])
        self.assertEqual(f, [])
        self.assertIn("reader enceladus-graph-health-metrics-gamma flip", line)

    def test_a_flip_back_passes_alone_and_with_the_other_reader_staying_flipped(self):
        f, line = self.judge("dual-write", self.live("dual-write", flipped=["graph_query_api"]), flips=[])
        self.assertEqual(f, [])
        self.assertIn("reader devops-graph-query-api-gamma flip back", line)
        live = self.live("dual-write", flipped=["graph_query_api", "graph_health_metrics"])
        f, line = self.judge("dual-write", live, flips=["graph_health_metrics"])               # flip back of one of two
        self.assertEqual(f, [])
        self.assertIn("reader devops-graph-query-api-gamma flip back", line)

    def test_two_readers_in_one_deploy_fail_and_the_line_names_them(self):
        f, _ = self.judge("dual-write", self.live("dual-write"), flips=["graph_query_api", "neo4j_backup"])
        self.assertTrue(any("more than one reader" in x and "devops-graph-query-api-gamma" in x and "enceladus-neo4j-backup-gamma" in x for x in f), f)
        f, _ = self.judge("dual-write", self.live("dual-write", flipped=["graph_query_api", "neo4j_backup"]), flips=[])   # two flip backs
        self.assertTrue(any("more than one reader" in x for x in f), f)

    def test_the_stage_and_a_reader_in_one_deploy_fail(self):
        f, _ = self.judge("dual-write", self.live("neo4j"), flips=["graph_query_api"])
        self.assertTrue(any("plane stage neo4j->dual-write and also the reader" in x and "devops-graph-query-api-gamma" in x for x in f), f)
        f, line = self.judge("dual-write", self.live("neo4j"), flips=["graph_query_api", "neo4j_backup"])   # the stage and two readers
        self.assertTrue(any("and also the reader" in x and "enceladus-neo4j-backup-gamma" in x for x in f), f)
        # not a conflict: at declared falkordb every reader is at the plane stage anyway, so a flip is redundant and moves nothing
        self.assertEqual(self.judge("falkordb", self.live("dual-write", flipped=["graph_query_api"]), flips=["graph_health_metrics"])[0], [])
        # the plane goes back a stage while a reader stays flipped: only the stage moves
        f, line = self.judge("dual-write", self.live("falkordb"), flips=["graph_query_api"])
        self.assertEqual(f, [])

    def test_the_stage_alone_moves_with_readers_following_it_or_staying_flipped(self):
        self.assertEqual(self.judge("dual-write", self.live("neo4j"))[0], [])
        self.assertEqual(self.judge("falkordb", self.live("dual-write", flipped=["graph_query_api"]), flips=["graph_query_api"])[0], [])
        f, line = self.judge("dual-write", self.live("falkordb"))                                 # the way back of the whole plane
        self.assertEqual(f, [])
        self.assertIn("stage falkordb->dual-write", line)

    def test_an_incoherent_reader_fails(self):
        f, _ = self.judge("dual-write", self.live("dual-write", **{self.readers["graph_query_api"]: "neo4j"}))
        self.assertTrue(any("reader devops-graph-query-api-gamma is at 'neo4j' while graph_sync is at 'dual-write'" in x for x in f), f)
        live = self.live("dual-write")
        live[self.readers["neo4j_backup"]] = {"env": {"GRAPH_ENGINE": "falkordb"}, "layers": []}      # falkordb without both settings
        f, _ = self.judge("dual-write", live)
        self.assertTrue(any("needs both settings" in x for x in f), f)
        live = self.live("dual-write")
        live[self.writer] = {"env": {"GRAPH_ENGINE": "banana"}, "layers": []}
        self.assertTrue(self.judge("dual-write", live)[0])

    def test_graph_sync_alone_is_judged_against_the_declared_stage_by_one_step(self):
        self.assertTrue(self.judge("falkordb", self.live("neo4j"))[0])                              # a jump over a stage
        self.assertEqual(self.judge("falkordb", self.live("dual-write"))[0], [])

    def test_the_strict_live_mode_after_the_apply_stays_exact(self):
        fl = frozenset({self.readers["graph_query_api"]})
        live = self.live("dual-write", flipped=["graph_query_api"])
        self.assertEqual(G.evaluate_plane("gamma", "dual-write", live, fl)[0], [])
        self.assertTrue(G.evaluate_plane("gamma", "dual-write", live, frozenset())[0])               # live flipped, file says nothing: exact mode fails
