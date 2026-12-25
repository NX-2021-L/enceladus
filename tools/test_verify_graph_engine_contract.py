"""Tests for tools/verify_graph_engine_contract.py (ENC-TSK-T84-0T)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_graph_engine_contract as G  # noqa: E402

LAYER = "arn:aws:lambda:us-west-2:000000000000:layer:io-kit-graph:7"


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


class PreDeployTransitionTests(unittest.TestCase):
    """ENC-TSK-U61 (main copy of ENC-TSK-U60): the compute plan job's health gate reads the LIVE planes before the change set that moves
    gamma's stage exists. Live gamma may be one stage from the declared stage; nothing else is accepted; production is never relaxed."""

    callers = list(G.GAMMA_GRAPH_CALLERS)
    others = ["devops-tracker-mutation-gamma", "devops-coordination-api-gamma"]

    def live(self, stage=None):
        def cfg(st):
            if st in (None, "neo4j"):
                return {"env": {}, "layers": []}
            return {"env": {"GRAPH_ENGINE": st, "FALKORDB_HOST": "h.internal"}, "layers": [LAYER]}
        out = {n: cfg(stage) for n in self.callers}
        out.update({n: cfg(None) for n in self.others})
        return out

    def judge(self, declared, live, missing=(), pre=True):
        return G.evaluate_live_plane("gamma", {"gamma": declared, "prod": "neo4j"}, live, list(missing), pre)

    def test_the_callers_are_five_gamma_functions(self):
        self.assertEqual(len(G.GAMMA_GRAPH_CALLERS), 5)
        self.assertTrue(all(n.endswith("-gamma") for n in G.GAMMA_GRAPH_CALLERS))

    def test_forward_backward_and_same_are_accepted(self):
        f, line = self.judge("dual-write", self.live("neo4j"))
        self.assertEqual((f, line), ([], "TRANSITION gamma live=neo4j declared=dual-write"))
        f, line = self.judge("neo4j", self.live("dual-write"))
        self.assertEqual((f, line), ([], "TRANSITION gamma live=dual-write declared=neo4j"))
        for st in G.STAGE_ORDER:
            self.assertEqual(self.judge(st, self.live(st))[0], [], st)

    def test_mix_jump_unknown_sixth_function_and_unreadable_caller_fail(self):
        live = self.live("neo4j")
        live[self.callers[0]] = {"env": {"GRAPH_ENGINE": "dual-write"}, "layers": [LAYER]}
        self.assertIn("different stages", " ".join(self.judge("neo4j", live)[0]))
        self.assertTrue(self.judge("falkordb", self.live("neo4j"))[0])
        self.assertTrue(self.judge("neo4j", self.live("falkordb"))[0])
        live = self.live("neo4j")
        live[self.callers[0]] = {"env": {"GRAPH_ENGINE": "banana"}, "layers": []}
        self.assertTrue(self.judge("neo4j", live)[0])
        live = self.live("dual-write")
        live[self.others[0]] = {"env": {"GRAPH_ENGINE": "dual-write"}, "layers": []}
        self.assertTrue(any("not a graph caller" in x for x in self.judge("neo4j", live)[0]))
        live = self.live("neo4j")
        del live[self.callers[0]]
        self.assertTrue(self.judge("neo4j", live, missing=[self.callers[0]])[0])

    def flipped(self, *names):
        live = self.live("dual-write")
        for n in names:
            live[n] = {"env": {"GRAPH_ENGINE": "falkordb", "FALKORDB_FUNCTION_NAME": "f", "GRAPH_DUAL_WRITE_GRAPH": "g"}, "layers": [LAYER]}
        return live

    def test_readers_flipped_to_falkordb_pass_while_the_writer_is_at_dual_write(self):
        readers = [n for n in self.callers if n != G.GAMMA_GRAPH_WRITER]
        self.assertEqual(len(readers), 4)
        for some in (readers[:1], readers):
            for declared in ("neo4j", "dual-write"):
                f, line = self.judge(declared, self.flipped(*some))
                self.assertEqual(f, [], (declared, some))
                self.assertIn("readers_at_falkordb=" + ",".join(sorted(some)), line)
        self.assertTrue(self.judge("neo4j", self.flipped(readers[0]), pre=False)[0])

    def test_no_other_mix_passes(self):
        readers = [n for n in self.callers if n != G.GAMMA_GRAPH_WRITER]
        self.assertTrue(self.judge("neo4j", self.flipped(G.GAMMA_GRAPH_WRITER))[0])  # writer ahead of the readers
        live = self.flipped(readers[0])
        live[readers[1]] = {"env": {}, "layers": []}  # neo4j next to falkordb
        self.assertTrue(self.judge("neo4j", live)[0])
        live = self.flipped(readers[0])
        del live[readers[0]]["env"]["GRAPH_DUAL_WRITE_GRAPH"]
        self.assertTrue(self.judge("neo4j", live)[0])
        live = self.flipped(readers[0])
        live[self.others[0]] = {"env": {"GRAPH_ENGINE": "falkordb"}, "layers": []}
        self.assertTrue(self.judge("neo4j", live)[0])

    def test_production_is_as_strict_as_ever_in_every_mode(self):
        exp = {"gamma": "neo4j", "prod": "neo4j"}
        for pre in (True, False):
            self.assertEqual(G.evaluate_live_plane("prod", exp, {"p": {"env": {}, "layers": []}}, [], pre)[0], [], pre)
            for poison in ({"GRAPH_ENGINE": "dual-write"}, {"GRAPH_ENGINE": "falkordb"}, {"FALKORDB_HOST": "x"}):
                self.assertTrue(G.evaluate_live_plane("prod", exp, {"p": {"env": poison, "layers": []}}, [], pre)[0], (pre, poison))
            self.assertTrue(G.evaluate_live_plane("prod", exp, {"p": {"env": {}, "layers": [LAYER]}}, [], pre)[0], pre)

    def test_without_the_flag_gamma_stays_strict(self):
        self.assertTrue(self.judge("neo4j", self.live("dual-write"), pre=False)[0])
        self.assertEqual(self.judge("neo4j", self.live("neo4j"), pre=False)[0], [])

    def test_the_negative_control_has_a_live_production_example(self):
        rendered = G.render_plane(G.COMPUTE_TEMPLATE, "prod")
        self.assertEqual(G.negative_control_live({"gamma": "neo4j", "prod": "neo4j"}, rendered), [])

    def test_the_health_gate_runs_check_10_in_pre_deploy_mode(self):
        import re
        script = (Path(__file__).resolve().parent / "pre-deploy-health-gate.sh").read_text()
        m = re.search(r"GRAPH_ENGINE_ARGS=\(([^)]*)\)", script)
        self.assertIn("--pre-deploy", m.group(1))
        self.assertIn("--negative-control", m.group(1))

    def test_a_main_plan_with_live_gamma_at_dual_write_and_the_manifest_at_neo4j_passes_with_the_transition_line(self):
        import contextlib
        import io

        orig = G.live_plane
        try:
            def fake(rendered, fetch=None):
                if set(G.GAMMA_GRAPH_CALLERS) <= set(rendered):
                    return self.live("dual-write"), []
                return {n: {"env": {}, "layers": []} for n in rendered}, []
            G.live_plane = fake
            results = {}
            for flag in ((), ("--pre-deploy",)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    rc = G.main(["--live", "--negative-control", *flag])
                results[flag] = (rc, out.getvalue())
        finally:
            G.live_plane = orig
        self.assertEqual(results[()][0], 1, results[()][1])  # strict (the proof mode): live gamma carries GRAPH_ENGINE
        rc, out = results[("--pre-deploy",)]
        self.assertEqual(rc, 0, out)
        self.assertIn("TRANSITION gamma live=dual-write declared=neo4j", out)

    def test_the_same_plan_fails_once_gamma_goes_on_to_falkordb_until_main_s_manifest_follows(self):
        # a JUMP: declared neo4j (main's manifest), live falkordb. Main's manifest must be moved to dual-write BEFORE gamma moves on.
        self.assertTrue(self.judge("neo4j", self.live("falkordb"))[0])
        self.assertEqual(self.judge("dual-write", self.live("falkordb"))[0], [])

    def test_the_tool_never_opens_an_envs_file_so_a_stack_gate_run_cannot_fail_on_a_missing_stage_line(self):
        src = (Path(__file__).resolve().parent / "verify_graph_engine_contract.py").read_text()
        self.assertNotIn('"envs"', src)
        self.assertNotIn("graph_engine_stage", src)
