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
