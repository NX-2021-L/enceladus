"""ENC-TSK-T87-0X: the stamped flow-weight texts that are live on gamma, run by the statement run with a read-back and the engine's counters. An emulation of
the engine applies the SEMANTICS of the texts taken from falkordb_forms (it recognises a text by equality with what the form function returns)."""
import unittest

import graph_plane_ops as ops


class StampedFn(ops.GraphFunction):
    """A scratch graph with nodes (rid, label), a Project and edges with properties; the stamped statements applied to them."""

    def __init__(self, forms, break_repeat=False, mislabel=False):
        super().__init__("gamma", "scratch", invoke=lambda p: {})
        self.forms, self.break_repeat, self.mislabel = forms, break_repeat, mislabel
        self.nodes, self.edges, self.calls, self.statements_seen = {}, [], [], []
        self._invoke = self._fake_invoke                               # GraphFunction.__init__ stores its invoke on the instance

    # -- the engine's own surface used by the checks
    def query(self, cypher, params=None, graph=None):
        return self._do(cypher, params or {})[0]

    def _fake_invoke(self, payload):
        rows, counters = self._do(payload["cypher"], payload.get("params") or {})
        return {"rows": rows, "counters": {"properties_set": counters}}

    def _do(self, cypher, p):
        f = self.forms
        self.calls.append(cypher)
        if cypher == "MATCH (n) DETACH DELETE n":
            self.nodes, self.edges = {}, []
            return [], 0
        if cypher == ops.STAMPED_NODES:
            for rid, label in (("SCR-TSK-001", "Task"), ("SCR-TSK-002", "Task"), ("SCR-ISS-001", "Issue"), ("ZZZ-OTHER-001", "Misc")):
                self.nodes[rid] = label
            self.nodes["scr"] = "Project"
            return [], 0
        if cypher == ops.STAMPED_EDGES:
            for s, t, e in ops.STAMPED_ROWS:
                self.edges.append({"s": s, "t": t, "e": e, "w": None, "c": None})
            return [], 0
        if cypher == ops.STAMPED_READ:
            return [{"s": e["s"], "t": e["t"], "e": e["e"], "w": e["w"], "c": e["c"]} for e in self.edges], 0
        for label in ("", "Task", "Issue", "Misc"):
            for name, text in (("reinforce", f.reinforcement_stamped_cypher(label) if label in ("", "Task", "Issue") else None),
                               ("belongs", f.belongs_to_stamped_cypher(label) if label in ("", "Task", "Issue") else None)):
                if text is not None and cypher == text:
                    self.statements_seen.append((name, label))
                    return [], self._reinforce(label, p, name == "belongs")
        for t in ("RELATES_TO", "BELONGS_TO"):
            if cypher == f.decay_stamped_cypher(t):
                return [], self._decay(t, p)
        return [], 0

    # -- the semantics of the texts
    def _reinforce(self, label, p, belongs):
        done = 0
        for row in p["rows"]:
            if label and self.nodes.get(row["src"]) != label:
                continue
            for e in self.edges:
                if e["s"] == row["src"] and e["e"] == row["dst"] and e["t"] == row["rtype"] and (e["c"] or "") != p["cycle"]:
                    e["w"] = (e["w"] if e["w"] is not None else p["default"]) + p["delta"] * row["flow"] - p["mu"] * (e["w"] if e["w"] is not None else p["default"])
                    e["c"] = p["cycle"]
                    done += 2
        if self.break_repeat:
            done = max(done, 2)                                      # a text that rewrites on a repeated cycle
        return done

    def _decay(self, rtype, p):
        done = 0
        for e in self.edges:
            if e["t"] == rtype and (e["c"] or "") != p["cycle"]:
                e["w"] = (e["w"] if e["w"] is not None else p["default"]) * (1 - p["mu"])
                e["c"] = p["cycle"]
                done += 2
        return done


class StampedChecks(unittest.TestCase):
    def setUp(self):
        self.forms = ops._falkordb_forms()

    def run_checks(self, **kw):
        fn = StampedFn(self.forms, **kw)
        return fn, {c["name"]: c for c in ops.stamped_flow_weight_checks(fn, self.forms)}

    def test_the_three_required_checks_pass_on_the_reference_semantics(self):
        fn, checks = self.run_checks()
        self.assertEqual(set(checks), {"stamped_reinforcement_by_label_formula_and_repeat_safe", "stamped_belongs_to_by_label_formula_and_repeat_safe",
                                       "stamped_decay_leaves_the_stamped_edge_and_lowers_the_unstamped_one"})
        for name, c in checks.items():
            self.assertTrue(c["ok"] and c["required"], (name, c.get("error"), c.get("rows")))

    def test_the_texts_are_the_ones_falkordb_forms_returns_for_two_labels_and_an_unlabelled_row_and_a_project_row(self):
        fn, checks = self.run_checks()
        seen = set(fn.statements_seen)
        self.assertIn(("reinforce", "Task"), seen)
        self.assertIn(("reinforce", "Issue"), seen)
        self.assertIn(("reinforce", ""), seen)                       # the unlabelled row: the unlabelled text
        self.assertIn(("belongs", "Task"), seen)
        self.assertIn(("belongs", "Issue"), seen)
        self.assertIn(self.forms.decay_stamped_cypher("RELATES_TO"), fn.calls)
        # the check carries the text of the form, not a copy
        self.assertEqual(checks["stamped_decay_leaves_the_stamped_edge_and_lowers_the_unstamped_one"]["cypher"], self.forms.decay_stamped_cypher("RELATES_TO"))
        self.assertEqual(checks["stamped_reinforcement_by_label_formula_and_repeat_safe"]["cypher"], self.forms.reinforcement_stamped_cypher("Task"))

    def test_the_weight_after_the_first_run_is_the_formula_and_the_same_cycle_sets_zero_properties(self):
        _, checks = self.run_checks()
        r = checks["stamped_reinforcement_by_label_formula_and_repeat_safe"]["rows"][0]
        self.assertTrue(all(n > 0 for n in r["first_properties_set"]))
        self.assertEqual(r["second_same_cycle_properties_set"], [0] * r["statements"])
        self.assertEqual(r["weights"]["SCR-TSK-001|RELATES_TO|SCR-TSK-002"], {"w": 1.9, "c": "C1"})
        self.assertAlmostEqual(r["weights"]["ZZZ-OTHER-001|RELATES_TO|SCR-TSK-002"]["w"], 1.9)

    def test_a_text_that_is_not_repeat_safe_fails_the_run(self):
        _, checks = self.run_checks(break_repeat=True)
        self.assertFalse(checks["stamped_reinforcement_by_label_formula_and_repeat_safe"]["ok"])
        self.assertTrue(checks["stamped_reinforcement_by_label_formula_and_repeat_safe"]["required"])

    def test_decay_leaves_the_stamped_edge_alone_and_lowers_the_unstamped_ones(self):
        _, checks = self.run_checks()
        r = checks["stamped_decay_leaves_the_stamped_edge_and_lowers_the_unstamped_one"]["rows"][0]
        w = r["weights"]
        self.assertEqual(w["SCR-TSK-001|RELATES_TO|SCR-TSK-002"]["w"], 1.9)
        self.assertAlmostEqual(w["SCR-ISS-001|RELATES_TO|SCR-TSK-002"]["w"], 0.9)
        self.assertEqual((r["first_properties_set"] > 0, r["second_same_cycle_properties_set"]), (True, 0))
        self.assertIsNone(w["SCR-TSK-001|BELONGS_TO|scr"]["w"])          # another edge type is not decayed

    def test_a_dead_engine_answer_fails_the_required_checks_by_name(self):
        class Dead(StampedFn):
            def _do(self, cypher, p):
                if cypher == self.forms.decay_stamped_cypher("RELATES_TO"):
                    raise RuntimeError("engine said no")
                return super()._do(cypher, p)
        fn = Dead(self.forms)
        checks = {c["name"]: c for c in ops.stamped_flow_weight_checks(fn, self.forms)}
        self.assertFalse(checks["stamped_decay_leaves_the_stamped_edge_and_lowers_the_unstamped_one"]["ok"])
        self.assertIn("engine said no", checks["stamped_decay_leaves_the_stamped_edge_and_lowers_the_unstamped_one"]["error"])
        self.assertTrue(checks["stamped_reinforcement_by_label_formula_and_repeat_safe"]["ok"])


class StampedLookupCost(unittest.TestCase):
    def test_it_is_informative_reports_ms_per_row_for_100_labelled_against_25_unlabelled_rows_and_says_there_is_no_explain(self):
        forms = ops._falkordb_forms()
        seen = []

        class Fn(ops.GraphFunction):
            def query(self_, cypher, params=None, graph=None):
                seen.append((cypher, params))
                return []
        fn = Fn("gamma", "scratch", invoke=lambda p: {})
        c = ops.stamped_lookup_cost_check(fn, forms)
        self.assertFalse(c["required"])
        self.assertTrue(c["ok"])
        r = c["rows"][0]
        self.assertEqual((r["labelled_rows"], r["unlabelled_rows"]), (100, 25))
        for k in ("per_row_labelled_ms", "per_row_unlabelled_ms", "labelled_ms", "unlabelled_ms", "index"):
            self.assertIn(k, r)
        self.assertIn("no EXPLAIN", r["plan"])
        labelled = [p for q, p in seen if q == forms.reinforcement_stamped_cypher("Task") and p and "rows" in p]
        unlabelled = [p for q, p in seen if q == forms.reinforcement_stamped_cypher("") and p and "rows" in p]
        self.assertEqual((len(labelled[0]["rows"]), len(unlabelled[0]["rows"])), (100, 25))
        self.assertTrue(any("CREATE INDEX FOR (n:Task) ON (n.record_id)" in q for q, _ in seen))
        self.assertEqual(seen[-1][0], "MATCH (n:Task) DETACH DELETE n")

    def test_a_broken_measurement_never_fails_the_run(self):
        forms = ops._falkordb_forms()

        class Fn(ops.GraphFunction):
            def query(self_, cypher, params=None, graph=None):
                raise RuntimeError("engine said no")
        c = ops.stamped_lookup_cost_check(Fn("gamma", "scratch", invoke=lambda p: {}), forms)
        self.assertFalse(c["ok"])
        self.assertFalse(c["required"])

    def test_the_checks_are_part_of_the_statement_run(self):
        src = open(ops.__file__).read()
        self.assertIn("checks.extend(stamped_flow_weight_checks(fn, forms))", src)
        self.assertIn("checks.append(stamped_lookup_cost_check(fn, forms))", src)


if __name__ == "__main__":
    unittest.main()
