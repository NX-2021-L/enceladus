"""ENC-TSK-T87-0X: the stamped flow-weight texts that are live on gamma, run by the statement run with a read-back and the engine's counters. An emulation of
the engine applies the SEMANTICS of the texts taken from falkordb_forms (it recognises a text by equality with what the form function returns)."""
import unittest
from unittest import mock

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


class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class StampedLookupCost(unittest.TestCase):
    """The index is built in the BACKGROUND by this engine: nothing is timed before CALL db.indexes() reads it OPERATIONAL."""

    def make(self, existed=False, statuses=("[Indexing] 0/3000", "OPERATIONAL"), create_fails=False):
        forms = ops._falkordb_forms()
        seen = []
        state = {"reads": 0, "created": existed}
        outer = self

        class Fn(ops.GraphFunction):
            def query(self_, cypher, params=None, graph=None):
                seen.append((cypher, params))
                if cypher == "CALL db.indexes()":
                    if not state["created"]:
                        return []
                    st = statuses[min(state["reads"], len(statuses) - 1)] if not existed else "OPERATIONAL"
                    state["reads"] += 1
                    return [{"label": ["Task"], "properties": ["record_id"], "types": {"record_id": ["RANGE"]}, "status": st}]
                if cypher.startswith("CREATE INDEX FOR (n:Task)"):
                    if create_fails:
                        raise RuntimeError("engine said no")
                    state["created"] = True
                if cypher.startswith("DROP INDEX"):
                    state["created"] = False
                return []
        return forms, Fn("gamma", "scratch", invoke=lambda p: {}), seen

    def test_it_waits_for_operational_then_times_100_labelled_against_25_unlabelled_rows_and_drops_its_index(self):
        forms, fn, seen = self.make()
        clock = _Clock()
        c = ops.stamped_lookup_cost_check(fn, forms, wait_s=30.0, sleep=clock.sleep, clock=clock)
        self.assertFalse(c["required"])
        self.assertTrue(c["ok"])
        r = c["rows"][0]
        self.assertEqual((r["labelled_rows"], r["unlabelled_rows"]), (100, 25))
        self.assertEqual((r["index_status"], r["index_existed_before"], r["index"]), ("OPERATIONAL", False, "created by this check"))
        self.assertGreater(r["index_waited_s"], 0)
        self.assertIn("with an ordinary index", r["measured"])
        self.assertIn("no EXPLAIN", r["plan"])
        q = [x for x, _ in seen]
        i_create = next(i for i, x in enumerate(q) if x.startswith("CREATE INDEX FOR (n:Task)"))
        i_lab = next(i for i, (x, p) in enumerate(seen) if x == forms.reinforcement_stamped_cypher("Task") and p and "rows" in p)
        i_unl = next(i for i, (x, p) in enumerate(seen) if x == forms.reinforcement_stamped_cypher("") and p and "rows" in p)
        polls = [i for i, x in enumerate(q) if x == "CALL db.indexes()"]
        self.assertTrue(any(i_create < i < i_lab for i in polls))                     # the status was read after the create and before the timing
        self.assertLess(i_lab, i_unl)
        self.assertIn("DROP INDEX FOR (n:Task) ON (n.record_id)", q[i_unl:])          # the index this check made is dropped at the end
        self.assertEqual(q[-1], "MATCH (n:Task) DETACH DELETE n")

    def test_an_index_that_does_not_come_is_reported_as_measured_without_an_index(self):
        forms, fn, seen = self.make(statuses=("[Indexing] 0/3000",))
        clock = _Clock()
        c = ops.stamped_lookup_cost_check(fn, forms, wait_s=9.0, sleep=clock.sleep, clock=clock)
        r = c["rows"][0]
        self.assertTrue(c["ok"] and not c["required"])
        self.assertTrue(r["index_status"].startswith("[INDEXING]") or "Indexing" in r["index_status"] or "INDEXING" in r["index_status"].upper())
        self.assertIn("WITHOUT an operational index", r["measured"])
        self.assertGreaterEqual(r["index_waited_s"], 9.0)

    def test_an_index_that_existed_before_is_said_and_neither_created_nor_dropped(self):
        forms, fn, seen = self.make(existed=True)
        clock = _Clock()
        c = ops.stamped_lookup_cost_check(fn, forms, wait_s=9.0, sleep=clock.sleep, clock=clock)
        r = c["rows"][0]
        self.assertTrue(r["index_existed_before"])
        self.assertEqual(r["index"], "existed before this check")
        q = [x for x, _ in seen]
        self.assertFalse(any(x.startswith("CREATE INDEX") or x.startswith("DROP INDEX") for x in q))

    def test_an_index_that_cannot_be_made_is_the_finding_not_a_failure(self):
        forms, fn, seen = self.make(create_fails=True)
        clock = _Clock()
        c = ops.stamped_lookup_cost_check(fn, forms, wait_s=9.0, sleep=clock.sleep, clock=clock)
        self.assertTrue(c["ok"] and not c["required"])
        self.assertIn("not created", c["rows"][0]["index"])
        self.assertIn("WITHOUT", c["rows"][0]["measured"])

    def test_a_broken_measurement_never_fails_the_run(self):
        forms = ops._falkordb_forms()

        class Fn(ops.GraphFunction):
            def query(self_, cypher, params=None, graph=None):
                raise RuntimeError("engine said no")
        c = ops.stamped_lookup_cost_check(Fn("gamma", "scratch", invoke=lambda p: {}), forms)
        self.assertFalse(c["ok"])
        self.assertFalse(c["required"])


class OrderInTheStatementRun(unittest.TestCase):
    """The stamped checks empty the whole scratch graph; the checks that need the FIXTURE nodes (path_search_depth_9 is the last) must have run before.
    The real statement_run, an engine stand-in that records the statements, and NO patch of the new checks (test_graph_plane_ops.py switches them off)."""

    def record(self):
        seen = []

        class Rec(ops.GraphFunction):
            def query(self_, cypher, params=None, graph=None):
                seen.append(cypher)
                return []

            def _fake(self_, payload):
                seen.append(payload.get("cypher", payload.get("op")))
                return {"rows": [], "counters": {"properties_set": 0}}
        fn = Rec("gamma", "scratch", invoke=lambda p: {})
        fn._invoke = fn._fake
        with mock.patch.object(ops, "INDEX_WAIT_S", 0.0), mock.patch.object(ops, "STAMPED_INDEX_WAIT_S", 0.0, create=True), mock.patch.object(ops.time, "sleep", lambda s: None):
            ops.statement_run(fn, "abcdef123456")
        return seen

    def test_no_whole_graph_delete_comes_between_the_fixture_and_the_last_check_that_needs_it(self):
        seen = self.record()
        i_fix = seen.index(ops.FIXTURE)
        i_last = max(i for i, x in enumerate(seen) if x == ops.PATH_STATEMENT_DEPTH_9)
        between = [i for i in range(i_fix, i_last + 1) if seen[i] == "MATCH (n) DETACH DELETE n"]
        self.assertEqual(between, [], "a whole-graph delete between the FIXTURE and path_search_depth_9 removes the nodes that check needs")

    def test_the_stamped_checks_come_after_the_last_fixture_check_and_before_the_flip_checks(self):
        seen = self.record()
        i_last = max(i for i, x in enumerate(seen) if x == ops.PATH_STATEMENT_DEPTH_9)
        i_stamped = seen.index(ops.STAMPED_NODES)
        self.assertGreater(i_stamped, i_last)


if __name__ == "__main__":
    unittest.main()
