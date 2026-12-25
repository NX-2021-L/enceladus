"""ENC-TSK-T87-1B: the flow-weight repair writes edges repeated between the same two nodes, each relationship by its own id, with the same compare-and-set."""
import unittest

import graph_plane_ops as ops
from test_flow_weight_repair_t87_0m import META, _Engine, _export, _run


class _IdEngine(_Engine):
    """The engine of the repair tests with relationship ids: ids[i] belongs to rels[i]; a write by id matches the relationship only while that id still
    belongs to it (same ends) and it still holds the old value."""

    def __init__(self, weights, meta, ids=None):
        super().__init__(weights, meta)
        self.ids = list(ids) if ids is not None else [100 + i for i in range(len(self.rels))]

    def query(self, cypher, params=None, graph=None):
        if cypher.startswith("MATCH (a)-[r]->(b) RETURN type(r) AS t"):
            rows = super().query(cypher, params, graph)
            start = params["skip"]
            return [dict(r, rid=self.ids[start + i]) for i, r in enumerate(rows)]
        if cypher.startswith(f"MATCH {ops.FLOW_META_NODE} WHERE (m.pending_cycle_epoch_ms IS NULL") and "id(x) = r.id" in cypher:
            self.writes.append(("weights", cypher))
            if self.before_write:
                self.before_write(self)
                self.before_write = None
            if self._pending():
                return [{"w": 0}]
            done = 0
            for r in params["rows"]:
                for i, (t, a, b, w) in enumerate(self.rels):
                    same = (w is None and r["old"] is None) or (r["old"] is not None and w is not None and abs(w - r["old"]) <= params["tol"] * abs(r["old"]))
                    if self.ids[i] == r["id"] and a == r["s"] and b == r["e"] and same:
                        self.rels[i] = (t, a, b, r["new"])
                        done += 1
            return [{"w": done}]
        return super().query(cypher, params, graph)


def _weights(eng):
    return sorted((a, b, w) for _t, a, b, w in eng.rels)


class RepeatedEdges(unittest.TestCase):
    def test_all_equal_export_values_are_set_on_each_relationship(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0)]
        eng = _IdEngine([("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(_weights(eng), [("T1", "T2", 3.0), ("T1", "T2", 3.0)])
        self.assertEqual(ev["written"]["flow_weight"], 2)
        self.assertEqual(ev["counts"]["repeated_edges_paired"], 1)
        self.assertTrue(ev["passed"])

    def test_different_export_values_are_paired_in_sorted_order_and_written_by_id(self):
        export = [("RELATED_TO", "T1", "T2", 4.0), ("RELATED_TO", "T1", "T2", 2.0)]
        eng = _IdEngine([("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 1.0)], {"wm": 500, "lr": 500}, ids=[7, 9])
        ev = _run(eng, _export(export, META), apply=True)
        # graph 1.0 (id 9) is the smaller and takes the smaller export value 2.0; graph 3.0 (id 7) takes 4.0
        self.assertEqual({eng.ids[i]: w for i, (_t, _a, _b, w) in enumerate(eng.rels)}, {7: 4.0, 9: 2.0})
        self.assertTrue(ev["passed"])

    def test_a_dry_run_counts_and_writes_nothing(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0)]
        eng = _IdEngine([("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(export, META))
        self.assertEqual((ev["counts"]["to_change"], ev["would_set"], eng.writes), (2, 2, []))

    def test_a_different_number_of_edges_on_the_two_sides_is_not_written(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0), ("CAUSED_BY", "T1", "T3", 5.0)]
        graph = [("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0), ("RELATED_TO", "T1", "T2", 2.5), ("CAUSED_BY", "T1", "T3", 0.5)]
        eng = _IdEngine(graph, {"wm": 500, "lr": 500})
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(ev["counts"]["repeated_edge_count_differs"], 1)
        self.assertEqual(sorted(w for _t, _a, _b, w in eng.rels if _t == "RELATED_TO"), [1.0, 2.0, 2.5])     # untouched
        self.assertEqual([w for _t, _a, _b, w in eng.rels if _t == "CAUSED_BY"], [5.0])                      # the single edge was written
        self.assertEqual(len(ev["evidence"]["repeated_edges_listed"]), 1)                                    # and it is listed with both value lists

    def test_ids_that_change_between_the_plan_and_the_write_hold_the_write_back(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0)]
        eng = _IdEngine([("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0)], {"wm": 500, "lr": 500}, ids=[10, 11])
        eng.before_write = lambda e: setattr(e, "ids", [20, 21])       # the relationships were deleted and recreated: the planned ids belong to nothing
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(ev["written"]["flow_weight"], 0)
        self.assertEqual(ev["held_back_changed_since_the_plan"], 2)
        self.assertEqual(_weights(eng), [("T1", "T2", 1.0), ("T1", "T2", 2.0)])
        self.assertFalse(ev["passed"])

    def test_an_id_that_now_belongs_to_another_edge_is_never_overwritten(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0), ("CAUSED_BY", "T1", "T3", 7.0)]
        graph = [("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0), ("CAUSED_BY", "T1", "T3", 0.5)]
        eng = _IdEngine(graph, {"wm": 500, "lr": 500}, ids=[10, 11, 12])
        eng.before_write = lambda e: setattr(e, "ids", [12, 10, 11])   # the id of the CAUSED_BY edge is now carried by a RELATED_TO edge, and so on
        _run(eng, _export(export, META), apply=True)
        # the repeated RELATED_TO edges: no id still names a RELATED_TO edge with those ends and those old values, so nothing was written to them
        self.assertEqual(sorted(w for _t, _a, _b, w in eng.rels if _t == "RELATED_TO"), [1.0, 2.0])

    def test_a_value_changed_since_the_plan_holds_that_relationship_back(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0)]
        eng = _IdEngine([("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0)], {"wm": 500, "lr": 500})
        eng.before_write = lambda e: e.rels.__setitem__(0, ("RELATED_TO", "T1", "T2", 1.7))     # a reinforcement after the plan
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual((ev["written"]["flow_weight"], ev["held_back_changed_since_the_plan"]), (1, 1))
        self.assertEqual(_weights(eng), [("T1", "T2", 1.7), ("T1", "T2", 3.0)])

    def test_without_ids_a_repeated_edge_is_still_not_written(self):
        export = [("RELATED_TO", "T1", "T2", 3.0), ("RELATED_TO", "T1", "T2", 3.0)]
        eng = _Engine([("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0)], {"wm": 500, "lr": 500})     # rows carry no rid
        ev = _run(eng, _export(export, META))
        self.assertEqual(ev["counts"]["repeated_edge_not_written"], 1)

    def test_the_statement_addresses_the_relationship_by_id_inside_the_compare_and_set(self):
        cy = ops.repair_flow_weight_cypher("Task", "record_id", "Task", "record_id", "RELATED_TO", True)
        self.assertIn("WHERE id(x) = r.id AND ((x.flow_weight IS NULL AND r.old IS NULL) OR (", cy)
        self.assertIn(ops.FLOW_NOT_PENDING, cy)
        self.assertNotIn("id(x)", ops.repair_flow_weight_cypher("Task", "record_id", "Task", "record_id", "RELATED_TO"))


if __name__ == "__main__":
    unittest.main()


class ToleranceOnRepeatedEdges(unittest.TestCase):
    """Repair and comparison agree: the repeated-edge path decides 'equal' by the same relative tolerance as the single edges and counts it."""

    def test_the_related_to_pair_of_the_dry_run_is_equal_by_tolerance(self):
        # export 0.9127569488085, engine 0.9127569488084998 (relative difference 2.4e-16, on the 12-digit boundary)
        export, graph = 0.9127569488085, 0.9127569488084998
        eng = _IdEngine([("RELATED_TO", "T1", "T2", graph)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export([("RELATED_TO", "T1", "T2", export)], META), apply=True)
        self.assertEqual(ev["counts"].get("to_change", 0), 0)
        self.assertEqual(ev["counts"]["equal"], 1)
        self.assertTrue(ev["passed"])

    def test_a_repeated_pair_that_differs_only_in_rounding_is_equal_and_counted_and_not_written(self):
        border_export, border_graph = 1.000000000005, 1.0000000000049998           # canonical 1.00000000001 against 1.0, relative difference 2e-16
        export = [("RELATED_TO", "T1", "T2", border_export), ("RELATED_TO", "T1", "T2", border_export)]
        eng = _IdEngine([("RELATED_TO", "T1", "T2", border_graph), ("RELATED_TO", "T1", "T2", border_graph)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(ev["counts"]["equal"], 2)
        self.assertEqual(ev["counts"]["equal_by_tolerance_only"], 2)
        self.assertEqual(ev["counts"]["repeated_edges_paired"], 1)
        self.assertEqual([w for w in eng.writes if w[0] == "weights"], [])         # nothing to write
        self.assertTrue(ev["passed"])

    def test_the_belongs_to_pair_at_ratio_1_25_is_still_written(self):
        export = [("BELONGS_TO", "T1", "P1", 0.022517998136852502), ("BELONGS_TO", "T1", "P1", 0.022517998136852502)]
        old = 0.0281474976710656
        eng = _IdEngine([("BELONGS_TO", "T1", "P1", old), ("BELONGS_TO", "T1", "P1", old)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(ev["written"]["flow_weight"], 2)
        self.assertEqual({w for _t, _a, _b, w in eng.rels}, {0.022517998136852502})
        self.assertNotIn("equal_by_tolerance_only", ev["counts"])
        self.assertTrue(ev["passed"])
