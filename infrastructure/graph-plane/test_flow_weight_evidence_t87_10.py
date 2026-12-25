"""ENC-TSK-T87-10: evidence for flow weights that differ, and (second commit) the 'equal' decision by the relative tolerance of the write."""
import collections
import unittest

import graph_plane_ops as ops
from test_flow_weight_repair_t87_0m import META, WEIGHTS, _Engine, _export, _run


def _counter(pairs):
    c = ops.FlowCounter()
    for entity, w in pairs:
        ops._flow_entries(entity, {"flow_weight": w}, c)
    return c


class RepairEvidence(unittest.TestCase):
    def test_a_dry_run_lists_the_differing_weights_with_17_digit_values_and_the_relative_difference(self):
        graph = [(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS]
        ev = _run(_Engine(graph, {"wm": 500, "lr": 500}), _export(WEIGHTS, META))
        evid = ev["evidence"]
        self.assertEqual(evid["differing_total"], 3)
        first = evid["differing_listed"][0]
        self.assertEqual(set(first), {"edge_type", "falkordb_value", "export_value", "relative_difference"})
        self.assertIn(first["falkordb_value"], {repr(w * 0.8) for _t, _a, _b, w in WEIGHTS})
        self.assertIn(first["export_value"], {repr(w) for _t, _a, _b, w in WEIGHTS})
        self.assertAlmostEqual(first["relative_difference"], 0.2, places=9)
        self.assertNotIn("T1", str(evid))                      # values and edge types only: no record ids

    def test_the_list_stops_at_twenty_and_still_gives_the_total(self):
        many = [("RELATED_TO", f"A{i}", f"B{i}", 1.0) for i in range(30)]
        ev = _run(_Engine([(t, a, b, 0.5) for t, a, b, _ in many], {"wm": 500, "lr": 500}), _export(many, META))
        self.assertEqual((len(ev["evidence"]["differing_listed"]), ev["evidence"]["differing_total"]), (20, 30))

    def test_repeated_edges_that_are_not_written_show_both_value_lists(self):
        rep = [("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T1", "T2", 2.0)]
        ev = _run(_Engine([("RELATED_TO", "T1", "T2", 1.5), ("RELATED_TO", "T1", "T2", 2.5)], {"wm": 500, "lr": 500}), _export(rep, META))
        self.assertEqual(ev["counts"]["repeated_edge_not_written"], 1)
        listed = ev["evidence"]["repeated_edges_listed"]
        self.assertEqual(listed, [{"edge_type": "RELATED_TO", "export_values": ["1.0", "2.0"], "falkordb_values": ["1.5", "2.5"]}])

    def test_the_apply_run_carries_the_evidence_of_its_after_read(self):
        graph = [(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS]
        ev = _run(_Engine(graph, {"wm": 500, "lr": 500}), _export(WEIGHTS, META), apply=True)
        self.assertEqual(ev["after"]["evidence"]["differing_total"], 0)


class CompareEvidence(unittest.TestCase):
    def test_the_comparison_lists_differing_pairs_with_the_raw_values_the_engines_returned(self):
        e = "R|RELATED_TO|Task|A|Task|B"
        ex, fk = _counter([(e, 0.123456789012345678)]), _counter([(e, 0.12345678901234)])      # equal at 12 digits, different at 17
        out = ops.flow_weight_ratio(ex, fk)
        self.assertEqual(out["differing_total"], 0)                                              # the canonical (12 digit) values are equal
        ex2, fk2 = _counter([(e, 1.0)]), _counter([(e, 1.25)])
        out2 = ops.flow_weight_ratio(ex2, fk2)
        self.assertEqual(out2["differing_listed"], [{"edge_type": "RELATED_TO", "export_value": "1.0", "falkordb_value": "1.25", "relative_difference": 0.25}])
        self.assertNotIn("Task|A", str(out2["differing_listed"]))

    def test_repeated_edges_show_both_lists_in_the_comparison(self):
        e = "R|RELATED_TO|Task|A|Task|B"
        out = ops.flow_weight_ratio(_counter([(e, 1.0), (e, 2.0)]), _counter([(e, 1.5)]))
        self.assertEqual(out["repeated_edges_total"], 1)
        self.assertEqual(out["repeated_edges_listed"][0]["export_values"], ["1.0", "2.0"])
        self.assertEqual(out["repeated_edges_listed"][0]["falkordb_values"], ["1.5"])


if __name__ == "__main__":
    unittest.main()
