"""ENC-TSK-T87-0M: the flow_weight ratio histogram of compare-graphs (information only) and repair-from-export --flow-weights, against fakes
(no AWS, no engine). The export is read through a patched read_export; the graph is a small stand-in that answers the paged reads and APPLIES
the compare-and-set write the way the engine would."""
import collections
import gzip
import json
import unittest
from unittest import mock

import graph_plane_ops as ops

EXPORT_START = "20261224T032000Z"


def _gz(rows):
    return gzip.compress("\n".join(json.dumps(r) for r in rows).encode())


# The other marker of the GdsProjectionMeta label (the GDS projection's): present in every export and every graph, listed BEFORE the refresh
# marker and carrying a NEWER time, so a plan that took the first node of the label would refuse (or write) on the wrong watermark.
OTHER_MARKER = {"last_watermark_epoch_ms": 9_000_000, "last_refresh": 9_000_000, "pending_cycle_epoch_ms": None}


def _export(weights, meta=None, other=True):
    """weights: list of (type, start id, end id, flow_weight or None). Nodes are Task records T1..; meta: the flow_weight_refresh marker props or
    None; other: also hold the other GdsProjectionMeta marker, first and newer."""
    ids = sorted({x for _t, a, b, _w in weights for x in (a, b)})
    nodes = [{"eid": "n:" + i, "labels": ["Task"], "properties": {"record_id": i}} for i in ids]
    if other:
        nodes.insert(0, {"eid": "n:other", "labels": ["GdsProjectionMeta"], "properties": dict(OTHER_MARKER, name="gds_projection")})
    if meta is not None:
        nodes.append({"eid": "n:meta", "labels": ["GdsProjectionMeta"], "properties": dict(meta, name=ops.FLOW_META_NAME)})
    rels = [{"eid": f"r:{n}", "type": t, "start_eid": "n:" + a, "end_eid": "n:" + b, "properties": ({"flow_weight": w} if w is not None else {"x": 1})}
            for n, (t, a, b, w) in enumerate(weights)]
    block = {"latest": {"run_ts": EXPORT_START}}
    return block, _gz(nodes), _gz(rels)


class _Engine:
    graph = "g"

    def __init__(self, weights, meta):
        self.rels = [(t, a, b, w) for t, a, b, w in weights]
        self.meta = dict(meta) if meta is not None else None   # keys wm, lr and optionally pc (pending_cycle_epoch_ms)
        self.writes = []
        self.other_touched = []                                # statements that did not select the flow_weight_refresh marker by name
        self.before_write = None
        self.meta_reads = 0
        self.on_meta_read = {}                                 # call number (1 = the plan's read) -> function(engine) run BEFORE that read answers
        self.read_digits = None                                # the engine returns weights rounded to this many significant digits

    def _pending(self):
        pc = (self.meta or {}).get("pc")
        return pc is not None and (self.meta.get("wm") is None or pc > self.meta["wm"])

    def query(self, cypher, params=None, graph=None):
        if "GdsProjectionMeta" in cypher and f"name: '{ops.FLOW_META_NAME}'" not in cypher:
            self.other_touched.append(cypher)
        if cypher == ops.FLOW_META_READ:
            self.meta_reads += 1
            hook = self.on_meta_read.get(self.meta_reads)
            if hook:
                hook(self)
            return [{"wm": self.meta.get("wm"), "lr": self.meta.get("lr"), "pc": self.meta.get("pc")}] if self.meta is not None else []
        if cypher.startswith("MATCH (a)-[r]->(b) RETURN type(r) AS t"):
            rd = (lambda v: v if v is None or self.read_digits is None else float(f"{v:.{self.read_digits}g}"))
            rows = [{"t": t, "al": ["Task"], "ar": a, "ap": None, "bl": ["Task"], "br": b, "bp": None, "w": rd(w)} for t, a, b, w in self.rels]
            return rows[params["skip"]:params["skip"] + params["n"]]
        if cypher.startswith(f"MATCH {ops.FLOW_META_NODE} WHERE (m.pending_cycle_epoch_ms IS NULL") and "UNWIND $rows" in cypher:
            self.writes.append(("weights", cypher))
            if self.before_write:
                self.before_write(self)
                self.before_write = None
            if self._pending():
                return [{"w": 0}]                                # the cycle is pending: the statement holds every row back
            done = 0
            for r in params["rows"]:
                for i, (t, a, b, w) in enumerate(self.rels):
                    same = (w is None and r["old"] is None) or (r["old"] is not None and w is not None and abs(w - r["old"]) <= params["tol"] * abs(r["old"]))
                    if a == r["s"] and b == r["e"] and same:
                        self.rels[i] = (t, a, b, r["new"])
                        done += 1
            return [{"w": done}]
        if cypher == ops.FLOW_META_SET:
            self.writes.append(("meta", cypher))
            if self.meta is not None and not self._pending() and (self.meta.get("wm") is None or self.meta["wm"] <= params["wm"]):
                self.meta.update(wm=params["wm"], lr=params["lr"])
                return [{"w": 1}]
            return [{"w": 0}]
        raise AssertionError("unexpected statement: " + cypher[:80])


def _run(engine, export, apply=False):
    with mock.patch.object(ops, "read_export", return_value=export):
        return ops.repair_from_export(engine, None, "b", "p/", "r1", apply=apply, flow_weights=True)


WEIGHTS = [("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T2", "T3", 2.0), ("CAUSED_BY", "T1", "T3", 0.5)]
META = {"last_watermark_epoch_ms": 1000, "last_refresh": 1000}


class FlowWeightRepairTests(unittest.TestCase):
    def test_it_is_off_by_default_the_ordinary_repair_is_not_touched(self):
        import inspect
        self.assertIs(inspect.signature(ops.repair_from_export).parameters["flow_weights"].default, False)
        src = inspect.getsource(ops.main)
        self.assertIn('sr.add_argument("--flow-weights", action="store_true"', src)      # an explicit flag, no value, off unless given
        self.assertIn("flow_weights=a.flow_weights", src)

    def test_a_dry_run_prints_the_counts_and_writes_nothing(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(WEIGHTS, META))
        self.assertEqual(eng.writes, [])
        self.assertEqual(ev["counts"], {"to_change": 3})
        self.assertEqual(ev["would_set"], 3)
        self.assertEqual((ev["deletes"], ev["creates"], ev["other_properties_touched"]), (0, 0, 0))
        self.assertEqual(ev["watermark"], {"export": 1000, "graph": 500, "would_set_last_watermark_epoch_ms": 1000, "would_set_last_refresh": 1000})
        self.assertIsNone(ev["refused"])
        self.assertIsNone(ev["passed"])
        self.assertEqual(sum(ev["ratio_falkordb_over_export_of_the_planned"]["bins"].values()), 3)

    def test_a_writing_run_sets_the_weights_and_the_watermark_and_nothing_else(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertEqual([w for _t, _a, _b, w in eng.rels], [w for _t, _a, _b, w in WEIGHTS])
        self.assertEqual(eng.meta, {"wm": 1000, "lr": 1000})
        self.assertEqual(ev["written"], {"flow_weight": 3, "flow_weight_meta": 1})
        self.assertEqual(ev["held_back_changed_since_the_plan"], 0)
        self.assertTrue(ev["passed"])
        self.assertEqual(ev["after"]["would_set"], 0)
        self.assertEqual({k for k, _c in eng.writes}, {"weights", "meta"})
        self.assertEqual(eng.writes[-1][0], "meta")                      # the watermark is written last
        for _k, c in eng.writes:
            self.assertNotIn("DELETE", c)
            self.assertNotIn("CREATE", c)
            self.assertNotIn("MERGE", c)
            self.assertNotIn("x +=", c)

    def test_equal_weights_and_edges_without_a_one_to_one_pair_are_counted_and_not_written(self):
        graph = [("RELATED_TO", "T1", "T2", 1.0),                       # equal
                 ("RELATED_TO", "T2", "T3", 9.0), ("RELATED_TO", "T2", "T3", 9.0),   # repeated on the graph side
                 ("OTHER", "T8", "T9", 3.0)]                           # only in the graph
        export = [("RELATED_TO", "T1", "T2", 1.0), ("RELATED_TO", "T2", "T3", 2.0), ("CAUSED_BY", "T1", "T3", 0.5)]  # CAUSED_BY not in the graph
        eng = _Engine(graph, {"wm": 500, "lr": 500})
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(ev["counts"], {"equal": 1, "repeated_edge_count_differs": 1, "not_in_falkordb": 1, "only_in_falkordb": 1})
        self.assertEqual(ev["would_set"], 0)
        self.assertEqual([w for _t, _a, _b, w in eng.rels], [1.0, 9.0, 9.0, 3.0])

    def test_an_edge_that_has_no_weight_yet_gets_the_export_value(self):
        eng = _Engine([("RELATED_TO", "T1", "T2", None)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export([("RELATED_TO", "T1", "T2", 1.5)], META), apply=True)
        self.assertEqual(ev["counts"], {"to_set_where_falkordb_has_none": 1})
        self.assertEqual(eng.rels[0][3], 1.5)

    def test_it_refuses_when_a_refresh_cycle_has_run_since_the_export_and_writes_nothing(self):
        eng = _Engine(WEIGHTS, {"wm": 2000, "lr": 2000})                  # the graph's watermark is NEWER than the export's 1000
        ev = _run(eng, _export(WEIGHTS, META))
        self.assertIn("a refresh cycle has run since the export", ev["refused"])        # a dry run says so
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertIn("newer than the export's", str(e.exception))
        self.assertEqual(eng.writes, [])

    def test_it_refuses_without_an_export_watermark_or_a_graph_meta_node(self):
        eng = _Engine(WEIGHTS, {"wm": 500, "lr": 500})
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, None), apply=True)
        self.assertIn("no flow_weight_refresh marker", str(e.exception))
        eng2 = _Engine(WEIGHTS, None)
        with self.assertRaises(ops.EmptyRefused) as e2:
            _run(eng2, _export(WEIGHTS, META), apply=True)
        self.assertIn("flow_weight_refresh marker nodes", str(e2.exception))
        self.assertEqual(eng.writes + eng2.writes, [])

    def test_a_write_arriving_during_the_run_is_held_back_never_overwritten(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})

        def reinforce(e):                                                # a reinforcement changes one edge after the plan was read
            t, a, b, _w = e.rels[0]
            e.rels[0] = (t, a, b, 7.77)
        eng.before_write = reinforce
        ev = _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertEqual(eng.rels[0][3], 7.77)                           # not overwritten
        self.assertEqual(ev["held_back_changed_since_the_plan"], 1)
        self.assertEqual(ev["written"]["flow_weight"], 2)
        self.assertFalse(ev["passed"])                                   # the plan after still holds the held edge

    def test_a_refresh_that_ran_during_the_run_keeps_its_own_watermark(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})

        def refresh(e):
            e.meta.update(wm=5000, lr=5000)                              # the refresh finished after the plan
        eng.before_write = refresh
        ev = _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertEqual(eng.meta, {"wm": 5000, "lr": 5000})
        self.assertEqual(ev["written"]["flow_weight_meta"], 0)
        self.assertTrue(ev["refresh_ran_during_the_run"])
        self.assertFalse(ev["passed"])


def _refresh_constants():
    """FLOW_WEIGHT_META_LABEL and FLOW_WEIGHT_META_NAME as flow_weight_refresh.py defines them (read from its source, not typed here, so a
    rename there turns these tests red)."""
    import ast
    import pathlib
    src = pathlib.Path(__file__).resolve().parent.parent.parent / "backend" / "lambda" / "graph_query_api" / "flow_weight_refresh.py"
    found = {}
    for node in ast.parse(src.read_text()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ("FLOW_WEIGHT_META_LABEL", "FLOW_WEIGHT_META_NAME"):
                found[node.targets[0].id] = ast.literal_eval(node.value)
    return found["FLOW_WEIGHT_META_LABEL"], found["FLOW_WEIGHT_META_NAME"]


class FlowWeightMarkerTests(unittest.TestCase):
    """The watermark is the GdsProjectionMeta node named flow_weight_refresh; the label holds another marker that must never be read or written."""

    def test_the_repair_uses_the_label_and_name_the_refresh_uses(self):
        label, name = _refresh_constants()
        self.assertEqual((ops.FLOW_META_LABEL, ops.FLOW_META_NAME), (label, name))
        for cypher in (ops.FLOW_META_READ, ops.FLOW_META_SET, ops.repair_flow_weight_cypher("Task", "record_id", "Task", "record_id", "RELATED_TO")):
            self.assertIn(f"(m:{label} {{name: '{name}'}})", cypher)

    def test_the_other_marker_is_never_read_and_the_right_one_is_taken_from_the_export_and_the_graph(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})
        ev = _run(eng, _export(WEIGHTS, META), apply=False)         # a dry run: the export's marker is the second node of the label, the older one
        self.assertEqual(ev["counts"], {"to_change": 3})
        self.assertEqual(ev["watermark"]["export"], META["last_watermark_epoch_ms"])    # not the other marker's 9,000,000
        self.assertIsNone(ev["refused"])
        self.assertEqual(eng.other_touched, [])

    def test_the_other_marker_is_never_written(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})
        _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertEqual(eng.other_touched, [])
        self.assertEqual({k for k, _ in eng.writes}, {"weights", "meta"})
        self.assertEqual(eng.meta["wm"], META["last_watermark_epoch_ms"])    # the refresh marker took the export's older time, not the other marker's 9,000,000

    def test_an_export_with_only_the_other_marker_still_refuses(self):
        eng = _Engine(WEIGHTS, {"wm": 500, "lr": 500})
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, None, other=True), apply=True)
        self.assertIn("no flow_weight_refresh marker", str(e.exception))
        self.assertEqual((eng.writes, eng.other_touched), ([], []))

    def test_a_graph_with_only_the_other_marker_still_refuses(self):
        eng = _Engine(WEIGHTS, None)                                 # no flow_weight_refresh node on the graph (the other one is not returned by name)
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertIn("flow_weight_refresh marker nodes", str(e.exception))
        self.assertEqual((eng.writes, eng.other_touched), ([], []))


class FlowWeightRefreshInProgressTests(unittest.TestCase):
    """A refresh cycle sets pending_cycle_epoch_ms first, decays, and moves the watermark last (ENC-TSK-T87-0M)."""

    def test_a_cycle_that_is_pending_at_the_plan_is_refused_and_nothing_is_written(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500, "pc": 900})   # pending newer than the watermark
        ev = _run(eng, _export(WEIGHTS, META))
        self.assertIn("refresh cycle is in progress", ev["refused"])                                     # a dry run says so
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertIn("pending_cycle_epoch_ms 900", str(e.exception))
        self.assertEqual(eng.writes, [])

    def test_a_pending_marker_that_the_watermark_has_caught_up_with_is_not_a_cycle_in_progress(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500, "pc": 500})
        ev = _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertTrue(ev["passed"])

    def test_an_export_taken_in_the_middle_of_a_cycle_is_refused(self):
        eng = _Engine(WEIGHTS, {"wm": 500, "lr": 500})
        meta = dict(META, pending_cycle_epoch_ms=1500)                                                  # pending 1500 > its watermark 1000
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, meta), apply=True)
        self.assertIn("middle of a refresh cycle", str(e.exception))
        self.assertEqual(eng.writes, [])

    def test_a_cycle_that_starts_between_the_plan_and_the_first_write_is_refused_by_the_second_read(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})
        eng.on_meta_read[2] = lambda e: e.meta.update(pc=900)                                          # the second read (directly before the first write)
        with self.assertRaises(ops.EmptyRefused) as e:
            _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertIn("read again directly before the first write", str(e.exception))
        self.assertEqual(eng.writes, [])
        self.assertEqual(eng.meta_reads, 2)

    def test_a_cycle_that_starts_after_the_second_read_holds_every_write_statement_back(self):
        eng = _Engine([(t, a, b, w * 0.8) for t, a, b, w in WEIGHTS], {"wm": 500, "lr": 500})
        eng.before_write = lambda e: e.meta.update(pc=900)                                              # starts inside the first write statement's window
        ev = _run(eng, _export(WEIGHTS, META), apply=True)
        self.assertEqual(ev["written"], {"flow_weight": 0, "flow_weight_meta": 0})                      # nothing written, the watermark untouched
        self.assertEqual(ev["held_back_changed_since_the_plan"], 3)
        self.assertEqual(eng.meta["wm"], 500)
        self.assertFalse(ev["passed"])
        self.assertIn("pending_cycle_epoch_ms", eng.writes[0][1])                                       # the condition is IN the statement
        self.assertIn("pending_cycle_epoch_ms", ops.FLOW_META_SET)


class FlowWeightToleranceTests(unittest.TestCase):
    def test_an_engine_that_returns_fewer_digits_than_it_stores_does_not_hold_every_row_back(self):
        stored = [("RELATED_TO", "T1", "T2", 0.123456789012345678), ("RELATED_TO", "T2", "T3", 1.987654321098765432)]
        export = [("RELATED_TO", "T1", "T2", 0.15432098626543), ("RELATED_TO", "T2", "T3", 2.48456790137346)]
        eng = _Engine(stored, {"wm": 500, "lr": 500})
        eng.read_digits = 15                                                                            # the read gives 15 significant digits, the stored value has 17
        self.assertNotEqual(float(f"{stored[0][3]:.15g}"), stored[0][3])                                # the rounded value is not the stored one
        ev = _run(eng, _export(export, META), apply=True)
        self.assertEqual(ev["held_back_changed_since_the_plan"], 0)
        self.assertEqual(ev["written"]["flow_weight"], 2)
        self.assertEqual([w for _t, _a, _b, w in eng.rels], [0.15432098626543, 2.48456790137346])
        self.assertTrue(ev["passed"])

    def test_the_tolerance_is_relative_small_and_named_in_the_evidence(self):
        eng = _Engine([("RELATED_TO", "T1", "T2", 1.0)], {"wm": 500, "lr": 500})
        ev = _run(eng, _export([("RELATED_TO", "T1", "T2", 2.0)], META))
        self.assertEqual(ev["tolerance"]["kind"], "relative")
        self.assertEqual(ev["tolerance"]["value"], ops.FLOW_TOLERANCE)
        self.assertLessEqual(ops.FLOW_TOLERANCE, 1e-10)
        self.assertGreaterEqual(ops.FLOW_TOLERANCE, 1e-12)
        self.assertIn("abs(x.flow_weight - r.old) <= $tol * abs(r.old)", ops.repair_flow_weight_cypher("Task", "record_id", "Task", "record_id", "RELATED_TO"))

    def test_an_edge_that_really_changed_is_still_held_back_by_the_tolerance(self):
        eng = _Engine([("RELATED_TO", "T1", "T2", 1.0)], {"wm": 500, "lr": 500})
        eng.before_write = lambda e: e.rels.__setitem__(0, ("RELATED_TO", "T1", "T2", 1.0000001))   # a relative change of 1e-7: far above the tolerance
        ev = _run(eng, _export([("RELATED_TO", "T1", "T2", 2.0)], META), apply=True)
        self.assertEqual(ev["held_back_changed_since_the_plan"], 1)
        self.assertEqual(eng.rels[0][3], 1.0000001)


class FlowWeightRatioHistogramTests(unittest.TestCase):
    def _counters(self, pairs):
        ex, fk = collections.Counter(), collections.Counter()
        for entity, e, f in pairs:
            if e is not None:
                ex[(entity, "flow_weight", json.dumps(ops.canonical_value(e)))] += 1
            if f is not None:
                fk[(entity, "flow_weight", json.dumps(ops.canonical_value(f)))] += 1
        return ex, fk

    def test_ratio_bins_per_edge_type_with_counts_of_edges_with_the_property_and_of_equal_values(self):
        ex, fk = self._counters([("R|RELATED_TO|Task|A|Task|B", 1.0, 1.25), ("R|RELATED_TO|Task|B|Task|C", 2.0, 2.0),
                                 ("R|RELATED_TO|Task|C|Task|D", 1.0, 3.0), ("R|CAUSED_BY|Task|A|Task|C", 1.0, 0.4),
                                 ("R|CAUSED_BY|Task|A|Task|D", 1.0, None), ("R|CAUSED_BY|Task|A|Task|E", None, 1.0),
                                 ("R|CAUSED_BY|Task|A|Task|F", 0.0, 2.0)])
        h = ops.flow_weight_ratio(ex, fk)
        rt = h["per_edge_type"]["RELATED_TO"]
        self.assertEqual((rt["export_with_property"], rt["falkordb_with_property"], rt["both"], rt["equal"], rt["differing"]), (3, 3, 3, 1, 2))
        self.assertEqual(rt["ratio_bins"]["1.2_to_1.3_expected_1.25"], 1)
        self.assertEqual(rt["ratio_bins"]["2_and_above"], 1)
        cb = h["per_edge_type"]["CAUSED_BY"]
        self.assertEqual((cb["export_only"], cb["falkordb_only"], cb["ratio_unavailable"], cb["ratio_bins"]["below_0.5"]), (1, 1, 1, 1))
        self.assertEqual(h["all_edge_types"]["equal"], 1)
        self.assertEqual(h["all_edge_types"]["differing"], 4)
        self.assertTrue(h["information_only"])

    def test_a_node_entry_is_not_counted_as_an_edge(self):
        ex, fk = self._counters([("N|FlowWeightMeta|flow", 1.0, 2.0)])
        self.assertEqual(ops.flow_weight_ratio(ex, fk)["per_edge_type"], {})

    def test_the_summary_carries_it_and_pass_or_fail_is_unchanged(self):
        ex, fk = self._counters([("R|RELATED_TO|Task|A|Task|B", 1.0, 1.25)])
        strict = ops._flow_summary(ex, fk, "strict")
        info = ops._flow_summary(ex, fk, "info")
        self.assertIn("flow_weight_ratio", strict)
        self.assertFalse(strict["ok"])                                   # strict: a difference is red, as before
        self.assertTrue(info["ok"])                                      # info: counted, not deciding, as before
        same = self._counters([("R|RELATED_TO|Task|A|Task|B", 1.0, 1.0)])
        self.assertTrue(ops._flow_summary(*same, "strict")["ok"])


if __name__ == "__main__":
    unittest.main()
