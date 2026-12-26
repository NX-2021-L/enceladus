"""ENC-TSK-T87-1F: named vector index option sets chosen by the ending of the graph key, the options the engine reports, the drop statement and the rebuild."""
import re
import unittest

import graph_plane_ops as ops

LABELS = [("Task", "embedding", 256), ("Issue", "embedding", 256), ("Feature", "embedding", 256)]
ENGINE_DEFAULTS = {"M": 16, "efConstruction": 200, "efRuntime": 10}


class FakeEngine:
    """The graph function as far as vector indexes go: CREATE with options, the engine's own defaults, db.indexes() with the options it reports, DROP in
    one accepted spelling only."""

    def __init__(self, accepted_drop="DROP VECTOR INDEX", report=True, ignore_options=False, polls=0):
        self.graph, self.indexes, self.statements = "k", {}, []
        self.accepted_drop, self.report, self.ignore_options, self.polls = accepted_drop, report, ignore_options, polls
        self._left = {}

    def add(self, label, dim=256, **opts):
        self.indexes[label] = {"dimension": dim, "similarityFunction": "cosine", **ENGINE_DEFAULTS, **opts}
        self._left[label] = 0

    def query(self, cypher, params=None, read_only=False):
        self.statements.append(cypher)
        if cypher == "CALL db.indexes()":
            rows = []
            for label, o in self.indexes.items():
                self._left[label] -= 1
                row = {"label": label, "properties": ["embedding"], "types": {"embedding": ["VECTOR"]},
                       "status": "OPERATIONAL" if self._left[label] < 0 else "[Indexing] 0/10"}
                if self.report:
                    row["options"] = {"embedding": dict(o)}
                rows.append(row)
            return rows
        m = re.match(r"CREATE VECTOR INDEX FOR \(n:`?(\w+)`?\) ON \(n\.`?(\w+)`?\) OPTIONS \{(.*)\}$", cypher)
        if m:
            label = m.group(1)
            if label in self.indexes:
                raise RuntimeError("Index already exists on this attribute")
            asked = {k.strip(): v.strip().strip("'") for k, v in (kv.split(":") for kv in m.group(3).split(","))}
            opts = {k: (int(v) if v.isdigit() else v) for k, v in asked.items()}
            self.indexes[label] = {**{"dimension": 0, "similarityFunction": "cosine"}, **ENGINE_DEFAULTS, **({} if self.ignore_options else opts)}
            self.indexes[label]["dimension"] = opts["dimension"]
            self._left[label] = self.polls
            return []
        m = re.match(r"(DROP VECTOR INDEX|DROP INDEX) (?:FOR \(n:`?(\w+)`?\) ON \(n\.`?\w+`?\)|ON :(\w+)\(\w+\))$", cypher)
        if m:
            form = "DROP VECTOR INDEX" if m.group(1) == "DROP VECTOR INDEX" else ("DROP INDEX FOR" if m.group(2) else "DROP INDEX ON")
            if self.accepted_drop not in (m.group(1), form):
                raise RuntimeError("Invalid input near DROP")
            label = m.group(2) or m.group(3)
            self.indexes.pop(label, None)
            return []
        if cypher.startswith("CREATE (:"):
            return []
        raise AssertionError(cypher)


class SetByKeyTests(unittest.TestCase):
    def test_the_ending_of_the_key_names_the_set(self):
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226-ixa"), ("ixa", {}))
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226-ixb"), ("ixb", {"efRuntime": 500}))
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226-ixc"), ("ixc", {"M": 32, "efConstruction": 400, "efRuntime": 500}))
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226-ixd"), ("ixd", {"M": 32, "efConstruction": 400, "efRuntime": 2000}))

    def test_the_live_key_takes_ixd_and_no_other_key_does_by_that_name_alone(self):
        self.assertEqual(ops.LIVE_GRAPH_KEY, "enceladus")
        self.assertEqual(ops.vector_set_for_key("enceladus"), ("ixd", {"M": 32, "efConstruction": 400, "efRuntime": 2000}))
        self.assertEqual(ops.VECTOR_SETS["ixc"], {"M": 32, "efConstruction": 400, "efRuntime": 500})
        self.assertEqual(ops.VECTOR_SETS["ixb"], {"efRuntime": 500})            # the experiment's ixb is not the live set (it missed the limits)
        self.assertEqual(ops.vector_set_for_key("enceladus-staging"), ("default", {}))
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226T043847Z-ixa"), ("ixa", {}))
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226T043847Z-ixb"), ("ixb", {"efRuntime": 500}))

    def test_an_unknown_ending_is_refused_and_other_keys_keep_the_default(self):
        with self.assertRaises(ops.VectorSetRefused):
            ops.vector_set_for_key("rehearsal-20261226-ixz")
        self.assertEqual(ops.vector_set_for_key("enceladus"), ("ixd", {"M": 32, "efConstruction": 400, "efRuntime": 2000}))
        self.assertEqual(ops.LIVE_VECTOR_SET, "ixd")                           # ENC-TSK-T87-1M: the live key takes the tuned set; the way back sets this constant to "default"
        self.assertEqual(ops.vector_set_for_key("enceladus-t83-0d-0123abcd"), ("default", {}))
        self.assertEqual(ops.vector_set_for_key("some-key-ix"), ("default", {}))   # no -ix<word> ending, no set

    def test_the_command_refuses_an_unknown_ending_before_it_reads_or_writes_anything(self):
        calls = []
        orig = ops.GraphFunction.health
        ops.GraphFunction.health = lambda self: calls.append("health")
        try:
            self.assertEqual(ops.main(["ensure-vector-indexes", "--plane", "gamma", "--graph", "rehearsal-20261226-ixz"]), 2)
            self.assertEqual(ops.main(["ensure-indexes", "--plane", "gamma", "--graph", "rehearsal-20261226-ixz", "--golden-only"]), 2)
        finally:
            ops.GraphFunction.health = orig
        self.assertEqual(calls, [])

    def test_the_default_and_ixa_statement_is_the_old_one_byte_for_byte(self):
        self.assertEqual(ops.vector_options_clause(256, {}), "OPTIONS {dimension: 256, similarityFunction: 'cosine'}")
        self.assertEqual(ops.vector_options_clause(256, {"efRuntime": 500}), "OPTIONS {dimension: 256, similarityFunction: 'cosine', efRuntime: 500}")


class EnsureVectorIndexesTests(unittest.TestCase):
    def run_set(self, name, engine=None):
        e = engine or FakeEngine()
        _, opts = ops.vector_set_for_key("rehearsal-20261226-" + name)
        ev = ops.ensure_vector_indexes(e, spec=LABELS, set_name=name, options=opts, sleep=lambda s: None)
        return e, ev

    def test_ixb_sends_ef_runtime_500_and_the_evidence_shows_what_the_engine_reports(self):
        e, ev = self.run_set("ixb")
        self.assertTrue(all("efRuntime: 500" in s for s in e.statements if s.startswith("CREATE VECTOR")))
        self.assertTrue(ev["passed"], ev)
        self.assertEqual(ev["engine_reported_options"]["Task"]["efRuntime"], 500)
        self.assertEqual(ev["engine_reported_options"]["Task"]["M"], 16)
        self.assertEqual(ev["vector_set"]["name"], "ixb")

    def test_ixc_and_the_default_and_ixa(self):
        _, ev = self.run_set("ixc")
        self.assertEqual({k: ev["engine_reported_options"]["Issue"][k] for k in ("M", "efConstruction", "efRuntime")}, {"M": 32, "efConstruction": 400, "efRuntime": 500})
        e, ev = self.run_set("ixa")
        self.assertTrue(ev["passed"] and ev["engine_reported_options"]["Task"]["efRuntime"] == 10)
        self.assertTrue(all(s.endswith("OPTIONS {dimension: 256, similarityFunction: 'cosine'}") for s in e.statements if s.startswith("CREATE VECTOR")))

    def test_ixd_sends_m_32_ef_construction_400_ef_runtime_2000_and_the_engine_reports_them(self):
        e, ev = self.run_set("ixd")
        sent = [s for s in e.statements if s.startswith("CREATE VECTOR")]
        self.assertTrue(sent)
        for s in sent:
            for opt in ("M: 32", "efConstruction: 400", "efRuntime: 2000"):
                self.assertIn(opt, s)
        self.assertTrue(ev["passed"], ev)
        self.assertEqual({k: ev["engine_reported_options"]["Task"][k] for k in ("M", "efConstruction", "efRuntime")}, {"M": 32, "efConstruction": 400, "efRuntime": 2000})
        self.assertEqual(ev["vector_set"]["name"], "ixd")

    def test_ixb_and_ixc_are_unchanged_and_ixd_is_the_live_set(self):
        self.assertEqual(ops.LIVE_VECTOR_SET, "ixd")                           # ENC-TSK-T87-1M
        self.assertEqual(ops.VECTOR_SETS["ixb"], {"efRuntime": 500})
        self.assertEqual(ops.VECTOR_SETS["ixc"], {"M": 32, "efConstruction": 400, "efRuntime": 500})
        self.assertEqual(ops.vector_set_for_key("enceladus"), ("ixd", {"M": 32, "efConstruction": 400, "efRuntime": 2000}))
        with self.assertRaises(ops.VectorSetRefused):
            ops.vector_set_for_key("rehearsal-20261226-ixe")                    # an ending that names no set is still refused

    def test_options_the_engine_did_not_take_fail_the_run_by_what_it_reports_not_what_was_asked(self):
        _, ev = self.run_set("ixb", FakeEngine(ignore_options=True))
        self.assertFalse(ev["passed"])
        self.assertEqual(ev["options_mismatch"]["Task"], ["efRuntime"])
        _, ev = self.run_set("ixb", FakeEngine(report=False))
        self.assertFalse(ev["passed"])                                           # no report at all cannot prove the options

    def test_waits_until_operational_before_it_passes(self):
        e, ev = self.run_set("ixb", FakeEngine(polls=2))
        self.assertTrue(ev["passed"]) 
        self.assertGreater(ev["wait"]["reads"], 1)


class OptionParsingTests(unittest.TestCase):
    def test_the_engine_row_in_its_possible_shapes(self):
        o = {"dimension": 256, "similarityFunction": "cosine", "M": 16, "efConstruction": 200, "efRuntime": 10}
        self.assertEqual(ops.engine_vector_options({"options": {"embedding": o}}, "embedding"), o)
        self.assertEqual(ops.engine_vector_options({"options": o}, "embedding"), o)
        self.assertEqual(ops.engine_vector_options({"options": {"embedding": {"m": 32, "EFRUNTIME": 5}}}, "embedding"), {"M": 32, "efRuntime": 5})
        self.assertEqual(ops.engine_vector_options({"options": '{"embedding": {"efRuntime": 9}}'}, "embedding"), {"efRuntime": 9})
        self.assertIsNone(ops.engine_vector_options({"label": "Task"}, "embedding"))
        self.assertIsNone(ops.engine_vector_options(None, "embedding"))

    def test_differences_are_judged_against_the_defaults_overlaid_with_the_set(self):
        self.assertEqual(ops.vector_options_differ(ENGINE_DEFAULTS, {}), [])
        self.assertEqual(ops.vector_options_differ(ENGINE_DEFAULTS, {"efRuntime": 500}), ["efRuntime"])
        self.assertEqual(ops.vector_options_differ({**ENGINE_DEFAULTS, "efRuntime": 500}, {"efRuntime": 500}), [])
        self.assertEqual(ops.vector_options_differ({"efRuntime": 10}, {}), [])                       # an option the engine does not report is not a difference for a default
        self.assertEqual(ops.vector_options_differ({"efRuntime": 10}, {"M": 32}), ["M"])             # ...but is one when the set names it
        self.assertEqual(ops.vector_options_differ(None, {}), ["M", "efConstruction", "efRuntime"])


class DropTests(unittest.TestCase):
    def test_the_first_accepted_spelling_is_used_and_every_try_is_named(self):
        e = FakeEngine(accepted_drop="DROP INDEX ON")
        e.add("Task")
        out = ops.drop_vector_index(e, "Task", "embedding")
        self.assertTrue(out["gone"])
        self.assertEqual(out["statement"], "DROP INDEX ON :Task(embedding)")
        self.assertEqual([t.get("accepted", False) for t in out["tried"]], [False, False, True])
        self.assertIn("Invalid input", out["tried"][0]["error"])

    def test_nothing_accepted_is_reported_as_not_gone(self):
        e = FakeEngine(accepted_drop="none")
        e.add("Task")
        out = ops.drop_vector_index(e, "Task", "embedding")
        self.assertFalse(out["gone"])
        self.assertIsNone(out["statement"])
        self.assertIn("Task", e.indexes)

    def test_the_scratch_check_proves_options_drop_and_rebuild(self):
        e = FakeEngine()
        checks = ops.vector_index_drop_checks(e, sleep=lambda s: None)
        self.assertEqual(len(checks), 1)
        c = checks[0]
        self.assertTrue(c["ok"], c)
        self.assertFalse(c["required"])
        r = c["rows"][0]
        self.assertEqual(r["first_reported"]["efRuntime"], 77)
        self.assertEqual((r["second_reported"]["M"], r["second_reported"]["efConstruction"], r["second_reported"]["efRuntime"]), (24, 300, 55))
        bad = ops.vector_index_drop_checks(FakeEngine(accepted_drop="none"), sleep=lambda s: None)[0]
        self.assertFalse(bad["ok"])


class LiveKeyPathTests(unittest.TestCase):
    def live(self, **opts):
        e = FakeEngine()
        for l, _p, _d in LABELS:
            e.add(l, **opts)
        return e

    def section(self, e, name, options, apply):
        return ops.vector_option_section(e, name, options, apply, wait_s=5.0, sleep=lambda s: None, spec=LABELS)

    def test_the_default_on_the_live_key_changes_nothing(self):
        e = self.live()
        out = self.section(e, "default", {}, True)
        self.assertEqual(out["rebuild_needed"], [])
        self.assertFalse(out["applied"])
        self.assertFalse([s for s in e.statements if s.startswith(("DROP", "CREATE VECTOR"))])

    def test_a_dry_run_reports_what_would_be_rebuilt_and_touches_nothing(self):
        e = self.live()
        out = self.section(e, "ixb", {"efRuntime": 500}, False)
        self.assertEqual(out["rebuild_needed"], ["Task", "Issue", "Feature"])
        self.assertTrue(all(i["action"] == "would rebuild" and i["differs"] == ["efRuntime"] for i in out["indexes"]))
        self.assertFalse([s for s in e.statements if s.startswith(("DROP", "CREATE VECTOR"))])

    def test_apply_drops_recreates_waits_and_reads_the_engines_options_again_then_the_way_back_restores_the_default(self):
        e = self.live()
        e.polls = 2
        out = self.section(e, "ixb", {"efRuntime": 500}, True)
        self.assertTrue(out["ok"], out)
        self.assertTrue(all(r["reported_after"]["efRuntime"] == 500 and r["drop"]["gone"] for r in out["rebuilt"]))
        self.assertEqual(out["not_operational_after_wait"], [])
        back = self.section(e, "default", {}, True)                         # the way back: the same command with the constant changed back
        self.assertTrue(back["ok"], back)
        self.assertTrue(all(r["reported_after"]["efRuntime"] == 10 for r in back["rebuilt"]))
        again = self.section(e, "default", {}, True)
        self.assertEqual(again["rebuild_needed"], [])

    def test_a_drop_the_engine_does_not_accept_is_not_followed_by_a_create_and_fails_the_section(self):
        e = self.live()
        e.accepted_drop = "none"
        out = self.section(e, "ixb", {"efRuntime": 500}, True)
        self.assertFalse(out["ok"])
        self.assertFalse([s for s in e.statements if s.startswith("CREATE VECTOR")])
        self.assertEqual(set(e.indexes), {"Task", "Issue", "Feature"})        # nothing was lost

    def test_a_missing_index_or_an_engine_that_reports_no_options_is_never_touched(self):
        e = FakeEngine(report=False)
        e.add("Task")
        out = self.section(e, "ixb", {"efRuntime": 500}, True)
        self.assertEqual(out["rebuild_needed"], [])
        self.assertEqual({i["label"]: i["action"][:20] for i in out["indexes"]}, {"Task": "the engine reports n", "Issue": "no such index: ensur", "Feature": "no such index: ensur"})
        self.assertFalse([s for s in e.statements if s.startswith(("DROP", "CREATE VECTOR"))])


if __name__ == "__main__":
    unittest.main()


class ExportRunOfAKeyTests(unittest.TestCase):
    def test_a_key_that_names_its_export_run_gives_that_run_to_the_vector_reads(self):
        self.assertEqual(ops.run_ts_from_key("rehearsal-20261226T043847Z-ixb"), "20261226T043847Z")
        self.assertEqual(ops.run_ts_from_key("enceladus"), "")
        self.assertEqual(ops.run_ts_from_key("rehearsal-20261226-ixb"), "")                       # a date alone names no run
        self.assertEqual(ops.vector_set_for_key("rehearsal-20261226T043847Z-ixb")[0], "ixb")      # the same key carries both

    def test_export_vectors_and_the_label_nodes_read_the_named_run(self):
        seen = []
        orig = ops.read_export
        ops.read_export = lambda s3, bucket, prefix, plane="gamma", run_ts="": (seen.append(run_ts), ({}, b"", b""))[1]
        orig_nd = ops._read_ndjson_gz
        ops._read_ndjson_gz = lambda raw: []
        try:
            ops.export_vectors_for(None, "b", "p/", "Task", "enceladus", "20261226T043847Z")
            ops.export_label_nodes(None, "b", "p/", ["Task"], "20261226T043847Z")
            ops.export_vectors_for(None, "b", "p/", "Task", "enceladus")
        finally:
            ops.read_export, ops._read_ndjson_gz = orig, orig_nd
        self.assertEqual(seen, ["20261226T043847Z", "20261226T043847Z", ""])


class LiveKeyIxdRunTests(unittest.TestCase):
    """ENC-TSK-T87-1M: the live run as the task text names it, against an engine double holding the six default indexes of the seam."""

    def engine(self):
        e = FakeEngine()
        for label, _prop, _dim in ops.derived_index_spec():
            e.add(label)
        return e

    def test_the_dry_run_says_would_rebuild_for_the_six_vector_indexes_and_changes_nothing(self):
        e = self.engine()
        name, opts = ops.vector_set_for_key(ops.LIVE_GRAPH_KEY)
        self.assertEqual(name, "ixd")
        out = ops.vector_option_section(e, name, opts, False)
        spec = ops.derived_index_spec()
        self.assertEqual(len(spec), 6)
        self.assertEqual(sorted(out["rebuild_needed"]), sorted(l for l, _p, _d in spec))
        self.assertTrue(all(i["action"] == "would rebuild" and i["differs"] == ["M", "efConstruction", "efRuntime"] for i in out["indexes"]))
        self.assertFalse([s for s in e.statements if s.startswith(("DROP", "CREATE VECTOR"))])

    def test_apply_rebuilds_the_six_with_m_32_ef_construction_400_ef_runtime_2000_as_the_engine_reports_it(self):
        e = self.engine()
        name, opts = ops.vector_set_for_key(ops.LIVE_GRAPH_KEY)
        out = ops.vector_option_section(e, name, opts, True, wait_s=5.0, sleep=lambda s: None)
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(out["rebuilt"]), 6)
        for r in out["rebuilt"]:
            self.assertEqual({k: r["reported_after"][k] for k in ("M", "efConstruction", "efRuntime")}, {"M": 32, "efConstruction": 400, "efRuntime": 2000})
        again = ops.vector_option_section(e, name, opts, True, wait_s=5.0, sleep=lambda s: None)
        self.assertEqual(again["rebuild_needed"], [])                          # a second run changes nothing

    def test_the_way_back_to_default_rebuilds_the_six_to_the_engine_defaults(self):
        e = self.engine()
        ops.vector_option_section(e, "ixd", {"M": 32, "efConstruction": 400, "efRuntime": 2000}, True, wait_s=5.0, sleep=lambda s: None)
        back = ops.vector_option_section(e, "default", {}, True, wait_s=5.0, sleep=lambda s: None)
        self.assertTrue(back["ok"], back)
        self.assertTrue(all({k: r["reported_after"][k] for k in ("M", "efConstruction", "efRuntime")} == {"M": 16, "efConstruction": 200, "efRuntime": 10} for r in back["rebuilt"]))
