"""ENC-TSK-T86-0B/0C: the V2 hot-path set (16 listed statements plus the helpers R62 and R63) answered by a plain-Python evaluator over the export,
the evaluator's own proof against a Neo4j digest, and the keyword reference file. Against fakes only."""
import gzip
import io
import json
import unittest
from unittest import mock

import graph_plane_ops as ops

canon = ops._canon_module()
mod = ops._evaluator_module()
LISTED = ops.read_statements()
A = list(canon.ANCHORS)
PID = canon.PROJECT_ID


def _gz(rows):
    return gzip.compress("\n".join(json.dumps(r) for r in rows).encode())


def tiny():
    """A0-CHILD_OF->A1-CHILD_OF->A2; A0-RELATED_TO(weight .4)->A3; A1-RELATED_TO->A4-RELATED_TO(.9)->A5; all tasks BELONGS_TO the Project; A0->A1 has flow_weight 2.0."""
    nodes = [("p", ["Project"], {"project_id": PID})]
    for i in range(6):
        nodes.append((A[i], ["Task"], {"record_id": A[i], "project_id": PID, "title": f"alpha beta item{i}", "status": "open", "intent": f"intent {i}",
                                       "updated_at": "2026-12-20T00:00:00Z"}))
    nodes.append(("iss", ["Issue"], {"record_id": "ENC-ISS-1", "project_id": PID, "title": "alpha issue"}))
    rels = [("CHILD_OF", A[0], A[1], {"flow_weight": 2.0}), ("CHILD_OF", A[1], A[2], {}), ("RELATED_TO", A[0], A[3], {"weight": 0.4}),
            ("RELATED_TO", A[1], A[4], {}), ("RELATED_TO", A[4], A[5], {"weight": 0.9})]
    rels += [("BELONGS_TO", A[i], "p", {}) for i in range(6)]
    return nodes, rels


def graph_of(nodes, rels):
    return mod.ExportGraph(nodes, rels)


def run(g, sid, **params):
    ev = mod.Evaluator(g, LISTED)
    cols, rows = ev.execute(LISTED[sid]["statement"], dict(params))
    return rows


def keys(rows, col="n"):
    return sorted(r[col]["properties"].get("record_id") or r[col]["properties"].get("project_id") for r in rows)


class EvaluatorSemantics(unittest.TestCase):
    def setUp(self):
        self.g = graph_of(*tiny())

    def test_ancestors_by_child_of(self):
        self.assertEqual(keys(run(self.g, "R01", record_id=A[0], project_id=PID)), sorted([A[0], A[1], A[2]]))
        self.assertEqual(run(self.g, "R01", record_id=A[2], project_id=PID), [])          # no outgoing CHILD_OF: no path, no row
        self.assertEqual(run(self.g, "R01", record_id=A[0], project_id="other"), [])      # the project filter

    def test_related_to_direction_and_the_weight_filter(self):
        self.assertEqual(keys(run(self.g, "R13", record_id=A[1], project_id=PID)), sorted([A[1], A[4], A[5]]))
        self.assertEqual(keys(run(self.g, "R13", record_id=A[0], project_id=PID)), [])    # weight .4 is under .5
        self.assertEqual(keys(run(self.g, "R14", record_id=A[5], project_id=PID)), sorted([A[5], A[4], A[1]]))
        self.assertEqual(keys(run(self.g, "R15", record_id=A[4], project_id=PID)), sorted([A[4], A[1], A[5]]))

    def test_degree_counts_listed_types_in_both_directions(self):
        self.assertEqual(run(self.g, "R23", rid=A[0], project_id=PID), [{"degree": 3}])
        self.assertEqual(run(self.g, "R23", rid="NOPE", project_id=PID), [{"degree": 0}])

    def test_title_tokens_and_the_issue_label(self):
        rows = run(self.g, "R19", tokens=["alpha", "item1", "zzz"], project_id=PID, limit=100)
        by = {r["rid"]: r["score"] for r in rows}
        self.assertEqual(by[A[1]], 6.0)                # alpha + item1
        self.assertEqual(by["ENC-ISS-1"], 3.0)
        self.assertEqual(rows[0]["rid"], A[1])         # score descending
        self.assertEqual([r["rid"] for r in run(self.g, "R20", tokens=["alpha"], project_id=PID, limit=100)], ["ENC-ISS-1"])

    def test_search_returns_distinct_nodes_with_their_neighbours(self):
        rows = run(self.g, "R04", search_query="ITEM2", project_id=PID, limit=100)
        self.assertEqual(keys(rows), [A[2]])
        self.assertEqual(sorted(keys([{"n": x} for x in rows[0]["neighbors"]])), sorted([A[1], PID]))
        self.assertEqual(len(run(self.g, "R17", search_query=A[3], project_id=PID, limit=100)), 1)   # record id match, upper-cased

    def test_anchor_row_is_embedding_title_intent(self):
        self.assertEqual(run(self.g, "R21", rid=A[0], project_id=PID)[0]["title"], "alpha beta item0")
        self.assertEqual(run(self.g, "R21", rid="NOPE", project_id=PID), [])

    def test_a_single_edge_score_is_weight_times_decay(self):
        nodes = [("x", ["Task"], {"record_id": "X-1", "project_id": PID}), ("y", ["Task"], {"record_id": "Y-1", "project_id": PID})]
        g = graph_of(nodes, [("RELATED_TO", "x", "y", {})])
        rows = run(g, "R24", rid="X-1", project_id=PID, limit=10)
        self.assertEqual(rows, [{"rid": "Y-1", "score": 0.75 * 0.85}])
        g2 = graph_of(nodes, [("RELATED_TO", "x", "y", {"flow_weight": 2.0})])
        self.assertAlmostEqual(run(g2, "R24", rid="X-1", project_id=PID, limit=10)[0]["score"], 0.75 * 2.0 * 0.85)

    def test_shortest_paths_skip_the_project_hub_and_helpers_give_lengths(self):
        rows = run(self.g, "R03", from_id=A[0], to_id=A[2], project_id=PID)
        self.assertEqual(len(rows), 1)
        self.assertEqual([n["properties"]["record_id"] for n in rows[0]["path"]["nodes"]], [A[0], A[1], A[2]])   # not through the Project
        self.assertEqual(run(self.g, "R03", from_id=A[0], to_id=A[5], project_id=PID), [])     # more than 2 hops without the hub
        hops = {r["target"]: r["hops"] for r in run(self.g, "R62", rid=A[0], pid=PID, rids=A)}
        self.assertEqual(hops[A[1]], 1)
        self.assertEqual(hops[A[2]], 2)
        self.assertEqual(hops[A[5]], 2)            # over the Project hub (BELONGS_TO is in the walk union), not the 3-hop chain
        d = {r["target"]: r["hops"] for r in run(self.g, "R63", record_id=A[0], project_id=PID, limit=100)}
        self.assertEqual(d[A[1]], 1)
        self.assertEqual(d[A[4]], 2)

    def test_a_statement_text_it_does_not_know_is_not_covered(self):
        ev = mod.Evaluator(self.g, LISTED)
        with self.assertRaises(mod.Evaluator.NotCovered):
            ev.execute("MATCH (n) RETURN n", {})


class HotPathSet(unittest.TestCase):
    def setUp(self):
        self.nodes, self.rels = tiny()
        self.g = graph_of(self.nodes, self.rels)

    def engine_docs(self, g):
        ev = mod.Evaluator(g, LISTED)
        return lambda want: mod.evaluate_statements(ev, LISTED, canon, want)

    def test_equal_graphs_pass_and_the_uncovered_statement_is_listed_not_passed(self):
        out = ops.hot_path_set_check(None, self.g, self.engine_docs(graph_of(self.nodes, self.rels)))
        self.assertEqual(out["differing"], [])
        self.assertEqual(out["hot_path_status"], "agrees, evaluator not proven here")
        self.assertFalse(out["passed"])                        # nothing differs, but the evaluator is not proven in this run: not passed
        self.assertIn("next after the digest", out["note"])
        self.assertEqual([n["id"] for n in out["not_covered"]], ["R26"])
        self.assertNotIn("R26", [s["id"] for s in out["statements"]])
        self.assertEqual(out["covers"], "17 of 18")
        self.assertEqual(len(out["statements"]), 17)
        self.assertFalse(out["evaluator_proof"]["proven"])                 # no digest read: not proven, said

    def test_a_different_engine_answer_fails_and_names_the_statement(self):
        other = graph_of(self.nodes, [r for r in self.rels if not (r[0] == "CHILD_OF" and r[1] == A[1])])   # one edge less on the engine side
        out = ops.hot_path_set_check(None, self.g, self.engine_docs(other))
        self.assertFalse(out["passed"])
        self.assertEqual(out["hot_path_status"], "differs")
        self.assertIn("R01", out["differing"])

    def test_a_refusal_by_the_engine_is_a_failure_not_a_skip(self):
        docs = self.engine_docs(self.g)

        def refusing(want):
            d = docs(want)
            d["R15"] = {"id": "R15", "rule": "nodeset", "runs": [], "n": 0, "d": "", "error": "Type mismatch: expected X"}
            return d

        out = ops.hot_path_set_check(None, self.g, refusing)
        self.assertFalse(out["passed"])
        self.assertEqual([s["result"] for s in out["statements"] if s["id"] == "R15"], ["falkordb_refused_a_run_statement"])

    def test_the_evaluator_proves_itself_against_a_digest_and_a_stale_or_wrong_digest_does_not(self):
        digest = mod.evaluate_statements(mod.Evaluator(self.g, LISTED), LISTED, canon, list(mod.HOT_PATH_IDS) + list(mod.HELPER_IDS))
        good = {i: d for i, d in digest.items() if "not_covered" not in d}
        out = ops.hot_path_set_check(None, self.g, self.engine_docs(self.g), good, {"event_time": "2026-12-26T04:20:00Z"})
        self.assertTrue(out["evaluator_proof"]["proven"], out["evaluator_proof"])
        self.assertEqual(out["hot_path_status"], "passed")
        self.assertTrue(out["passed"])
        # a digest from a statement text that is not this checkout's list is not comparable
        stale = {i: dict(d, text_sha256="0" * 64) for i, d in good.items()}
        out2 = ops.hot_path_set_check(None, self.g, self.engine_docs(self.g), stale)
        self.assertFalse(out2["evaluator_proof"]["proven"])
        self.assertTrue(out2["evaluator_proof"]["not_comparable_text_or_missing"])
        # a digest whose answers differ proves nothing and names the statements
        other = graph_of(self.nodes, [r for r in self.rels if r[0] != "RELATED_TO"])
        wrong = {i: d for i, d in mod.evaluate_statements(mod.Evaluator(other, LISTED), LISTED, canon, list(good)).items() if "not_covered" not in d}
        out3 = ops.hot_path_set_check(None, self.g, self.engine_docs(self.g), wrong)
        self.assertFalse(out3["evaluator_proof"]["proven"])
        self.assertTrue(out3["evaluator_proof"]["differing"])

    # ---- ENC-TSK-T86: the evaluator proves itself on the Neo4j export next after the digest, also when the tested export is another one --------------
    def _digest_of(self, g):
        full = mod.evaluate_statements(mod.Evaluator(g, LISTED), LISTED, canon, list(mod.HOT_PATH_IDS) + list(mod.HELPER_IDS))
        return {i: d for i, d in full.items() if "not_covered" not in d}

    def _older_export_graph(self):
        # the tested (older) export has one relationship type fewer than the proof export: its own answers differ from the digest's night
        return graph_of(self.nodes, [r for r in self.rels if r[0] != "RELATED_TO"])

    def test_an_older_export_with_a_good_proof_export_passes(self):
        digest = self._digest_of(self.g)                                   # the digest of the night = the proof export's answers
        tested = self._older_export_graph()
        built = []
        info = {"run_ts": "20261226T043847Z"}
        out = ops.hot_path_set_check(None, lambda: tested, self.engine_docs(tested), digest, {"event_time": "2026-12-26T04:20:00Z"},
                                     lambda: built.append(1) or self.g, info)
        self.assertEqual(built, [1])
        self.assertTrue(out["evaluator_proof"]["proven"], out["evaluator_proof"])
        self.assertEqual(out["evaluator_proof"]["proof_export"]["run_ts"], "20261226T043847Z")
        self.assertIn("seconds", out["evaluator_proof"]["proof_export"])
        self.assertIn("maxrss_mb_after_proof_model", out["evaluator_proof"]["proof_export"])
        self.assertEqual(out["differing"], [])                              # the tested export is compared as before: evaluator over it against the engine
        self.assertEqual(out["hot_path_status"], "passed")
        self.assertTrue(out["passed"])

    def test_the_tested_export_alone_against_that_digest_would_not_prove_it(self):
        digest = self._digest_of(self.g)
        tested = self._older_export_graph()
        out = ops.hot_path_set_check(None, tested, self.engine_docs(tested), digest, {"event_time": "2026-12-26T04:20:00Z"})
        self.assertFalse(out["evaluator_proof"]["proven"])                  # the old behaviour on an older export: red by design
        self.assertFalse(out["passed"])

    def test_no_proof_export_means_not_proven_and_not_passed(self):
        digest = self._digest_of(self.g)
        out = ops.hot_path_set_check(None, self.g, self.engine_docs(self.g), digest, {"event_time": "2026-12-26T04:20:00Z"}, None,
                                     {"unavailable": "no Neo4j export lies within 2 hours after the digest"})
        self.assertFalse(out["evaluator_proof"]["proven"])
        self.assertIn("no proof export", out["evaluator_proof"]["reason"])
        self.assertEqual(out["hot_path_status"], "agrees, evaluator not proven here")
        self.assertFalse(out["passed"])

    def test_a_proof_export_that_differs_from_the_digest_is_not_proven(self):
        digest = self._digest_of(self.g)
        wrong_export = self._older_export_graph()
        out = ops.hot_path_set_check(None, self.g, self.engine_docs(self.g), digest, {"event_time": "2026-12-26T04:20:00Z"}, lambda: wrong_export, {"run_ts": "x"})
        self.assertFalse(out["evaluator_proof"]["proven"])
        self.assertTrue(out["evaluator_proof"]["differing"])
        self.assertFalse(out["passed"])

    def test_a_project_as_the_start_node_gives_no_row(self):
        # NONE(n IN nodes(p) WHERE n:Project) covers every node of the path, the start node included
        nodes = [("p", ["Project"], {"project_id": PID})] + [(n, ["Task"], {"record_id": n, "project_id": PID, "title": n, "status": "open"}) for n in ("X", "Y")]
        g = graph_of(nodes, [("BELONGS_TO", "X", "p", {}), ("BELONGS_TO", "Y", "p", {})])
        self.assertEqual(g.shortest("p", "X", None, 2, "Project"), [])
        self.assertEqual(len(g.shortest("p", "X", None, 2)), 1)                         # without the label rule the path exists
        self.assertEqual(run(g, "R03", from_id=PID, to_id="X", project_id=PID), [])

    def test_the_first_model_is_freed_before_the_proof_model_is_built(self):
        import gc
        import weakref

        class Probe(mod.ExportGraph):
            pass

        refs, seen = [], []

        def first():
            g = Probe(*tiny())
            refs.append(weakref.ref(g))
            return g

        def build_proof():
            gc.collect()
            seen.append(refs[0]() is None)             # the tested export's model is gone when the proof export's model is built
            return self.g

        digest = self._digest_of(self.g)
        ops.hot_path_set_check(None, first, lambda want: mod.evaluate_statements(mod.Evaluator(self.g, LISTED), LISTED, canon, want), digest, {}, build_proof, {})
        self.assertEqual(seen, [True])

    def test_pairs_whose_hub_path_is_shorter_than_the_clean_one_are_counted(self):
        # A0-A1-A2 (clean) and A0-P-A2 (through the Project hub) are both 2 hops: not counted (the clean path is as short)
        ev = mod.Evaluator(self.g, LISTED)
        ev.execute(LISTED["R03"]["statement"], {"from_id": A[0], "to_id": A[2], "project_id": PID})
        self.assertEqual(ev.mixed_pairs["R03"], set())
        # A2 and A3: through the hub 2 hops (A2-P-A3), clean A2-A1-A0-A3 is 3 hops: counted for R16 (limit 5), and R03 (limit 2) gives no row
        ev.execute(LISTED["R16"]["statement"], {"from_id": A[2], "to_id": A[3], "project_id": PID})
        self.assertEqual(ev.mixed_pairs["R16"], {(A[2], A[3])})
        out = ops.hot_path_set_check(None, self.g, lambda want: mod.evaluate_statements(mod.Evaluator(self.g, LISTED), LISTED, canon, want))
        self.assertIn("R03", out["mixed_shortest_path_pairs"])
        self.assertIsInstance(out["mixed_shortest_path_pairs"]["R03"], int)

    def test_the_path_search_avoids_project_nodes_instead_of_dropping_a_path_through_one(self):
        # X-P-Y is the unrestricted shortest path (2 hops, through the Project); the clean path X-Z-W-Y has 3 hops
        nodes = [("p", ["Project"], {"project_id": PID})] + [(n, ["Task"], {"record_id": n, "project_id": PID, "title": n, "status": "open"}) for n in ("X", "Y", "Z", "W", "V")]
        rels = [("BELONGS_TO", n, "p", {}) for n in ("X", "Y", "Z", "W", "V")] + [("RELATED_TO", "X", "Z", {}), ("RELATED_TO", "Z", "W", {}), ("RELATED_TO", "W", "Y", {})]
        g = graph_of(nodes, rels)
        r16 = run(g, "R16", from_id="X", to_id="Y", project_id=PID)
        self.assertEqual(len(r16), 1)                                          # one row: the clean path of 3 hops, found because the search leaves the Project out
        self.assertEqual([n["properties"]["record_id"] for n in r16[0]["path"]["nodes"]], ["X", "Z", "W", "Y"])
        self.assertEqual(run(g, "R03", from_id="X", to_id="Y", project_id=PID), [])   # within 2 hops there is no clean path
        self.assertEqual(run(g, "R16", from_id="X", to_id="V", project_id=PID), [])   # V is reachable only through the Project: no clean path, no row

    def test_the_sixteen_listed_ids_are_the_leads_set(self):
        self.assertEqual(mod.HOT_PATH_IDS, ("R01", "R02", "R03", "R04", "R13", "R14", "R15", "R16", "R17", "R19", "R20", "R21", "R23", "R24", "R25", "R26"))
        for i in mod.HOT_PATH_IDS + mod.HELPER_IDS:
            self.assertIn(i, LISTED)

    def test_export_rows_become_the_evaluator_graph(self):
        nodes = [{"eid": e, "labels": l, "properties": p} for e, l, p in self.nodes]
        rels = [{"eid": f"r{i}", "type": t, "start_eid": s, "end_eid": e, "properties": p} for i, (t, s, e, p) in enumerate(self.rels)]
        g = ops.export_evaluator_graph(_gz(nodes), _gz(rels))
        self.assertEqual(len(g.nodes), len(self.nodes))
        self.assertEqual(len(g.rels), len(self.rels))


class KeywordReference(unittest.TestCase):
    def setUp(self):
        nodes, rels = tiny()
        self.model = ops._export_model(_gz([{"eid": e, "labels": l, "properties": p} for e, l, p in nodes]),
                                       _gz([{"eid": f"r{i}", "type": t, "start_eid": s, "end_eid": e, "properties": p} for i, (t, s, e, p) in enumerate(rels)]))

    class Index:
        def __init__(self, rows):
            self.rows = rows

        def search(self, q, pid, limit=21):
            return [(r, 1.0) for r in sorted(self.rows) if r.startswith("ENC-TSK-")][:limit]

    def ref(self, results, **extra):
        return dict({"as_of": "2026-12-26T03:20:00Z", "index": "task_fulltext", "top": 20,
                     "anchors": {A[0]: {"query": "title:(alpha)^3", "text": "alpha", "project_id": PID, "results": results}}}, **extra)

    def test_no_reference_is_red_and_says_so(self):
        out = ops.keyword_top_check(self.model, None, self.Index, A[:3])
        self.assertFalse(out["passed"])
        self.assertIn("no keyword-reference.json", out["reason"])

    def test_only_present_and_unchanged_records_count_and_the_drop_is_stated(self):
        res = [{"record_id": A[1], "score": 5, "updated_at": "2026-12-20T00:00:00Z"},        # same updated_at: kept
               {"record_id": A[2], "score": 4, "updated_at": "2026-12-25T00:00:00Z"},        # changed since: dropped
               {"record_id": "GONE-1", "score": 3, "updated_at": "2026-12-20T00:00:00Z"},    # not in the export: dropped
               {"record_id": A[0], "score": 9, "updated_at": "2026-12-20T00:00:00Z"}]        # the anchor itself: removed on both sides
        out = ops.keyword_top_check(self.model, self.ref(res), self.Index, A[:3])
        self.assertFalse(out["passed"])
        self.assertEqual(out["reason"], "too few comparable records")     # one anchor scored: not a quality verdict
        self.assertEqual(out["anchors_scored"], 1)
        self.assertEqual(out["anchors_dropped"], 2)
        self.assertEqual(out["records_dropped"], 2)
        self.assertEqual(out["per_anchor"][A[0]]["reference_kept"], 1)
        self.assertEqual(out["reference_records_total"], 3)
        self.assertIn("equal in the reference", out["unchanged_check"])

    def test_without_updated_at_the_weaker_rule_only_beside_this_very_export(self):
        res = [{"record_id": A[1], "score": 5}, {"record_id": A[2], "score": 4}]
        beside = ops.keyword_top_check(self.model, self.ref(res), self.Index, A[:1], {"found": "beside the export", "same_export": True})
        self.assertIn("weak for 2", beside["unchanged_check"])
        self.assertEqual(beside["per_anchor"][A[0]]["reference_kept"], 2)
        older = ops.keyword_top_check(self.model, self.ref(res), self.Index, A[:1], {"found": "beside the latest export", "same_export": False})
        self.assertEqual(older["records_dropped_no_updated_at_not_beside_this_export"], 2)   # dropped and counted
        self.assertEqual(older["records_dropped"], 2)
        self.assertNotIn("weak for", older["unchanged_check"])
        self.assertIn("not beside this export", older["unchanged_check"])

    def test_threshold_is_fixed_at_point_eight(self):
        res = [{"record_id": f"X-{i}", "score": 1, "updated_at": None} for i in range(5)]
        out = ops.keyword_top_check(self.model, self.ref(res), self.Index, A[:1])
        self.assertEqual(out["threshold_mean_overlap"], 0.8)
        self.assertFalse(out["passed"])

    def big_model(self):
        anchors = ops.V2_ANCHORS
        nodes = [{"eid": a, "labels": ["Task"], "properties": {"record_id": a, "project_id": PID, "title": f"t {a}", "updated_at": "2026-12-20T00:00:00Z"}} for a in anchors]
        nodes += [{"eid": f"ENC-TSK-X{i}", "labels": ["Task"], "properties": {"record_id": f"ENC-TSK-X{i}", "project_id": PID, "title": "x",
                                                                           "updated_at": "2026-12-20T00:00:00Z"}} for i in range(30)]
        return ops._export_model(_gz(nodes), _gz([]))

    def big_ref(self, n_anchors, kept):
        res = [{"record_id": f"ENC-TSK-X{i}", "score": 1, "updated_at": "2026-12-20T00:00:00Z"} for i in range(kept)]
        return {"as_of": "2026-12-26T03:20:00Z", "index": "i", "anchors": {a: {"query": "x", "text": "x", "project_id": PID, "results": res} for a in ops.V2_ANCHORS[:n_anchors]}}

    class XIndex:
        def __init__(self, rows):
            self.rows = rows

        def search(self, q, pid, limit=21):
            return [(f"ENC-TSK-X{i}", 1.0) for i in range(30)][:limit]

    def test_floor_32_of_40_anchors_with_10_kept_each(self):
        model = self.big_model()
        ok = ops.keyword_top_check(model, self.big_ref(40, 12), self.XIndex, list(ops.V2_ANCHORS))
        self.assertTrue(ok["passed"], ok.get("reason"))
        self.assertEqual(ok["comparable_anchors"], 40)
        edge = ops.keyword_top_check(model, self.big_ref(32, 12), self.XIndex, list(ops.V2_ANCHORS))
        self.assertTrue(edge["passed"])                                       # exactly 32 comparable anchors is enough
        few = ops.keyword_top_check(model, self.big_ref(31, 12), self.XIndex, list(ops.V2_ANCHORS))
        self.assertFalse(few["passed"])
        self.assertEqual(few["reason"], "too few comparable records")
        short = ops.keyword_top_check(model, self.big_ref(40, 9), self.XIndex, list(ops.V2_ANCHORS))   # 9 kept per anchor: under the 10 floor
        self.assertFalse(short["passed"])
        self.assertEqual(short["reason"], "too few comparable records")
        self.assertEqual(short["comparable_anchors"], 0)

    def test_an_anchor_entry_with_an_error_or_a_changed_anchor_is_dropped_and_counted(self):
        good = [{"record_id": A[1], "score": 5, "updated_at": "2026-12-20T00:00:00Z"}]
        ref = {"as_of": "2026-12-26T03:20:00Z", "index": "governed_record_text_ft", "top": 21, "anchors": {
            A[0]: {"query": "alpha", "text": "alpha", "project_id": PID, "updated_at": "2026-12-20T00:00:00Z", "results": good},
            A[1]: {"query": "alpha", "text": "alpha", "project_id": PID, "updated_at": None, "results": [], "error": "not read: time"},
            A[2]: {"query": "alpha", "text": "alpha", "project_id": PID, "updated_at": "2026-12-25T00:00:00Z", "results": good}}}
        out = ops.keyword_top_check(self.model, ref, self.Index, A[:3])
        whys = {d["anchor"]: d["why"] for d in out["dropped_anchors"]}
        self.assertIn("not read: time", whys[A[1]])
        self.assertEqual(whys[A[2]], "the anchor changed since the reference")
        self.assertEqual(out["anchors_scored"], 1)

    def test_the_scorer_gets_text_and_never_the_lucene_query(self):
        seen = []

        class Spy:
            def __init__(self, rows):
                pass

            def search(self, q, pid, limit=21):
                seen.append(q)
                return []

        lucene = "title:(plain OR words)^3 OR intent:(plain OR words)^2 OR description:(plain)"
        ref = {"as_of": "2026-12-26T03:20:00Z", "index": "i", "top": 21, "anchors": {A[0]: {
            "query": lucene, "text": "plain words from title and intent", "project_id": PID, "updated_at": None,
            "results": [{"record_id": A[1], "score": 1, "updated_at": "2026-12-20T00:00:00Z"}]}}}
        ops.keyword_top_check(self.model, ref, Spy, A[:1])
        self.assertEqual(seen, ["plain words from title and intent"])
        self.assertNotIn("title:(", seen[0])
        # a reference that only has the Lucene query and no text drops the anchor: nothing is rebuilt from the export
        del ref["anchors"][A[0]]["text"]
        seen.clear()
        out = ops.keyword_top_check(self.model, ref, Spy, A[:1])
        self.assertEqual(seen, [])
        self.assertEqual(out["dropped_anchors"], [{"anchor": A[0], "why": "the reference entry has no text"}])

    def test_find_keyword_reference_beside_the_export_then_beside_the_latest(self):
        doc = self.ref([])
        files = {"run/old/keyword-reference.json": None, "run/new/keyword-reference.json": json.dumps(doc).encode(),
                 "prefix/latest.json": json.dumps({"manifest_key": "run/new/manifest.json"}).encode()}

        class S3:
            def get_object(self, Bucket, Key):
                if files.get(Key) is None:
                    raise KeyError(Key)
                return {"Body": io.BytesIO(files[Key])}

        old = {"manifest": {"files": {"nodes": {"key": "run/old/nodes.ndjson.gz"}}}}
        got, where = ops.find_keyword_reference(S3(), "b", "prefix/", old)
        self.assertEqual(where["found"], "beside the latest export")       # none beside the old export: the newest reference is used
        self.assertFalse(where["same_export"])
        new = {"manifest": {"files": {"nodes": {"key": "run/new/nodes.ndjson.gz"}}}}
        got, where = ops.find_keyword_reference(S3(), "b", "prefix/", new)
        self.assertEqual(where["found"], "beside the export")
        self.assertTrue(where["same_export"])
        files["run/new/keyword-reference.json"] = None
        got, where = ops.find_keyword_reference(S3(), "b", "prefix/", new)
        self.assertIsNone(got)
        self.assertTrue(where["tried"])


class BoundedReplies(unittest.TestCase):
    """ENC-TSK-T87-1E reads R02 on FalkorDB in two bounded steps (ids per anchor, then nodes by id in chunks of 500). The V2 hot-path run reaches that code
    through the shared _falkordb_side; this proves that an anchor with thousands of neighbours never gets one reply with thousands of whole nodes."""

    N = 3000

    def setUp(self):
        nodes = [("p", ["Project"], {"project_id": PID}), (A[0], ["Task"], {"record_id": A[0], "project_id": PID, "title": "hub anchor", "status": "open"})]
        rels = []
        for i in range(self.N):
            nodes.append((f"N{i}", ["Task"], {"record_id": f"ENC-TSK-N{i}", "project_id": PID, "title": f"neighbour {i}", "status": "open",
                                              "embedding": [0.1] * 256}))
            rels.append(("RELATED_TO", A[0], f"N{i}", {}))
        self.g = graph_of(nodes, rels)
        self.ids = {e: i for i, e in enumerate(self.g.nodes)}
        self.by_id = {i: e for e, i in self.ids.items()}
        self.node_reply_rows, self.walk_headers, self.calls = [], [], []

    def invoke(self, payload):
        if payload.get("op") == "health":
            return {"config": {"RESULTSET_SIZE": 20000}}
        text, params = payload["cypher"], payload["params"]
        self.calls.append(text)
        if text == ops.NEIGHBOR_WALK:
            starts = self.g.anchors(params["record_id"], params["project_id"])
            seen = {}
            for s in starts:
                for _r, nodes in self.g.trails(s, None, "both", 1, 2):
                    seen[nodes[-1]] = None
            self.walk_headers.append(["nid"])
            return {"header": ["nid"], "rows": [[self.ids[e]] for e in list(seen)[:params["limit"]]]}
        if text == ops.NEIGHBOR_NODE_KEYS:
            rows = []
            for i in params["ids"]:
                n = self.g.nodes[self.by_id[i]]
                pr = n["properties"]
                rows.append([i, n["labels"], pr.get("record_id"), pr.get("doc_id"), pr.get("id"), pr.get("item_id"), pr.get("project_id")])
            self.node_reply_rows.append(len(rows))
            return {"header": ["nid", "labels", "record_id", "doc_id", "id", "item_id", "project_id"], "rows": rows}
        raise AssertionError("unexpected statement for this test: " + text[:60])

    def test_an_anchor_with_thousands_of_neighbours_gets_bounded_replies_through_the_hot_path_run(self):
        fn = mock.MagicMock()
        fn.graph = "rehearsal-test"
        fn._invoke = self.invoke
        ev = mod.Evaluator(self.g, LISTED)

        def docs(want):
            out = mod.evaluate_statements(ev, LISTED, canon, want)          # every other statement: the evaluator stands in for the engine
            out["R02"] = ops._falkordb_side(fn, canon, LISTED, ["R02"], 20000)["R02"]   # R02: the shared FalkorDB side, over the fake function
            return out

        res = ops.hot_path_set_check(fn, self.g, docs)
        r02 = next(s for s in res["statements"] if s["id"] == "R02")
        self.assertEqual(r02["result"], "equal", r02)
        self.assertEqual(r02["falkordb_rows"], r02["reference_rows"])
        self.assertGreaterEqual(r02["falkordb_rows"], self.N)
        # bounded: no node reply above the chunk size, the walk replies carry ids only, the chunks add up to the neighbours read once
        self.assertTrue(self.node_reply_rows)
        self.assertLessEqual(max(self.node_reply_rows), ops.NEIGHBOR_CHUNK)
        self.assertEqual(sum(self.node_reply_rows), self.N)                             # each neighbour node read exactly once
        self.assertGreaterEqual(len(self.node_reply_rows), self.N // ops.NEIGHBOR_CHUNK)
        self.assertTrue(all(h == ["nid"] for h in self.walk_headers))
        self.assertEqual(self.calls.count(ops.NEIGHBOR_WALK), len(canon.ANCHORS))      # one walk per anchor, ids only
        self.assertNotIn(LISTED["R02"]["statement"], self.calls)                       # the whole-node form is never sent


if __name__ == "__main__":
    unittest.main()


class _FakeS3:
    """Keys are manifest paths; list_objects_v2 answers CommonPrefixes of a day prefix."""

    def __init__(self, manifests, fail_listing=False):
        self.manifests, self.fail_listing = manifests, fail_listing

    def list_objects_v2(self, Bucket, Prefix, Delimiter, ContinuationToken=None):
        if self.fail_listing:
            raise RuntimeError("AccessDenied")
        subs = sorted({k[len(Prefix):].split("/", 1)[0] for k in self.manifests if k.startswith(Prefix)})
        return {"CommonPrefixes": [{"Prefix": f"{Prefix}{x}/"} for x in subs], "IsTruncated": False}

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(json.dumps(self.manifests[Key]).encode())}


def _man(ts, engine=None):
    return f"gamma/{ts[:4]}/{ts[4:6]}/{ts[6:8]}/{ts}/manifest.json", ({"engine": engine} if engine else {"export_version": 1})


class ProofExportRun(unittest.TestCase):
    def s3(self, *runs, **kw):
        return _FakeS3(dict(_man(ts, eng) for ts, eng in runs), **kw)

    def find(self, s3, event="2026-12-26T04:20:00Z", run_id="", table=None):
        ts, note, _source = ops.find_proof_export_run(s3, "b", "gamma/", event, run_id, {} if table is None else table)
        return ts, note

    def find3(self, s3, event="2026-12-26T04:20:00Z", run_id="", table=None):
        return ops.find_proof_export_run(s3, "b", "gamma/", event, run_id, {} if table is None else table)

    def test_the_fixed_table_holds_the_one_known_digest_and_is_used_before_any_listing(self):
        self.assertEqual(ops.PROOF_EXPORT_TABLE, {"a6af34fb2820efe0369d7b813ac4732f": "20261226T043847Z"})
        s3 = self.s3(("20261226T043847Z", None), fail_listing=True)               # the listing would be denied: the table does not need it
        ts, note, source = ops.find_proof_export_run(s3, "b", "gamma/", "2026-12-26T04:20:00Z", "a6af34fb2820efe0369d7b813ac4732f")
        self.assertEqual((ts, source), ("20261226T043847Z", "table"))

    def test_a_table_entry_must_pass_the_rule_in_code(self):
        table = {"d1": "20261226T043847Z"}
        self.assertEqual(self.find3(self.s3(("20261226T043847Z", None)), run_id="d1", table=table)[::2], ("20261226T043847Z", "table"))
        late = self.find3(self.s3(("20261226T043847Z", None)), event="2026-12-26T02:00:00Z", run_id="d1", table=table)      # 2 h 38 min after the digest
        self.assertEqual((late[0], late[2]), (None, "table"))
        early = self.find3(self.s3(("20261226T043847Z", None)), event="2026-12-26T05:00:00Z", run_id="d1", table=table)     # before the digest
        self.assertEqual((early[0], early[2]), (None, "table"))
        fk = self.find3(self.s3(("20261226T043847Z", "falkordb")), run_id="d1", table=table)
        self.assertEqual((fk[0], fk[2]), (None, "table"))
        self.assertIn("FalkorDB", fk[1])
        nomanifest = self.find3(self.s3(), run_id="d1", table=table)
        self.assertEqual((nomanifest[0], nomanifest[2]), (None, "table"))          # a bad entry never falls back to the listing

    def test_an_unknown_digest_id_uses_the_listing_and_a_denied_listing_is_not_proven(self):
        ok = self.find3(self.s3(("20261226T043847Z", None)), run_id="unknown", table={"d1": "20261226T043847Z"})
        self.assertEqual((ok[0], ok[2]), ("20261226T043847Z", "listing"))
        denied = self.find3(self.s3(("20261226T043847Z", None), fail_listing=True), run_id="unknown", table={"d1": "x"})
        self.assertEqual((denied[0], denied[2]), (None, "listing"))
        self.assertIn("could not be listed", denied[1])

    def test_the_next_neo4j_export_after_the_digest_within_two_hours_is_taken(self):
        s3 = self.s3(("20261226T033000Z", None), ("20261226T043847Z", None), ("20261226T054349Z", None))
        ts, note = self.find(s3)
        self.assertEqual(ts, "20261226T043847Z")
        self.assertIn("18 minutes", note)

    def test_a_falkordb_export_is_skipped(self):
        s3 = self.s3(("20261226T042500Z", "falkordb"), ("20261226T043847Z", None))
        self.assertEqual(self.find(s3)[0], "20261226T043847Z")

    def test_too_late_is_no_proof_export(self):
        ts, note = self.find(self.s3(("20261226T063100Z", None)))      # 2 h 11 min after the digest
        self.assertIsNone(ts)
        self.assertIn("within 2 hours", note)

    def test_an_export_before_the_digest_is_not_taken_and_a_failed_listing_says_so(self):
        self.assertIsNone(self.find(self.s3(("20261226T040000Z", None)))[0])
        ts, note = self.find(self.s3(("20261226T043847Z", None), fail_listing=True))
        self.assertIsNone(ts)
        self.assertIn("could not be listed", note)

    def test_the_window_crosses_midnight(self):
        s3 = self.s3(("20261227T003000Z", None))
        self.assertEqual(self.find(s3, "2026-12-26T23:30:00Z")[0], "20261227T003000Z")
