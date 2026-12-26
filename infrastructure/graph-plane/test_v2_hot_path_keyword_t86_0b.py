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
        self.assertIn("older export", out["note"])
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

    def test_pairs_with_both_kinds_of_shortest_path_are_counted(self):
        # A0-A1-A2 (clean) and A0-P-A2 (through the Project hub) are both 2 hops: a mixed pair
        ev = mod.Evaluator(self.g, LISTED)
        ev.execute(LISTED["R03"]["statement"], {"from_id": A[0], "to_id": A[2], "project_id": PID})
        self.assertEqual(ev.mixed_pairs["R03"], {(A[0], A[2])})
        ev.execute(LISTED["R03"]["statement"], {"from_id": A[0], "to_id": A[1], "project_id": PID})   # one hop: only the clean path
        self.assertEqual(len(ev.mixed_pairs["R03"]), 1)
        out = ops.hot_path_set_check(None, self.g, lambda want: mod.evaluate_statements(mod.Evaluator(self.g, LISTED), LISTED, canon, want))
        self.assertIn("R03", out["mixed_shortest_path_pairs"])
        self.assertIsInstance(out["mixed_shortest_path_pairs"]["R03"], int)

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
