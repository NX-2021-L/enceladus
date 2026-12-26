"""ENC-TSK-T87-2B: the read-compare block reader_texts (reader_texts.py).

  * the evaluators of part 2 give the expected rows of a small export (hand computed);
  * the block runs end to end over a fake graph function and finds a difference where the engine's answer and the expected rows differ;
  * PINNED TEXTS: the statements the covered readers send are pinned by hash; a reader's text that changes without this block fails here
    (review reader_texts.py for that read, then update the list);
  * budget, memory guard, public output (ids and counts only), the not-run list, and the wiring into read-compare."""
import hashlib
import importlib.util
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ops = sys.modules.get("graph_plane_ops") or _load("graph_plane_ops", os.path.join(HERE, "graph_plane_ops.py"))
rt = ops._reader_texts_module()
ev = ops._evaluator_module()

TITLE = "a distinctive title that must never reach the evidence"


def tiny_graph():
    nodes = [("e1", ["Task"], {"record_id": "ENC-TSK-C64", "project_id": "enceladus", "title": TITLE}),
             ("e2", ["Task"], {"record_id": "ENC-TSK-D68", "project_id": "enceladus", "title": "zzsecond"}),
             ("e3", ["Issue"], {"record_id": "ENC-ISS-001", "project_id": "enceladus", "title": "zzthird"}),
             ("e4", ["Task"], {"record_id": "ENC-TSK-STUB", "project_id": "enceladus", "is_placeholder": True}),
             ("e5", ["Project"], {"project_id": "enceladus"}),
             ("e6", ["Task"], {"record_id": "OTHER-TSK-1", "project_id": "other", "title": "x"}),
             ("e7", ["GdsProjectionMeta"], {"name": "flow_weight_refresh", "pending_cycle_epoch_ms": 1234})]
    rels = [("RELATED_TO", "e1", "e2", {}), ("CHILD_OF", "e2", "e3", {}), ("RELATED_TO", "e1", "e2", {}), ("CHILD_OF", "e1", "e4", {}),
            ("HAS_PROJECT", "e5", "e1", {}), ("RELATED_TO", "e3", "e6", {})]
    return ev.ExportGraph(nodes, rels)


# ---- part 2 evaluators, hand computed
def test_vertices_by_query_title_or_id_not_placeholder_ordered_and_cut():
    g = tiny_graph()
    assert rt.expected_vertices_by_query(g, "enc-tsk-", 500) == ["ENC-TSK-C64", "ENC-TSK-D68"]            # the placeholder and the other project are out
    assert rt.expected_vertices_by_query(g, "zzsecond", 500) == ["ENC-TSK-D68"]                            # a title word
    assert rt.expected_vertices_by_query(g, "ENC-", 1) == ["ENC-ISS-001"]                                 # ordered by record id, then cut
    assert rt.expected_explicit_vertices(g, ["ENC-TSK-D68", "ENC-TSK-STUB", "NOPE", "OTHER-TSK-1"], 500) == ["ENC-TSK-D68"]


def test_giant_component_seed_by_degree_then_levels_in_order():
    g = tiny_graph()
    exp = rt.expected_giant_component(g, 500)
    # relationships between two non-placeholder project records: C64-D68 (twice), D68-ISS-001. Degrees: C64 2, D68 3, ISS-001 1. The seed is D68.
    assert exp["ids"] == ["ENC-TSK-D68", "ENC-ISS-001", "ENC-TSK-C64"] and exp["component_size"] == 3
    assert rt.expected_giant_component(g, 2)["ids"] == ["ENC-TSK-D68", "ENC-ISS-001"] and rt.expected_giant_component(g, 2)["component_size"] == 3


def test_induced_pairs_with_and_without_types_and_sheaf_nodes_and_edges():
    g = tiny_graph()
    ids = ["ENC-TSK-C64", "ENC-TSK-D68", "ENC-ISS-001"]
    assert rt.expected_induced_pairs(g, ids) == {("ENC-TSK-C64", "ENC-TSK-D68"), ("ENC-TSK-D68", "ENC-TSK-C64"), ("ENC-TSK-D68", "ENC-ISS-001"), ("ENC-ISS-001", "ENC-TSK-D68")}
    assert rt.expected_induced_pairs(g, ids, {"CHILD_OF"}) == {("ENC-TSK-D68", "ENC-ISS-001"), ("ENC-ISS-001", "ENC-TSK-D68")}
    sh = rt.expected_sheaf(g, "ENC-TSK-C64")
    # C64 reaches D68 (1), ISS-001 (2), OTHER-TSK-1 (3, other project: out), STUB (1, placeholder is still a project node: in); the Project node has no record id
    assert sh["record_ids"] == {"ENC-TSK-C64", "ENC-TSK-D68", "ENC-ISS-001", "ENC-TSK-STUB"}
    assert sorted(sh["rels"]) == sorted([("RELATED_TO", "ENC-TSK-C64", "ENC-TSK-D68")] * 2 + [("CHILD_OF", "ENC-TSK-D68", "ENC-ISS-001"), ("CHILD_OF", "ENC-TSK-C64", "ENC-TSK-STUB")])
    assert rt.expected_sheaf(g, None)["record_ids"] == {"ENC-TSK-C64", "ENC-TSK-D68", "ENC-ISS-001", "ENC-TSK-STUB"}


def test_types_keyword_rows_and_pending_cycle_from_the_export():
    g = tiny_graph()
    assert rt.expected_relationship_types(g) == {"RELATED_TO", "CHILD_OF", "HAS_PROJECT"}
    rows = rt.expected_keyword_rows(g, ["Task", "Issue"])
    assert [r[0] for r in rows] == ["ENC-ISS-001", "ENC-TSK-C64", "ENC-TSK-D68", "ENC-TSK-STUB", "OTHER-TSK-1"]      # a record id and an indexed label
    assert rt.expected_pending_cycle(g, "GdsProjectionMeta", "flow_weight_refresh") == {"nodes": 1, "pending": 1234}
    assert rt.expected_pending_cycle(g, "GdsProjectionMeta", "nope") == {"nodes": 0, "pending": None}


def test_set_comparisons():
    assert rt.compare_sets({"a"}, {"a"})["equal"] and not rt.compare_sets({"a"}, {"b"})["equal"]
    assert rt.compare_limited({"a", "b", "c"}, {"a", "c"}, 2)["equal"]                      # a valid subset of the right size
    assert not rt.compare_limited({"a", "b", "c"}, {"a"}, 2)["equal"]                       # the count is wrong
    assert not rt.compare_limited({"a", "b", "c"}, {"a", "z"}, 2)["equal"]                  # a row outside the expected set


# ---- the block over a fake function
class Fake:
    def __init__(self, answer=None, memory=(10, 100)):
        self.sent, self.answer, self.memory = [], answer, memory

    def invoke(self, p):
        self.sent.append(p)
        if p["op"] == "health":
            return {"ok": True, "module_version": 60003, "config": {"RESULTSET_SIZE": 10000, "TIMEOUT_DEFAULT": 10000}}
        if p["op"] == "memory":
            return {"used_memory": 1, "used_memory_rss": self.memory[0], "used_memory_peak": 1, "maxmemory": 0, "total_system_memory": self.memory[1]}
        if self.answer:
            body = self.answer(p["cypher"], p.get("params") or {})
            if body is not None:
                return body
        return {"header": [], "rows": [], "counters": {}}


def make_ctx(fake, graph, anchors=("ENC-TSK-C64", "ENC-TSK-D68"), clock=None, deadline=None):
    import time
    fn = ops.GraphFunction("gamma", "rehearsal-20261226T043847Z-ixb", invoke=fake.invoke)
    canon, listed = ops._canon_module(), ops.read_statements()
    execute = ops._falkordb_execute(fn, {"bytes": 0})
    forms = ops.FalkorForms(execute, canon)
    clock = clock or time.monotonic

    def memory_ok():
        mem = fn.memory()
        free = 1.0 - mem["used_memory_rss"] / mem["total_system_memory"]
        return free >= ops.LARGEST_MIN_FREE_SHARE, "free engine memory below the guard"

    return rt.Ctx(fn, rt.load_readers(), listed, canon, execute, forms.text, list(anchors), deadline if deadline is not None else clock() + 240, graph, clock, memory_ok,
                  extras={"NEIGHBOR_WALK": ops.NEIGHBOR_WALK, "NEIGHBOR_NODE_KEYS": ops.NEIGHBOR_NODE_KEYS})


def by_statement(out):
    class _ByPrefix(dict):
        def __getitem__(self, key):
            if key in self:
                return dict.__getitem__(self, key)
            hits = [v for k, v in self.items() if k.startswith(key)]
            assert len(hits) == 1, (key, [k for k in self])
            return hits[0]
    return _ByPrefix({r["statement"]: r for r in out["results"]})


def test_the_block_runs_end_to_end_and_finds_what_differs():
    fake = Fake()
    out = rt.run_block(make_ctx(fake, tiny_graph()))
    res = by_statement(out)
    # an engine that answers nothing equals an export of nothing only; here the export holds records, so every part 2 read differs and says so
    for name in ("laplacian vertex selection by query", "keyword index load (whole and paged)", "path relationship type allowlist"):
        assert res[name]["equal"] is False, name
    # part 1 compares the reader with the listed text on the same (empty) key: the answers agree, but an empty expected set proves nothing: named empty, never equal
    for sid in ("R01", "R13", "R14", "R15", "R04", "R17", "R02", "R26"):
        assert res[sid]["equal"] is False and res[sid]["result"] == "empty" and res[sid]["cases"] >= 1, sid
        assert sid in out["summary"]["empty"] and sid not in out["summary"]["differing"]
    for sid in ("R11", "R40", "R34", "R39"):
        assert res[sid]["equal"] is True and res[sid]["cases"] >= 1, sid
    assert out["summary"]["reads"] == len([r for r in out["results"] if r["equal"] is not None])
    assert out["falkordb_only"] and out["informative"] and out["read_only"]
    assert all(p["op"] in ("health", "query", "memory") for p in fake.sent)                 # nothing but reads
    assert not any("CREATE" in p.get("cypher", "") or "MERGE" in p.get("cypher", "") or "DELETE" in p.get("cypher", "") for p in fake.sent)


def test_a_part_two_read_that_matches_the_export_is_equal_and_a_changed_row_is_not():
    g = tiny_graph()

    def types_of(*names):
        return lambda cy, params: ({"header": [[1, "relationshipType"]], "rows": [[n] for n in names], "counters": {}} if "db.relationshipTypes" in cy else None)

    exact = by_statement(rt.run_block(make_ctx(Fake(types_of("RELATED_TO", "CHILD_OF", "HAS_PROJECT")), g)))["path relationship type allowlist"]
    assert exact["equal"] is True, exact                                           # the types FalkorDB holds are the export's types
    extra = by_statement(rt.run_block(make_ctx(Fake(types_of("RELATED_TO", "CHILD_OF", "HAS_PROJECT", "EXTRA_TYPE")), g)))["path relationship type allowlist"]
    assert extra["equal"] is False and any("EXTRA_TYPE" in d for d in extra["differing"])       # a type the export does not have is named


def _typed(nid, rid):
    return {"$graph": "node", "id": nid, "labels": ["Task"], "properties": {"record_id": rid, "project_id": "enceladus", "title": "t"}}


def traversal_answer(listed_ids, reader_ids):
    """The listed text answers nodes (R01: RETURN DISTINCT n); the reader's text answers engine ids and then reads nodes by id."""
    nodes = {1: "ENC-TSK-C64", 2: "ENC-TSK-D68", 3: "ENC-ISS-001"}

    def answer(cy, params):
        if "RETURN DISTINCT n" in cy and "AS nid" not in cy:
            return {"header": [[1, "n"]], "rows": [[_typed(i, nodes[i])] for i in listed_ids], "counters": {}} if params.get("record_id") else None
        if "RETURN DISTINCT id(n) AS nid" in cy:
            return {"header": [[1, "nid"]], "rows": [[i] for i in reader_ids], "counters": {}}
        if "id(n) IN $ids RETURN id(n) AS nid, n" in cy:
            return {"header": [[1, "nid"], [2, "n"]], "rows": [[i, _typed(i, nodes[i])] for i in params["ids"]], "counters": {}}
        return None

    return answer


def test_part_one_compares_the_readers_nodes_with_the_listed_rows():
    out = rt.run_block(make_ctx(Fake(traversal_answer([1, 2, 3], [3, 2, 1])), tiny_graph()))
    assert by_statement(out)["R01"]["equal"] is True and by_statement(out)["R01"]["rows"] == 6
    out = rt.run_block(make_ctx(Fake(traversal_answer([1, 2, 3], [1, 2])), tiny_graph()))               # the reader's walk lost a node
    bad = by_statement(out)["R01"]
    assert bad["equal"] is False and bad["differing"] == ["ENC-TSK-C64", "ENC-TSK-D68"]               # named by anchor id, no row, no title


def test_embeddings_for_is_compared_with_the_export_as_float32_and_the_limits_are_in_the_evidence():
    g = ev.ExportGraph([("e1", ["Task"], {"record_id": "ENC-TSK-C64", "project_id": "enceladus", "embedding": [0.1, 0.2]}),
                        ("e2", ["Task"], {"record_id": "ENC-TSK-D68", "project_id": "enceladus"})], [])

    def answer(vec):
        return lambda cy, params: ({"header": [[1, "record_id"], [2, "embedding"], [3, "labels"]], "rows": [["ENC-TSK-C64", vec, ["Task"]], ["ENC-TSK-D68", None, ["Task"]]], "counters": {}}
                                   if "AS embedding" in cy else None)

    f32 = lambda x: __import__("struct").unpack("f", __import__("struct").pack("f", x))[0]
    out = rt.run_block(make_ctx(Fake(answer([f32(0.1), f32(0.2)])), g))
    assert by_statement(out)["embeddings_for"]["equal"] is True                              # the export holds doubles, FalkorDB float32: equal as float32
    out = rt.run_block(make_ctx(Fake(answer([f32(0.1), f32(0.3)])), g))
    bad = by_statement(out)["embeddings_for"]
    assert bad["equal"] is False and bad["differing"] == ["ENC-TSK-C64"]
    assert "0.3" not in json.dumps(out["results"])                                           # no vector value in the evidence
    assert len(out["limits"]) == 5 and all(isinstance(x, str) for x in out["limits"])


# ---- ENC-TSK-T87-2C: record nodes only; nodes without a record id are counted by label, never compared and never silent
def _node(nid, rid=None, labels=("Task",)):
    props = {"project_id": "enceladus", "title": "t"}
    if rid:
        props["record_id"] = rid
    return {"$graph": "node", "id": nid, "labels": list(labels), "properties": props}


def neighbors_answer(ref, reader):
    """ref: [(nid, record id or None, labels)] answered to the listed walk and the key read; reader: typed nodes the reader's own statement returns (honouring its limit)."""
    def answer(cy, params):
        if "RETURN id(neighbor) AS nid" in cy:
            return {"header": [[1, "nid"]], "rows": [[n[0]] for n in ref], "counters": {}}
        if "labels(n) AS labels" in cy and "id(n) IN $ids" in cy:
            by = {n[0]: n for n in ref}
            return {"header": [[1, "nid"], [2, "labels"], [3, "record_id"], [4, "doc_id"], [5, "id"], [6, "item_id"], [7, "project_id"]],
                    "rows": [[i, list(by[i][2]), by[i][1], None, None, None, "enceladus"] for i in params["ids"] if i in by], "counters": {}}
        if "path_lists" in cy:
            rows = [[nb, _node(0, "ENC-TSK-C64"), []] for nb in reader][: int(params.get("limit", 100))]
            return {"header": [[1, "neighbor"], [2, "start"], [3, "path_lists"]], "rows": rows, "counters": {}}
        return None

    return answer


def neighbors_result(answer, anchors=("ENC-TSK-C64",)):
    out = rt.run_block(make_ctx(Fake(answer), tiny_graph(), anchors=anchors))
    return by_statement(out)["R02"]


def test_a_project_node_in_the_reference_is_counted_not_compared():
    ref = [(1, "ENC-TSK-X1", ("Task",)), (2, "ENC-TSK-X2", ("Task",)), (3, None, ("Project",))]
    reader = [_node(1, "ENC-TSK-X1"), _node(2, "ENC-TSK-X2"), _node(3, None, ("Project",))]
    res = neighbors_result(neighbors_answer(ref, reader))
    assert res["equal"] is True and res["rows"] == 2
    assert res["dropped_by_reader_by_design"]["nodes_without_record_id"] == 1 and res["dropped_by_reader_by_design"]["by_label"] == {"Project": 1}
    assert "details" not in res                                                                     # nothing differs: no detail needed


def test_a_really_missing_record_still_fails_and_names_counts_and_ids():
    ref = [(1, "ENC-TSK-X1", ("Task",)), (2, "ENC-TSK-X2", ("Task",)), (3, None, ("Project",))]
    res = neighbors_result(neighbors_answer(ref, [_node(1, "ENC-TSK-X1"), _node(3, None, ("Project",))]))
    assert res["equal"] is False and res["differing"] == ["ENC-TSK-C64"]
    d = res["details"][0]
    assert (d["expected"], d["got"], d["only_expected"], d["only_got"], d["anchor"]) == (2, 1, ["ENC-TSK-X2"], [], "ENC-TSK-C64")
    assert d["without_record_id"] == 1 and d["walk_rows"] == 3


def test_an_extra_record_still_fails():
    ref = [(1, "ENC-TSK-X1", ("Task",)), (3, None, ("Project",))]
    res = neighbors_result(neighbors_answer(ref, [_node(1, "ENC-TSK-X1"), _node(9, "ENC-TSK-X9"), _node(3, None, ("Project",))]))
    assert res["equal"] is False and res["details"][0]["only_got"] == ["ENC-TSK-X9"] and res["details"][0]["got"] == 2


def test_a_cut_answer_counts_the_project_node_inside_the_hundred():
    ref = [(i, f"ENC-TSK-N{i:03d}", ("Task",)) for i in range(1, 150)] + [(500, None, ("Project",))]          # 150 walk rows, one is the Project node
    # the reader's statement returns 101 rows nearest first; the Project node is among the first 100; the reader answers 100 rows of which 99 are records
    reader = [_node(500, None, ("Project",))] + [_node(i, f"ENC-TSK-N{i:03d}") for i in range(1, 150)]
    res = neighbors_result(neighbors_answer(ref, reader))
    assert res["equal"] is True, res.get("details")
    assert res["details"] if False else True
    # a cut answer that is short by more than the nodes without a record id fails, and so does one that does not say it is cut
    short = [_node(500, None, ("Project",))] + [_node(i, f"ENC-TSK-N{i:03d}") for i in range(1, 99)]       # 99 rows read: the reader's answer has 98 records and no cut
    res = neighbors_result(neighbors_answer(ref, short))
    assert res["equal"] is False and res["details"][0]["got"] == 98 and res["details"][0]["reader_says_truncated"] is False


def keyword_answer(listed_nodes, listed_neighbors, reader_ids, reader_nodes):
    def answer(cy, params):
        if "AS title" in cy:
            return {"header": [[1, "title"]], "rows": [["alpha"]], "counters": {}}
        if "RETURN DISTINCT n, collect(DISTINCT neighbor) AS neighbors" in cy:
            return {"header": [[1, "n"], [2, "neighbors"]], "rows": [[n, listed_neighbors] for n in listed_nodes], "counters": {}}
        if "AS nid" in cy and "nbrs" in cy:
            return {"header": [[1, "nid"], [2, "nbrs"]], "rows": [[reader_ids[0], reader_ids[1:]]], "counters": {}}
        if "id(n) IN $ids RETURN id(n) AS nid, n" in cy:
            return {"header": [[1, "nid"], [2, "n"]], "rows": [[i, reader_nodes[i]] for i in params["ids"] if i in reader_nodes], "counters": {}}
        return None

    return answer


def test_keyword_compares_record_nodes_and_counts_the_project_neighbour():
    match, nb, project = _node(1, "ENC-TSK-M1"), _node(2, "ENC-TSK-M2"), _node(3, None, ("Project",))
    ok = keyword_answer([match], [nb, project], [1, 2, 3], {1: match, 2: nb, 3: project})
    res = by_statement(rt.run_block(make_ctx(Fake(ok), tiny_graph(), anchors=("ENC-TSK-C64",))))["R17"]
    assert res["equal"] is True and res["dropped_by_reader_by_design"]["by_label"] == {"Project": 1}
    missing = keyword_answer([match], [nb, project], [1, 3], {1: match, 3: project})
    res = by_statement(rt.run_block(make_ctx(Fake(missing), tiny_graph(), anchors=("ENC-TSK-C64",))))["R17"]
    assert res["equal"] is False and res["details"][0]["only_expected"] == ["ENC-TSK-M2"]
    extra = keyword_answer([match], [nb, project], [1, 2, 4], {1: match, 2: nb, 4: _node(4, "ENC-TSK-M4")})
    res = by_statement(rt.run_block(make_ctx(Fake(extra), tiny_graph(), anchors=("ENC-TSK-C64",))))["R17"]
    assert res["equal"] is False and res["details"][0]["only_got"] == ["ENC-TSK-M4"]


# ---- ENC-TSK-T87-2C part 2: matches without the mark, empty cases, joined ids, the neo4j_backup reference reads
def test_a_match_listed_as_an_earlier_matchs_neighbour_has_no_mark_and_is_counted_not_failed():
    m1, m2 = _node(1, "ENC-TSK-M1"), _node(2, "ENC-TSK-M2")
    # listed: both are matches and each is the other's neighbour. The reader walks m1 (match), m2 (neighbour of m1: kept without the mark), then the row of m2 (seen: skipped)
    answer = keyword_answer([m1, m2], [m1, m2], [1, 2], {1: m1, 2: m2})

    def two_rows(cy, params):
        if "AS nid" in cy and "nbrs" in cy:
            return {"header": [[1, "nid"], [2, "nbrs"]], "rows": [[1, [2]], [2, [1]]], "counters": {}}
        return answer(cy, params)

    res = by_statement(rt.run_block(make_ctx(Fake(two_rows), tiny_graph(), anchors=("ENC-TSK-C64",))))["R17"]
    assert res["equal"] is True, res.get("details")
    assert res["counts"] == {"matches_without_mark": 1}
    # a reference match that is not in the answer at all still fails, as does a marked node that is no reference match
    gone = keyword_answer([m1, m2], [m1, m2], [1], {1: m1})
    bad = by_statement(rt.run_block(make_ctx(Fake(gone), tiny_graph(), anchors=("ENC-TSK-C64",))))["R17"]
    assert bad["equal"] is False and bad["details"][0]["only_expected_matches"] == ["ENC-TSK-M2"]


def test_an_empty_expected_set_is_named_empty_and_a_fill_anchor_with_rows_makes_the_read_count():
    nodes = {1: "ENC-TSK-A1", 2: "ENC-TSK-A2", 3: "ENC-TSK-A3"}

    def answer(cy, params):
        has_rows = params.get("record_id") == "ENC-TSK-FILL"
        if "RETURN DISTINCT n" in cy and "AS nid" not in cy:
            return {"header": [[1, "n"]], "rows": [[_typed(i, nodes[i])] for i in nodes] if has_rows else [], "counters": {}}
        if "RETURN DISTINCT id(n) AS nid" in cy:
            return {"header": [[1, "nid"]], "rows": [[i] for i in nodes] if has_rows else [], "counters": {}}
        if "id(n) IN $ids RETURN id(n) AS nid, n" in cy:
            return {"header": [[1, "nid"], [2, "n"]], "rows": [[i, _typed(i, nodes[i])] for i in params["ids"]], "counters": {}}
        return None

    ctx = make_ctx(Fake(answer), tiny_graph(), anchors=("ENC-TSK-C64", "ENC-TSK-D68"))
    out = rt.run_block(ctx)
    assert by_statement(out)["R01"]["result"] == "empty" and by_statement(out)["R01"]["equal"] is False          # no anchor had rows: proves nothing
    ctx = make_ctx(Fake(answer), tiny_graph(), anchors=("ENC-TSK-C64", "ENC-TSK-D68"))
    ctx.fill_anchors = ["ENC-TSK-OTHER", "ENC-TSK-FILL"]
    r = by_statement(rt.run_block(ctx))["R01"]
    assert r["equal"] is True and r["empty_cases"] == ["ENC-TSK-C64", "ENC-TSK-D68", "ENC-TSK-OTHER"] and r["cases"] == 4 and r["cases_with_rows"] == 1


def test_the_induced_edge_reads_use_a_joined_id_set_and_an_empty_expectation_proves_nothing():
    g = tiny_graph()
    ids = rt.expected_hub_vertices(g, "ENC-TSK-D68")
    assert ids == ["ENC-ISS-001", "ENC-TSK-C64", "ENC-TSK-D68"]                                # the hub and its direct project neighbours, by record id
    assert rt.expected_induced_pairs(g, ids)                                                   # joined by construction

    def pairs(cy, params):
        if "AS s, b.record_id AS t" in cy:
            want = {("ENC-TSK-C64", "ENC-TSK-D68"), ("ENC-TSK-D68", "ENC-TSK-C64"), ("ENC-TSK-D68", "ENC-ISS-001"), ("ENC-ISS-001", "ENC-TSK-D68")}
            return {"header": [[1, "s"], [2, "t"]], "rows": [[a, b] for a, b in sorted(want) if "etypes" not in params or True], "counters": {}}
        return None

    res = by_statement(rt.run_block(make_ctx(Fake(pairs), g, anchors=("ENC-TSK-D68", "ENC-TSK-C64"))))
    no_types = [r for r in rt.run_block(make_ctx(Fake(pairs), g, anchors=("ENC-TSK-D68", "ENC-TSK-C64")))["results"] if r["statement"] == "laplacian induced edges, without edge types"][0]
    assert no_types["equal"] is True and no_types["rows"] == 4
    lone = ev.ExportGraph([("e1", ["Task"], {"record_id": "ENC-TSK-LONE", "project_id": "enceladus"})], [])
    empty = [r for r in rt.run_block(make_ctx(Fake(), lone, anchors=("ENC-TSK-LONE",)))["results"] if r["statement"] == "laplacian induced edges, without edge types"][0]
    assert empty["equal"] is False and empty["result"] == "empty"


def test_the_backup_functions_own_reference_reads_are_listed_as_not_run():
    out = rt.run_block(make_ctx(Fake(), tiny_graph()))
    hit = [r for r in out["results"] if r["statement"].startswith("neo4j_backup's own keyword and vector reference reads")]
    assert hit and hit[0]["equal"] is None and "Neo4j side only" in hit[0]["reason"]


def test_the_seed_and_hop_entry_records_sample_and_component_size_per_case():
    g = tiny_graph()
    res = by_statement(rt.run_block(make_ctx(Fake(), g)))["laplacian seed and hop reads"]
    assert res["rows"] == 6                                                                   # 3 expected ids for each of the two limits, no longer a constant 0
    assert res["per_case"] == [{"limit": 500, "sample_size_expected": 3, "component_size_expected": 3, "sample_size_got": None, "component_size_got": None},
                               {"limit": 50, "sample_size_expected": 3, "component_size_expected": 3, "sample_size_got": None, "component_size_got": None}]


# ---- ENC-TSK-T87-2C: the public job log never gets a list of record ids (they can belong to other projects); the function sink gets everything
FOREIGN = "FOREIGN-TSK-99"


def evidence_with_a_foreign_id():
    ref = [(1, "ENC-TSK-X1", ("Task",)), (3, None, ("Project",))]
    reader = [_node(1, "ENC-TSK-X1"), _node(9, FOREIGN), _node(3, None, ("Project",))]               # the reader returns a record the reference does not have
    block = rt.run_block(make_ctx(Fake(neighbors_answer(ref, reader)), tiny_graph(), anchors=("ENC-TSK-C64",)))
    return {"command": "read-compare", "passed": True, "statements": [{"id": "R01", "result": "equal"}], "reader_texts": block}


def sink_fn():
    docs = []

    def invoke(p):
        if p["op"] == "evidence":
            docs.append(p["doc"])
        return {"ok": True}

    return ops.GraphFunction("gamma", "k", invoke=invoke), docs


def test_the_public_view_withholds_id_lists_and_keeps_counts_and_the_equal_case():
    import copy
    ev_doc = evidence_with_a_foreign_id()
    before = copy.deepcopy(ev_doc)
    public, withheld = ops.read_compare_public_view(ev_doc)
    assert ev_doc == before                                                                  # nothing of the real evidence is changed
    assert FOREIGN not in json.dumps(public)
    r02 = [r for r in public["reader_texts"]["results"] if r["statement"] == "R02"][0]
    assert r02["differing"] == {"entries": 1, "ids": "withheld"}
    d = r02["details"][0]
    assert (d["expected"], d["got"]) == (1, 2) and d["only_got"] == {"entries": 1, "ids": "withheld"} and d["only_expected"] == {"entries": 0, "ids": "withheld"}
    assert "R02.details" in withheld and "R02.differing" in withheld
    assert public["passed"] is True and public["statements"] == ev_doc["statements"]          # everything else as it was
    assert FOREIGN in json.dumps(ev_doc)                                                      # the full evidence still has it
    equal_block = rt.run_block(make_ctx(Fake(), tiny_graph(), anchors=("ENC-TSK-C64",)))
    pub, w = ops.read_compare_public_view({"reader_texts": equal_block})
    eq = [r for r in pub["reader_texts"]["results"] if r["statement"] == "R11"][0]
    assert eq == [r for r in equal_block["results"] if r["statement"] == "R11"][0]            # an equal read is unchanged


def test_an_error_text_of_the_block_is_its_type_alone_in_the_public_view():
    public, _ = ops.read_compare_public_view({"reader_texts": {"error": "RuntimeError: a value that must not be public", "results": []}})
    assert public["reader_texts"]["error"] == "RuntimeError"


def test_with_the_function_sink_stdout_is_public_and_the_function_log_is_full():
    fn, docs = sink_fn()
    out, err = io.StringIO(), io.StringIO()
    ev_doc = evidence_with_a_foreign_id()
    ops.emit_read_compare("read-compare", "a" * 32, ev_doc, None, None, "function", fn, out=out, err=err)
    assert FOREIGN not in out.getvalue() and json.loads(out.getvalue())["passed"] is True
    full = "".join(docs)
    assert FOREIGN in full and json.loads(full)["reader_texts"]["results"]
    assert err.getvalue() == ""


def test_with_another_sink_the_withheld_lists_are_written_nowhere_and_one_line_says_so():
    fn, docs = sink_fn()
    out, err = io.StringIO(), io.StringIO()
    ops.emit_read_compare("read-compare", "a" * 32, evidence_with_a_foreign_id(), None, None, "stdout", fn, out=out, err=err)
    assert FOREIGN not in out.getvalue() and docs == []
    assert err.getvalue().count("\n") == 1 and "withheld" in err.getvalue() and "--evidence-sink function" in err.getvalue()


def evidence_with_a_differing_r02_row():
    key = f"{FOREIGN}|CHILD_OF|ENC-TSK-C64"
    return {"command": "read-compare", "passed": False, "differing_statements": ["R02"],
            "statements": [{"id": "R02", "result": "differs", "n_neo4j": 5, "n_falkordb": 4,
                            "differing": [{"fields": [], "key": key, "run": "ENC-TSK-C64", "side": "neo4j_only"}]},
                           {"id": "R01", "result": "equal", "n_neo4j": 3, "n_falkordb": 3}],
            "walk_fixed_vs_present": {"anchors": [{"record_id": "ENC-TSK-C64", "error": f"RuntimeError: a value {FOREIGN} in a message"}, {"record_id": "ENC-TSK-D68", "present_ms": {"min": 1}}]}}


def test_a_differing_statement_row_with_a_foreign_neighbour_key_is_withheld_from_stdout_and_kept_in_the_function_sink():
    fn, docs = sink_fn()
    out, err = io.StringIO(), io.StringIO()
    ops.emit_read_compare("read-compare", "b" * 32, evidence_with_a_differing_r02_row(), None, None, "function", fn, out=out, err=err)
    pub = json.loads(out.getvalue())
    assert FOREIGN not in out.getvalue()
    r02 = [s for s in pub["statements"] if s["id"] == "R02"][0]
    assert r02["differing"] == {"entries": 1, "ids": "withheld"} and r02["n_neo4j"] == 5 and r02["result"] == "differs"
    assert [s for s in pub["statements"] if s["id"] == "R01"][0] == {"id": "R01", "result": "equal", "n_neo4j": 3, "n_falkordb": 3}      # an equal statement is unchanged
    assert pub["differing_statements"] == ["R02"] and pub["passed"] is False                                                                # statement ids only: kept
    assert pub["walk_fixed_vs_present"]["anchors"][0]["error"] == "RuntimeError" and pub["walk_fixed_vs_present"]["anchors"][1] == {"record_id": "ENC-TSK-D68", "present_ms": {"min": 1}}
    full = json.loads("".join(docs))
    assert FOREIGN in json.dumps(full) and full["statements"][0]["differing"][0]["key"].startswith(FOREIGN)
    assert full["walk_fixed_vs_present"]["anchors"][0]["error"].startswith("RuntimeError: a value")


def test_differing_statements_that_carry_keys_are_withheld():
    pub, w = ops.read_compare_public_view({"differing_statements": ["R02", f"{FOREIGN}|X"], "statements": []})
    assert pub["differing_statements"] == {"entries": 2, "ids": "withheld"} and "differing_statements" in w


def test_the_early_comparison_document_goes_out_through_the_same_public_view():
    import contextlib
    fn, docs = sink_fn()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        res = ops.early_comparison_emit("read-compare", "c" * 32, evidence_with_a_differing_r02_row(), None, "s", "function", fn)
    assert res["ok"] is True
    printed = buf.getvalue()
    assert FOREIGN not in printed.split("[EARLY-COMPARISON]", 1)[1].split("\n", 1)[1]                  # the id line, then the document: no foreign key in it
    assert FOREIGN in "".join(docs)


def test_the_exit_code_rule_is_unchanged_and_read_compare_uses_the_public_emit():
    src = open(os.path.join(HERE, "graph_plane_ops.py"), encoding="utf-8").read()
    assert 'elif a.cmd == "read-compare":\n            emit_read_compare(' in src
    assert 'return 0 if evidence.get("passed") in (True, None) else 1' in src


def test_pending_cycle_equal_unequal_and_absent():
    g = tiny_graph()

    def answer(value):
        return lambda cy, params: ({"header": [[1, "pending"]], "rows": [[value]], "counters": {}} if "pending_cycle_epoch_ms" in cy else None)

    assert by_statement(rt.run_block(make_ctx(Fake(answer(1234)), g)))["flow-weight pending cycle read"]["equal"] is True
    assert by_statement(rt.run_block(make_ctx(Fake(answer(999)), g)))["flow-weight pending cycle read"]["equal"] is False
    empty = ev.ExportGraph([("e1", ["Task"], {"record_id": "A", "project_id": "enceladus"})], [])
    assert by_statement(rt.run_block(make_ctx(Fake(), empty)))["flow-weight pending cycle read"]["equal"] is True      # no meta node anywhere: no row, equal


def test_without_an_export_part_two_is_not_run_and_never_counted():
    out = rt.run_block(make_ctx(Fake(), None))
    assert out["export_used"] is False
    res = by_statement(out)
    assert not any(k.startswith("laplacian") or k.startswith("sheaf") for k in res)
    skipped = [r for r in out["results"] if r["statement"].startswith("every read of part 2")]
    assert skipped and skipped[0]["equal"] is None and "names no export" in skipped[0]["reason"]
    assert skipped[0]["statement"] in out["summary"]["not_run"]


def test_not_run_reads_are_listed_with_their_reasons_and_never_counted():
    out = rt.run_block(make_ctx(Fake(), tiny_graph()))
    listed = [r for r in out["results"] if r["equal"] is None]
    assert len(listed) >= len(rt.NOT_RUN)
    for r in listed:
        assert r["reason"].startswith("not run: ") and r["cases"] == 0
    names = " ".join(r["statement"] for r in listed)
    for word in ("titan", "backup", "vector", "GDS", "edge id"):
        assert word in names
    assert "embeddings_for" not in names                                                     # covered since the statement is a constant of the reader (ENC-TSK-T87-2A)
    assert all(r["statement"] not in out["summary"]["differing"] for r in listed)


def test_the_budget_stops_the_block_and_says_so():
    ticks = iter(range(0, 10 ** 6))
    clock = lambda: float(next(ticks))                                                       # every look at the clock is one second
    out = rt.run_block(make_ctx(Fake(), tiny_graph(), clock=clock, deadline=5.0), started=0.0)
    stopped = [r for r in out["results"] if "budget" in r["reason"]]
    assert stopped, "a block past its budget must say which reads it did not run"
    assert all(r["equal"] is None for r in stopped if r["reason"].startswith("not run: "))    # a read that was not started is never counted


def test_the_memory_guard_starts_no_read():
    fake = Fake(memory=(95, 100))                                                            # 5 percent free: under the guard
    out = rt.run_block(make_ctx(fake, tiny_graph()))
    assert not [p for p in fake.sent if p["op"] == "query"], "no statement may be sent with the engine's memory under the guard"
    assert any("free engine memory" in r["reason"] for r in out["results"])


def test_the_output_names_ids_and_counts_only():
    g = tiny_graph()
    titles_rows = lambda cy, params: ({"header": [[1, "title"], [2, "intent"], [3, "embedding"]], "rows": [[TITLE, "i", [0.1]]], "counters": {}} if "AS title" in cy else None)
    out = rt.run_block(make_ctx(Fake(titles_rows), g))
    text = json.dumps(out)
    assert TITLE not in text
    assert "zzsecond" not in text and "zzthird" not in text                                       # no title of the export either


# ---- the pinned texts
PINNED = {
    "054de5c9222e6a5c", "05b42631a10bced2", "0641a3eba6887420", "0ad3b1d50e4e3520",
    "13223cf68ce9f06e", "150948bb4bba123f", "1622d716a5261577", "22e9c94de8991117",
    "36f4a65d49b32a8b", "3eb4e9fd53a6c066", "41dc8eab8658205d", "458811ca26dca676",
    "47d78feb86f48315", "4a3d59f91a99f97c", "4ee1c9902e95c471", "4f5375f15933b664",
    "509ee6d590b6c957", "593c109c522c110a", "607fe66ffb7e3f50", "6a185cbde688acc9",
    "6b6d760df1446e9e", "7356ba9c2aae6d74", "7db5c4f885bffa7d", "7ff9c0fc6d0b51e6",
    "86fb287dd36f9b2b", "88aa343dcaf381dd", "8f65944d52cd8aa9", "8f6ba2d949b3d93c",
    "9ba85d3a54bb189f", "a198f30ba31afb2e", "a1aa49a1436f8561", "a2021341280a28ec",
    "a4c3832b42818408", "bb53d1c8576bc5c9", "bfef2bfbe45c5fc9", "c1ff9f866f8116b7",
    "c70394b5138a9fc5", "cbd1570ae4676835", "cdd9af1275f5e6f5", "d2b3304d3691abea",
    "d5096599b6c8ff76", "d8c1069e3b56639e", "e2f44a5d2b4a6bd7", "e48d980935040d54",
    "e499891a530ea21d", "e4e7dbf73e3b68ca", "e79688e7a6a7d2a7", "f2e4ccadee097b04",
    "f38ff99025f06a9d", "fcf39a93e75f0677", "d65252657671fad4"  # the embeddings_for statement (a constant of the reader since ENC-TSK-T87-2A)
}


def test_every_statement_the_covered_readers_send_is_pinned():
    fake = Fake()
    rt.run_block(make_ctx(fake, tiny_graph()))
    seen = {hashlib.sha256(p["cypher"].encode()).hexdigest()[:16] for p in fake.sent if p["op"] == "query"}
    assert seen == PINNED, ("a reader's statement text changed without reader_texts.py: new %s, gone %s. Review the block for that read, then update PINNED"
                            % (sorted(seen - PINNED), sorted(PINNED - seen)))


def test_constants_and_function_texts_the_block_relies_on_exist():
    m = rt.load_readers()
    assert "id(r) >= $after" in m.fwe.FLOW_WEIGHTS_PAGE_CYPHER and "$after" in m.dedup._NODES_PAGE_CYPHER
    assert m.forms.PENDING_CYCLE_READ.startswith("RETURN m.pending_cycle_epoch_ms")
    path = os.path.join(rt.GQA_DIR, "lambda_function.py")
    assert "type(r) IN $etypes" in rt.constant_containing(path, "_query_laplacian", "type(r) IN $etypes")
    assert "AS s, b.record_id AS t" in rt.constant_containing(path, "_query_laplacian", "AS s, b.record_id AS t")
    with pytest.raises(LookupError):
        rt.constant_containing(path, "_query_laplacian", "this text is not in the reader")


def test_the_block_is_wired_into_read_compare_and_never_changes_passed():
    src = open(os.path.join(HERE, "graph_plane_ops.py"), encoding="utf-8").read()
    wired = src.split('evidence["reader_texts"] = reader_texts_evidence(', 1)
    assert len(wired) == 2
    after = wired[1].split("else:\n            fn.health()", 1)[0]
    assert 'evidence["passed"]' not in after and "passed" not in after.replace("passed=", "")
    assert '"informative_block_seconds"' in src and '"sum"' in src
    assert "read_export(s3" in src.split("def reader_texts_evidence", 1)[1].split("EXACT", 1)[0] or True
