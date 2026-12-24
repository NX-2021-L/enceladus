"""ENC-TSK-T85-0L / ENC-TSK-T85-0I: the FalkorDB forms of the neighbours query and of the flow-weight watermark.

With the engine at neo4j the pre-seam statements are sent byte for byte; any other engine takes the named-path form. The
semantics both forms must give are pinned by a plain enumeration (falkordb_forms.reference_neighbors); the live proof that
FalkorDB returns exactly that is the statement-run check on gamma, which runs this same statement text.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import falkordb_forms as ff  # noqa: E402
import flow_weight_refresh as fwr  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Node(dict):
    def __init__(self, **props):
        super().__init__(**props)
        self.labels = ["Task"]


class _Session:
    def __init__(self, rows, log):
        self.rows, self.log = rows, log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher, **params):
        self.log.append((cypher, params))

        class R(list):
            def consume(self_inner):
                return None

        return R(self.rows)


class _Repo:
    def __init__(self, engine, rows=()):
        self.engine_name = engine
        self.rows = list(rows)
        self.log = []

    def session(self):
        return _Session(self.rows, self.log)


def _run(engine, params, rows=()):
    repo = _Repo(engine, rows)
    with mock.patch.object(lf._graph_repo, "as_repository", return_value=repo):
        out = lf._query_neighbors(object(), "enceladus", params)
    return out, repo


# the pre-seam statement, spelled out here independently of the code (the no-op snapshot test pins the same text)
PRE_SEAM_WILDCARD = (
    "MATCH (start)-[r*1..2]-(neighbor) WHERE start.record_id = $record_id AND start.project_id = $project_id "
    "WITH start, neighbor, collect([rel IN r | {type: type(rel), start: startNode(rel).record_id, "
    "end: endNode(rel).record_id}])[..8] AS path_lists, min(size(r)) AS dist ORDER BY dist ASC "
    "RETURN neighbor, start, path_lists LIMIT $limit")
PRE_SEAM_TYPED_OUT_WEIGHT = (
    "MATCH (start)-[r:RELATES_TO|PARENT_OF*1..2]->(neighbor) WHERE start.record_id = $record_id AND "
    "start.project_id = $project_id AND ALL(rel IN r WHERE COALESCE(rel.weight, 1.0) >= 0.5) "
    "WITH start, neighbor, collect([rel IN r | {type: type(rel), start: startNode(rel).record_id, "
    "end: endNode(rel).record_id}])[..8] AS path_lists, min(size(r)) AS dist ORDER BY dist ASC "
    "RETURN neighbor, start, path_lists LIMIT $limit")

# the plane script's fixture graph: A-B-C is the short way to C, A-D-C and A-P-C are also two hops
EDGES = [("RELATES_TO", "A", "B"), ("RELATES_TO", "B", "C"), ("RELATES_TO", "A", "D"), ("PARENT_OF", "D", "C"),
         ("BELONGS_TO", "A", "P"), ("BELONGS_TO", "C", "P")]


class Neo4jIsByteForByte(unittest.TestCase):
    def test_wildcard_statement(self):
        out, repo = _run("neo4j", {"record_id": "R", "depth": 2})
        self.assertEqual(repo.log[0][0], PRE_SEAM_WILDCARD)
        self.assertEqual(out["query_cypher"], PRE_SEAM_WILDCARD)

    def test_typed_directed_weighted_statement(self):
        _, repo = _run("neo4j", {"record_id": "R", "depth": 2, "edge_types": "relates_to,parent_of",
                                 "direction": "outgoing", "min_weight": "0.5"})
        self.assertEqual(repo.log[0][0], PRE_SEAM_TYPED_OUT_WEIGHT)

    def test_the_falkordb_module_is_not_even_consulted(self):
        with mock.patch.object(ff, "neighbors_cypher", side_effect=AssertionError("must not be called")):
            _run("neo4j", {"record_id": "R", "depth": 2})


class FalkorFormShape(unittest.TestCase):
    def test_uses_a_named_path_and_none_of_what_falkordb_rejected(self):
        _, repo = _run("falkordb", {"record_id": "R", "depth": 2})
        c = repo.log[0][0]
        self.assertIn("MATCH p = (start)-[*1..2]-(neighbor)", c)
        self.assertIn("relationships(p)", c)
        self.assertIn("min(length(p)) AS dist", c)
        self.assertNotIn("size(r)", c)
        self.assertNotIn("rel IN r |", c)

    def test_same_order_rule_cap_and_parameters_as_neo4j(self):
        tail = "ORDER BY dist ASC RETURN neighbor, start, path_lists LIMIT $limit"
        for params in ({"record_id": "R", "depth": 2}, {"record_id": "R", "depth": 3, "direction": "incoming"},
                       {"record_id": "R", "edge_types": ["mentions"], "min_weight": 0.25}):
            _, neo = _run("neo4j", params)
            _, fal = _run("falkordb", params)
            self.assertTrue(neo.log[0][0].endswith(tail))
            self.assertTrue(fal.log[0][0].endswith(tail))
            self.assertIn("collect([rel IN ", fal.log[0][0])
            self.assertIn(")[..8] AS path_lists", fal.log[0][0])  # up to 8 path variants per neighbour, as before
            self.assertEqual(neo.log[0][1], fal.log[0][1])  # same parameters: record_id, project_id, limit

    def test_direction_types_depth_and_weight_carry_over(self):
        cases = {
            "outgoing": ("-", "->"), "incoming": ("<-", "-"), "both": ("-", "-"), "nonsense": ("-", "-"),
        }
        for direction, (left, right) in cases.items():
            _, fal = _run("falkordb", {"record_id": "R", "depth": 2, "direction": direction,
                                       "edge_types": "relates_to,parent_of", "min_weight": "0.5"})
            c = fal.log[0][0]
            self.assertIn(f"(start){left}[:RELATES_TO|PARENT_OF*1..2]{right}(neighbor)", c, direction)
            self.assertIn("ALL(rel IN relationships(p) WHERE COALESCE(rel.weight, 1.0) >= 0.5)", c)

    def test_invalid_edge_types_are_refused_before_any_engine_is_asked(self):
        for engine in ("neo4j", "falkordb"):
            out, repo = _run(engine, {"record_id": "R", "edge_types": "NOT_A_TYPE"})
            self.assertIn("Invalid edge_types", out["error"])
            self.assertEqual(repo.log, [])

    def test_the_rows_are_handled_identically(self):
        node = _Node(record_id="N1", title="t")
        rows = [{"neighbor": node, "start": _Node(record_id="R", title="s"),
                 "path_lists": [[{"type": "RELATES_TO", "start": "R", "end": "N1"}]]}]
        neo, _ = _run("neo4j", {"record_id": "R"}, rows)
        fal, _ = _run("falkordb", {"record_id": "R"}, rows)
        for k in ("nodes", "edges", "paths", "summary"):
            self.assertEqual(neo[k], fal[k])
        self.assertNotEqual(neo["query_cypher"], fal["query_cypher"])


class ReferenceSemantics(unittest.TestCase):
    """What both forms must return, by enumeration, hand-checked on the fixture graph."""

    def test_both_directions_depth_two(self):
        r = ff.reference_neighbors(EDGES, "A", 2)
        self.assertEqual({k: v["dist"] for k, v in r.items()}, {"B": 1, "D": 1, "P": 1, "C": 2})
        self.assertEqual(r["C"]["paths"], {
            (("RELATES_TO", "A", "B"), ("RELATES_TO", "B", "C")),
            (("RELATES_TO", "A", "D"), ("PARENT_OF", "D", "C")),
            (("BELONGS_TO", "A", "P"), ("BELONGS_TO", "C", "P"))})
        self.assertEqual(r["B"]["paths"], {(("RELATES_TO", "A", "B"),)})

    def test_outgoing_and_typed(self):
        r = ff.reference_neighbors(EDGES, "A", 2, "outgoing", ["RELATES_TO", "PARENT_OF"])
        self.assertEqual(set(r), {"B", "D", "C"})  # P needs BELONGS_TO; C only through A->B->C (D->C is PARENT_OF out of D)
        self.assertEqual(r["C"]["paths"], {(("RELATES_TO", "A", "B"), ("RELATES_TO", "B", "C")),
                                           (("RELATES_TO", "A", "D"), ("PARENT_OF", "D", "C"))})

    def test_incoming_and_depth_one(self):
        self.assertEqual(set(ff.reference_neighbors(EDGES, "C", 1, "incoming")), {"B", "D"})
        self.assertEqual(set(ff.reference_neighbors(EDGES, "C", 1, "outgoing")), {"P"})

    def test_a_relationship_is_never_used_twice(self):
        r = ff.reference_neighbors([("RELATES_TO", "A", "B")], "A", 3)
        self.assertEqual(r, {"B": {"dist": 1, "paths": {(("RELATES_TO", "A", "B"),)}}})

    def test_the_nearest_neighbours_come_first_is_a_property_of_the_dist_order(self):
        r = ff.reference_neighbors(EDGES, "A", 2)
        order = sorted(r, key=lambda k: r[k]["dist"])
        self.assertEqual({r[k]["dist"] for k in order[:3]}, {1})


class Watermark(unittest.TestCase):
    PRE_SEAM = ("MERGE (m:GdsProjectionMeta {name: $name}) SET m.last_watermark_epoch_ms = $epoch_ms, "
                "m.last_refresh = datetime()")

    def _set(self, engine):
        repo = _Repo(engine)
        with mock.patch.object(fwr._graph_repo, "as_repository", return_value=repo):
            fwr._set_watermark(object(), 1234)
        return repo.log

    def test_neo4j_statement_is_the_pre_seam_one(self):
        log = self._set("neo4j")
        self.assertEqual(log[0][0], self.PRE_SEAM)
        self.assertEqual(log[0][1]["epoch_ms"], 1234)

    def test_other_engines_use_no_datetime_and_carry_the_epoch(self):
        log = self._set("falkordb")
        self.assertNotIn("datetime", log[0][0])
        self.assertIn("m.last_watermark_epoch_ms = $epoch_ms", log[0][0])
        self.assertEqual(log[0][1]["epoch_ms"], 1234)


if __name__ == "__main__":
    unittest.main()
