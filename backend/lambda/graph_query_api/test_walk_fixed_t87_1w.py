"""ENC-TSK-T87-1W: GRAPH_WALK_FIXED (off by default) replaces the one variable-length walk of the cypher-fallback graph signal by one fixed-length
aggregation per hop. With the setting off, or on Neo4j, the statement is the same text as before (pinned here to the text captured before the change);
with it on, the hops are added, sorted and cut as the reference semantics (every trail, no relationship twice) says.

The fake engine below does not run Cypher: it answers each statement from the reference semantics of the walk, keyed by the statement's text. It
proves the glue (hops added, decay, limit, ties, exclusion of the anchor and of other projects, the hub bound); that the ENGINE gives the same numbers
for the new text is what the plane's walk check reads on gamma."""
import math
import os
import random
import sys
import unittest
from collections import defaultdict
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import falkordb_forms as ff  # noqa: E402
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402
from test_walk_hopwise_t87_1v import _random_graph, reference_trail_walk  # noqa: E402

TYPES = dict(ff.WALK_EDGE_WEIGHTS)
# The statement the function sent for max_hops 3 before ENC-TSK-T87-1W (captured from the code before the change).
GOLDEN_PRESENT_3 = (
    "MATCH path = (anchor)-[:IMPLEMENTS|ADDRESSES|INVESTIGATES|INVESTIGATED_BY|RELATED_TO|LEARNED_FROM|HANDS_OFF|CHILD_OF|PLAN_CONTAINS|TRACKS_WAVE_OF|HAS_WAVE_DOC|BELONGS_TO*1..3]-(neighbor) "
    "WHERE anchor.record_id = $rid AND anchor.project_id = $project_id AND neighbor.project_id = $project_id AND neighbor.record_id <> $rid "
    "WITH neighbor, path,   reduce(s = 0.0, rel IN relationships(path) |     s + (CASE type(rel) WHEN 'IMPLEMENTS' THEN 1.0 WHEN 'ADDRESSES' THEN 0.9 "
    "WHEN 'INVESTIGATES' THEN 0.85 WHEN 'INVESTIGATED_BY' THEN 0.85 WHEN 'RELATED_TO' THEN 0.75 WHEN 'LEARNED_FROM' THEN 0.7 WHEN 'HANDS_OFF' THEN 0.65 "
    "WHEN 'CHILD_OF' THEN 0.6 WHEN 'PLAN_CONTAINS' THEN 0.55 WHEN 'TRACKS_WAVE_OF' THEN 0.5 WHEN 'HAS_WAVE_DOC' THEN 0.5 WHEN 'BELONGS_TO' THEN 0.3 ELSE 0.4 END) "
    "* coalesce(rel.flow_weight, 1.0))   * (0.85 ^ length(path)) AS path_score WITH neighbor.record_id AS rid, sum(path_score) AS score "
    "RETURN rid, score ORDER BY score DESC LIMIT $limit")


class _Repo:
    """What the walk needs of a repository: query_one (the degree), query (statements), engine_name. ``graph`` = (nodes, edges) of the reference."""

    def __init__(self, engine_name, nodes, edges, degree=3):
        self.engine_name, self.nodes, self.edges, self.degree = engine_name, nodes, edges, degree
        self.sent = []

    def query_one(self, cypher, **kw):
        self.sent.append((cypher, kw))
        return {"degree": self.degree}

    def query(self, cypher, **kw):
        self.sent.append((cypher, kw))
        rid, pid = kw["rid"], kw["project_id"]
        for n in (1, 2, 3):
            if cypher == ff.walk_fixed_cypher(n):
                ref = reference_trail_walk(self.nodes, self.edges, rid, pid, n, TYPES, ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY)
                exact = defaultdict(float)
                if n > 1:
                    lower = reference_trail_walk(self.nodes, self.edges, rid, pid, n - 1, TYPES, ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY)
                else:
                    lower = {}
                for k, v in ref.items():
                    exact[k] = v - lower.get(k, 0.0)                    # the trails of exactly n relationships
                return [{"rid": k, "score": v} for k, v in exact.items()]
        raise AssertionError("an unexpected statement: " + cypher[:80])


def _walk(repo, top_n=25, fixed=True):
    env = {"GRAPH_WALK_FIXED": "on"} if fixed else {}
    with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(lf._graph_repo, "as_repository", lambda d: repo):
        if not fixed:
            os.environ.pop("GRAPH_WALK_FIXED", None)
        return lf._hybrid_graph_ranks_cypher_fallback(object(), "p", "ANCHOR", top_n, {})


class StatementTextTests(unittest.TestCase):
    def test_the_present_statement_text_is_the_text_of_before_the_change(self):
        self.assertEqual(ff.walk_present_cypher(3), GOLDEN_PRESENT_3)
        self.assertEqual(ff.walk_present_cypher(2), GOLDEN_PRESENT_3.replace("*1..3]", "*1..2]"))

    def test_the_function_sends_exactly_that_text_with_the_setting_off_and_on_neo4j(self):
        nodes = {0: ("ANCHOR", "p")}
        for engine, env_on in (("falkordb", False), ("neo4j", True)):
            repo = _Repo(engine, nodes, [])
            with mock.patch.dict(os.environ, {"GRAPH_WALK_FIXED": "on"} if env_on else {}, clear=False), \
                    mock.patch.object(lf._graph_repo, "as_repository", lambda d: repo):
                if not env_on:
                    os.environ.pop("GRAPH_WALK_FIXED", None)
                lf._hybrid_graph_ranks_cypher_fallback(object(), "p", "ANCHOR", 25, {})
            sent = [c for c, _kw in repo.sent]
            self.assertEqual(sent[1], GOLDEN_PRESENT_3, engine)
            self.assertEqual(len(sent), 2, sent)                      # the degree statement and the walk, as before

    def test_the_constants_of_the_forms_equal_the_functions_own(self):
        self.assertEqual(ff.WALK_EDGE_WEIGHTS, lf.GRAPH_EDGE_WEIGHTS)
        self.assertEqual((ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY, ff.WALK_FLOW_PROPERTY), (lf.GRAPH_FALLBACK_DEFAULT_WEIGHT, lf.PPR_DAMPING_FACTOR, lf._GDS_FLOW_WEIGHT_PROPERTY))
        self.assertEqual((ff.WALK_MAX_HOPS, ff.WALK_HUB_HOPS, ff.WALK_HUB_DEGREE), (lf.FALLBACK_MAX_HOPS, lf.FALLBACK_HUB_HOPS, lf.HUB_DEGREE_THRESHOLD))

    def test_the_fixed_statements_say_that_no_relationship_is_used_twice(self):
        # the text is pinned: the rule is written in the statement, not left to the engine (its documentation does not promise it for fixed patterns)
        where1 = "WHERE anchor.record_id = $rid AND anchor.project_id = $project_id AND neighbor.project_id = $project_id AND neighbor.record_id <> $rid RETURN"
        where2 = ("WHERE anchor.record_id = $rid AND anchor.project_id = $project_id AND neighbor.project_id = $project_id AND neighbor.record_id <> $rid "
                  "AND id(e1) <> id(e2) RETURN")
        where3 = ("WHERE anchor.record_id = $rid AND anchor.project_id = $project_id AND neighbor.project_id = $project_id AND neighbor.record_id <> $rid "
                  "AND id(e1) <> id(e2) AND id(e1) <> id(e3) AND id(e2) <> id(e3) RETURN")
        for n, where in ((1, where1), (2, where2), (3, where3)):
            self.assertIn(where, ff.walk_fixed_cypher(n), n)
        self.assertNotIn("id(e", ff.walk_fixed_cypher(1))
        self.assertEqual(ff.walk_fixed_cypher(3).count("id(e"), 6)          # three pairs, each id twice

    def test_the_fixed_statements_have_one_pattern_per_hop_and_no_path_objects(self):
        for n in (1, 2, 3):
            text = ff.walk_fixed_cypher(n)
            self.assertEqual(text.count("-[e"), n)
            for banned in ("*1..", "relationships(path)", "reduce(", "path ="):
                self.assertNotIn(banned, text)
            self.assertIn("neighbor.record_id <> $rid", text)
        with self.assertRaises(ValueError):
            ff.walk_fixed_cypher(4)


class FixedWalkGlueTests(unittest.TestCase):
    def test_same_candidates_scores_and_order_as_the_reference_on_random_graphs(self):
        for seed in range(150):
            rng = random.Random(seed)
            nodes, edges = _random_graph(rng, rng.randint(4, 14), rng.randint(3, 40), hub=rng.random() < 0.3)
            repo = _Repo("falkordb", nodes, edges, degree=rng.choice([2, 5, 151]))
            got = _walk(repo, top_n=rng.choice([3, 25]))
            hops = ff.WALK_HUB_HOPS if repo.degree > ff.WALK_HUB_DEGREE else ff.WALK_MAX_HOPS
            ref = reference_trail_walk(nodes, edges, "ANCHOR", "p", hops, TYPES, ff.WALK_DEFAULT_WEIGHT, ff.WALK_DECAY)
            expect = sorted(ref.items(), key=lambda kv: (-kv[1], kv[0]))[:len(got)]
            self.assertEqual([g["record_id"] for g in got], [e[0] for e in expect], seed)
            for g, e in zip(got, expect):
                self.assertTrue(math.isclose(g["score"], e[1], rel_tol=1e-9, abs_tol=1e-12), (seed, g, e))
            self.assertEqual([g["rank"] for g in got], list(range(1, len(got) + 1)))
            sent = [c for c, _kw in repo.sent][1:]
            self.assertEqual(sent, [ff.walk_fixed_cypher(n) for n in range(1, hops + 1)], seed)      # one statement per hop, hub bound honoured

    def test_a_refusal_of_the_engine_stays_a_busy_error_and_any_other_error_an_empty_signal(self):
        class Boom(_Repo):
            def __init__(self, exc):
                super().__init__("falkordb", {0: ("ANCHOR", "p")}, [])
                self.exc = exc

            def query(self, cypher, **kw):
                raise self.exc

        with self.assertRaises(gr.GraphEngineBusy):
            _walk(Boom(gr.GraphEngineBusy("queue full")))
        self.assertEqual(_walk(Boom(RuntimeError("x"))), [])


if __name__ == "__main__":
    unittest.main()
