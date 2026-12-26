"""ENC-TSK-T87-1V, item 1: the weighted walk of the cypher-fallback graph signal (_hybrid_graph_ranks_cypher_fallback) sums, over every TRAIL of
1..max_hops relationships (undirected, no relationship used twice in one path, nodes may repeat) from the anchor to a neighbour with the
project's id and a record id other than the anchor's, ``(sum of type weight x flow weight over the path) x decay ^ length``, grouped by the
neighbour's record id.

This file is the proof that the same numbers come out of a hop-by-hop aggregation (sums per node after each hop, one correction for the
only trail rule that a node-level sum cannot see). ``reference_trail_walk`` is the semantics of the present statement, enumerating every
path; ``hopwise_walk`` aggregates by (node, last relationship) per hop and corrects the one pattern (e, h, e) of three hops, where h is a
relationship parallel to e. A relationship that starts and ends at the same node is NOT reproduced by the aggregation: the walk reports
it (``SelfLoop``) so that a caller keeps the present statement for that anchor.

What this file does NOT prove: that FalkorDB runs a Cypher spelling of the aggregation with the same result; that needs the statement
run on the engine (gamma, by the plane's pipeline), because no session may run a statement on it."""
import math
import random
import unittest
from collections import defaultdict
from typing import Dict, List, Tuple

DECAY = 0.85


class SelfLoop(Exception):
    pass


# An edge: (id, type, a, b, flow_weight or None). A node: id -> (record_id, project_id).
def _weight_of(etype, flow, type_weights, default):
    return type_weights.get(etype, default) * (1.0 if flow is None else flow)


def _incident(edges):
    inc = defaultdict(list)
    for eid, etype, a, b, flow in edges:
        inc[a].append((eid, etype, b, flow))
        inc[b].append((eid, etype, a, flow))
    return inc


def reference_trail_walk(nodes, edges, rid, pid, max_hops, type_weights, default_weight=0.1, decay=DECAY):
    """The present statement's semantics, by enumerating every trail."""
    allowed = set(type_weights)
    inc = _incident([e for e in edges if e[1] in allowed])
    starts = [n for n, (r, p) in nodes.items() if r == rid and p == pid]
    sums: Dict[str, float] = defaultdict(float)

    def walk(node, used, total, length):
        if length >= 1:
            r, p = nodes[node]
            if p == pid and r != rid:
                sums[r] += total * decay ** length
        if length == max_hops:
            return
        for eid, etype, other, flow in inc[node]:
            if eid in used:
                continue
            walk(other, used | {eid}, total + _weight_of(etype, flow, type_weights, default_weight), length + 1)

    for s in starts:
        walk(s, frozenset(), 0.0, 0)
    return dict(sums)


def hopwise_walk(nodes, edges, rid, pid, max_hops, type_weights, default_weight=0.1, decay=DECAY):
    """Hop by hop: states (node, last relationship) with the number of trails reaching them and the sum of their weights."""
    allowed = set(type_weights)
    es = [e for e in edges if e[1] in allowed]
    if any(a == b for _eid, _t, a, b, _f in es):
        raise SelfLoop()
    inc = _incident(es)
    starts = [n for n, (r, p) in nodes.items() if r == rid and p == pid]
    states: Dict[Tuple[int, int], List[float]] = {}                       # (node, last edge) -> [count, sum of weights]
    for s in starts:
        for eid, etype, other, flow in inc[s]:
            st = states.setdefault((other, eid), [0.0, 0.0])
            st[0] += 1.0
            st[1] += _weight_of(etype, flow, type_weights, default_weight)
    sums: Dict[str, float] = defaultdict(float)

    def collect(states_, length):
        per_node: Dict[int, float] = defaultdict(float)
        for (node, _e), (_n, s) in states_.items():
            per_node[node] += s
        for node, s in per_node.items():
            r, p = nodes[node]
            if p == pid and r != rid:
                sums[r] += s * decay ** length

    collect(states, 1)
    for length in range(2, max_hops + 1):
        nxt: Dict[Tuple[int, int], List[float]] = {}
        for (node, last), (n, s) in states.items():
            for eid, etype, other, flow in inc[node]:
                if eid == last:                                           # a relationship is not used twice in a row
                    continue
                w = _weight_of(etype, flow, type_weights, default_weight)
                st = nxt.setdefault((other, eid), [0.0, 0.0])
                st[0] += n
                st[1] += s + w * n
        states = nxt
        collect(states, length)
    if max_hops >= 3:
        # the one repeat that is not two in a row: (e, h, e) with h parallel to e (same two nodes), counted by the aggregation, forbidden
        for s in starts:
            for eid, etype, other, flow in inc[s]:
                for hid, htype, hother, hflow in inc[other]:
                    if hid != eid and hother == s:
                        bad = (2 * _weight_of(etype, flow, type_weights, default_weight)
                               + _weight_of(htype, hflow, type_weights, default_weight))
                        r, p = nodes[other]
                        if p == pid and r != rid:
                            sums[r] -= bad * decay ** 3
    return {k: v for k, v in sums.items()}


TYPES = {"A": 1.0, "B": 0.6, "C": 0.3}


def _random_graph(rng, n_nodes, n_edges, hub=False, dup_anchor=False, loops=False):
    nodes = {i: (f"R{i:02d}", "p" if rng.random() < 0.85 else "q") for i in range(n_nodes)}
    nodes[0] = ("ANCHOR", "p")
    if dup_anchor and n_nodes > 3:
        nodes[3] = ("ANCHOR", "p")                                          # a record id on two nodes
    edges = []
    for k in range(n_edges):
        a = rng.randrange(n_nodes)
        b = rng.randrange(n_nodes) if hub is False else (0 if rng.random() < 0.2 else rng.randrange(n_nodes))
        if hub and rng.random() < 0.3:
            a = 1                                                            # node 1 is a hub
        if a == b and not loops:
            b = (b + 1) % n_nodes
        etype = rng.choice(["A", "A", "B", "C", "Z"])                        # Z is not in the type list
        flow = rng.choice([None, None, 1.0, 0.5, 2.0])
        edges.append((k, etype, a, b, flow))
        if rng.random() < 0.25:                                              # a parallel edge between the same two nodes
            edges.append((10_000 + k, rng.choice(["A", "B"]), a, b, rng.choice([None, 0.7])))
    return nodes, edges


def _close(a, b):
    return math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-12)


class HopwiseWalkEqualsTheStatementTests(unittest.TestCase):
    def _compare(self, rng, **kw):
        nodes, edges = _random_graph(rng, rng.randint(4, 14), rng.randint(3, 40), **{k: v for k, v in kw.items() if k in ("hub", "dup_anchor")})
        max_hops = rng.choice([1, 2, 3, 3, 3])
        ref = reference_trail_walk(nodes, edges, "ANCHOR", "p", max_hops, TYPES)
        got = hopwise_walk(nodes, edges, "ANCHOR", "p", max_hops, TYPES)
        got = {k: v for k, v in got.items() if not _close(v, 0.0) or k in ref}
        self.assertEqual(set(got), set(ref), (max_hops, edges))
        for k in ref:
            self.assertTrue(_close(got[k], ref[k]), (k, got[k], ref[k], max_hops))
        # the order (score descending, ties by the engine's own order: only the SET of tied records may differ, never a score)
        order_ref = sorted(ref.values(), reverse=True)
        order_got = sorted((got[k] for k in ref), reverse=True)
        self.assertTrue(all(_close(x, y) for x, y in zip(order_ref, order_got)))

    def test_random_graphs_with_parallel_edges_cycles_and_a_foreign_project(self):
        for seed in range(400):
            self._compare(random.Random(seed))

    def test_hubs(self):
        for seed in range(150):
            self._compare(random.Random(10_000 + seed), hub=True)

    def test_a_record_id_on_two_nodes(self):
        for seed in range(150):
            self._compare(random.Random(20_000 + seed), dup_anchor=True)

    def test_the_repeat_that_only_a_node_level_sum_misses_is_corrected(self):
        # a - b joined by two parallel edges e and h: the walk (e, h, e) ends at b, and e is used twice: it is not a trail
        nodes = {0: ("ANCHOR", "p"), 1: ("B", "p")}
        edges = [(1, "A", 0, 1, None), (2, "B", 0, 1, None)]
        ref = reference_trail_walk(nodes, edges, "ANCHOR", "p", 3, TYPES)
        self.assertTrue(_close(hopwise_walk(nodes, edges, "ANCHOR", "p", 3, TYPES)["B"], ref["B"]))
        # without the correction the node-level sum is wrong: 3 trails of length 1..3 become 4 walks of length 3
        self.assertEqual(len(ref), 1)

    def test_a_self_loop_is_reported_not_guessed(self):
        nodes = {0: ("ANCHOR", "p"), 1: ("B", "p")}
        with self.assertRaises(SelfLoop):
            hopwise_walk(nodes, [(1, "A", 0, 0, None), (2, "A", 0, 1, None)], "ANCHOR", "p", 3, TYPES)

    def test_the_degree_check_is_the_hop_one_row_count(self):
        # count(r) of the degree statement = one row per relationship incident to an anchor node = the first hop's states
        rng = random.Random(5)
        nodes, edges = _random_graph(rng, 10, 25)
        allowed = [e for e in edges if e[1] in TYPES]
        degree = sum(1 for e in allowed for end in (e[2], e[3]) if nodes[end] == ("ANCHOR", "p"))
        inc = _incident(allowed)
        self.assertEqual(degree, sum(len(inc[n]) for n, v in nodes.items() if v == ("ANCHOR", "p")))


if __name__ == "__main__":
    unittest.main()
