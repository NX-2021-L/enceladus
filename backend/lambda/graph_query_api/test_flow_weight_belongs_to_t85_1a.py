"""ENC-TSK-T85-1A (ENC-ISS-A34): a BELONGS_TO edge ends at a Project (project_id, no record_id) and is still reinforced."""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "graph_sync"))
sys.path.insert(0, str(HERE))

import falkordb_forms as ff  # noqa: E402
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402
import test_flow_weight_edge_key_t85_0z as keyed  # noqa: E402
from test_flow_weight_stamped_t85_0k import MiniGraph, _repo  # noqa: E402

EDGE = ("ENC-TSK-001", "BELONGS_TO", "enceladus")


class Forms(unittest.TestCase):
    def test_only_the_project_end_is_labelled(self):
        self.assertIn("(a {record_id: row.src})-[r:BELONGS_TO]->(p:Project {project_id: row.dst})", ff.BELONGS_TO_STAMPED_CYPHER)

    def test_element_id_resolution_reads_a_project_at_either_end(self):
        for part in ("coalesce(a.record_id, a.project_id) AS src", "coalesce(b.record_id, b.project_id) AS dst"):
            self.assertIn(part, ff.ELEMENT_ID_TO_TRIPLE_CYPHER)


ROW = {"edge_id": keyed.DEAD, "etype": "BELONGS_TO", "s": "ENC-TSK-001", "e": None}


class _Walk(gr.GraphRepository):
    """A walk that returns one BELONGS_TO row, then the read by elementId (which can fail or be slow)."""

    def __init__(self, engine, sink=False, fail=False, delay=0.0):
        self.engine_name, self.fail, self.delay, self.texts = engine, fail, delay, []
        if sink:
            self._sink = object()

    def query(self, cypher, **params):
        self.texts.append(cypher)
        if cypher == ff.ELEMENT_ID_TO_TRIPLE_CYPHER:
            time.sleep(self.delay)
            if self.fail:
                raise RuntimeError("injected")
            return [{"id": keyed.DEAD, "src": "ENC-TSK-001", "rtype": "BELONGS_TO", "dst": "enceladus"}]
        if self.engine_name == "neo4j":
            return [ROW]
        return [dict(ROW, sk="ENC-TSK-001", ek="enceladus")]


def _walk(repo):
    return lf._reconstruct_pathway_edges(repo, "enceladus", "ENC-A", ["ENC-TSK-001"])


class Telemetry(unittest.TestCase):
    def test_dual_write_reads_the_project_key_and_leaves_the_response_alone(self):
        edges, (entry,), nodes = _walk(_Walk("neo4j", sink=True))
        self.assertEqual(entry["edge_key"], "ENC-TSK-001|BELONGS_TO|enceladus")
        self.assertEqual(entry["edge_id"], keyed.DEAD)
        self.assertEqual(edges, [{"edge_id": keyed.DEAD, "type": "BELONGS_TO", "start": "ENC-TSK-001", "end": None}])
        self.assertEqual(nodes, ["ENC-A", "ENC-TSK-001"])

    def test_plain_neo4j_runs_the_walk_only(self):
        repo = _Walk("neo4j")
        _, (entry,), _ = _walk(repo)
        self.assertEqual(len(repo.texts), 1)
        self.assertNotIn("edge_key", entry)

    def test_a_failed_or_slow_key_read_keeps_the_walked_edges(self):
        for repo in (_Walk("neo4j", sink=True, fail=True), _Walk("neo4j", sink=True, delay=0.5)):
            with mock.patch.object(lf, "_PATHWAY_EDGE_DEADLINE_S", 0.2):
                edges, (entry,), _ = _walk(repo)
            self.assertEqual(len(edges), 1)
            self.assertNotIn("edge_key", entry)

    def test_other_engine_edge_id_and_key_name_the_project(self):
        edges, (entry,), _ = _walk(_Walk("falkordb"))
        key = "ENC-TSK-001|BELONGS_TO|enceladus"
        self.assertEqual((entry["edge_id"], entry["edge_key"], edges[0]["end"]), (key, key, None))


class Refresh(keyed.Refresh):
    """Runs the refresh against the in-memory graph; inherits the helpers only."""

    def _belongs(self, resolvable):
        g = MiniGraph({EDGE: {"w": 1.0}})
        g.element_ids = {keyed.DEAD: EDGE} if resolvable else {}
        return g

    def test_belongs_to_is_matched_by_key_once(self):
        g = self._belongs(False)
        result, log = self._run(_repo(g, "neo4j", sink=object(), with_tx=True), keyed._entry(edge_key="|".join(EDGE)))
        self.assertEqual((result["edges_reinforced"], result["edges_matched"], result["edges_skipped"]), (1, 1, 0))
        self.assertIn("belongs_to_rows=1 belongs_to_ms=", log)
        weight = g.edges[EDGE]["w"]
        sent = next(p for q, p in g.statements if q == ff.belongs_to_stamped_cypher("Task"))
        self.assertEqual(g.run(ff.belongs_to_stamped_cypher("Task"), sent).counters.properties_set, 0)  # the stamp blocks a second one
        self.assertEqual(g.edges[EDGE]["w"], weight)

    def test_belongs_to_is_matched_by_live_element_id(self):
        g = self._belongs(True)
        result, _ = self._run(_repo(g, "neo4j", sink=object(), with_tx=True), keyed._entry())
        self.assertEqual((result["edges_reinforced"], result["edges_matched"], result["edges_skipped"]), (1, 1, 0))

    def test_a_project_id_equal_to_a_record_id_goes_to_one_statement(self):
        other = ("ENC-TSK-001", "RELATED_TO", "enceladus")  # a record whose id equals the project id
        g = MiniGraph({EDGE: {"w": 1.0}, other: {"w": 1.0}})
        self._run(_repo(g, "falkordb"), keyed._entry(edge_key="|".join(EDGE)))
        self.assertFalse([p for q, p in g.statements if q == ff.reinforcement_stamped_cypher("Task") and p["rows"]])
        (sent,) = [p for q, p in g.statements if q == ff.belongs_to_stamped_cypher("Task")]
        self.assertEqual([r["rtype"] for r in sent["rows"]], ["BELONGS_TO"])


for _name in [n for n in dir(keyed.Refresh) if n.startswith("test_")]:
    setattr(Refresh, _name, None)  # the inherited cases run in their own file

if __name__ == "__main__":
    unittest.main()
