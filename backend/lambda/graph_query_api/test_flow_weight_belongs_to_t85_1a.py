"""ENC-TSK-T85-1A (ENC-ISS-A34): a BELONGS_TO edge ends at a Project (project_id, no record_id) and is still reinforced."""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "graph_sync"))
sys.path.insert(0, str(HERE))

import falkordb_forms as ff  # noqa: E402
import test_flow_weight_edge_key_t85_0z as keyed  # noqa: E402
from test_flow_weight_stamped_t85_0k import MiniGraph, _repo  # noqa: E402

EDGE = ("ENC-TSK-001", "BELONGS_TO", "enceladus")


class Forms(unittest.TestCase):
    def test_labels_match_graph_sync(self):
        tree = ast.parse((HERE.parent / "graph_sync" / "lambda_function.py").read_text())
        theirs = next(ast.literal_eval(n.value) for n in tree.body
                      if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "ID_PREFIX_TO_LABEL")
        self.assertEqual(ff.LABEL_BY_ID_CODE, theirs)
        for rid, label in (("ENC-TSK-001", "Task"), ("DOC-ABC", "Document"), ("comp-x", "Component"), ("junk", "")):
            self.assertEqual(ff.record_label(rid), label)

    def test_both_ends_are_labelled_lookups(self):
        q = ff.belongs_to_stamped_cypher("Task")
        self.assertIn("(a:Task {record_id: row.src})-[r:BELONGS_TO]->(b:Project {project_id: row.dst})", q)

    def test_element_id_resolution_reads_a_project_end(self):
        self.assertIn("coalesce(b.record_id, b.project_id) AS dst", ff.ELEMENT_ID_TO_TRIPLE_CYPHER)


class Refresh(keyed.Refresh):
    """Runs the refresh against the in-memory graph; inherits the helpers only."""

    def _belongs(self, resolvable):
        g = MiniGraph({EDGE: {"w": 1.0}})
        g.element_ids = {keyed.DEAD: EDGE} if resolvable else {}
        return g

    def test_belongs_to_is_matched_by_key_once(self):
        g = self._belongs(False)
        repo = _repo(g, "neo4j", sink=object(), with_tx=True)
        result, _ = self._run(repo, keyed._entry(edge_key="|".join(EDGE)))
        self.assertEqual((result["edges_reinforced"], result["edges_matched"], result["edges_skipped"]), (1, 1, 0))
        weight = g.edges[EDGE]["w"]
        statement = ff.belongs_to_stamped_cypher("Task")
        sent = next(p for q, p in g.statements if q == statement)
        self.assertEqual(g.run(statement, sent).counters.properties_set, 0)  # the stamp blocks a second application
        self.assertEqual(g.edges[EDGE]["w"], weight)

    def test_belongs_to_is_matched_by_live_element_id(self):
        g = self._belongs(True)
        result, _ = self._run(_repo(g, "neo4j", sink=object(), with_tx=True), keyed._entry())
        self.assertEqual((result["edges_reinforced"], result["edges_matched"], result["edges_skipped"]), (1, 1, 0))

    def test_a_source_without_a_label_is_reported_skipped(self):
        g = self._belongs(False)
        result, _ = self._run(_repo(g, "falkordb"), keyed._entry(edge_key="junk|BELONGS_TO|enceladus"))
        self.assertEqual((result["edges_matched"], result["edges_skipped"]), (0, 1))


for _name in [n for n in dir(keyed.Refresh) if n.startswith("test_")]:
    setattr(Refresh, _name, None)  # the inherited cases run in their own file

if __name__ == "__main__":
    unittest.main()
