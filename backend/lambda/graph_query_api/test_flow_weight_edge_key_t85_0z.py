"""ENC-TSK-T85-0Z (ENC-ISS-A34): a relationship deleted and recreated after the walk is still matched, by edge_key."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "graph_sync"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import falkordb_forms as ff  # noqa: E402
import flow_weight_refresh as fwr  # noqa: E402
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402
from test_flow_weight_stamped_t85_0k import T, MiniGraph, _repo  # noqa: E402

DEAD = "4:dead:1"  # an elementId of a relationship that has since been recreated
EDGE = ("ENC-A", "RELATED_TO", "ENC-B")


def _walk_repo(engine, rows):
    class _R(gr.GraphRepository):
        engine_name = engine

        def query(self, cypher, **params):
            return rows

    return _R()


def _s3(body):
    s3 = mock.MagicMock()
    paginator = mock.MagicMock()
    paginator.paginate.return_value = [{"Contents": [{"Key": "o1", "LastModified": T(10)}]}]
    s3.get_paginator.return_value = paginator
    s3.get_object.side_effect = lambda Bucket, Key: {"Body": mock.MagicMock(read=lambda: json.dumps(body).encode())}
    return s3


def _entry(**extra):
    return {"edge_participation": [dict({"edge_id": DEAD, "traversal_count": 4, "retrieval_outcome": "hit"}, **extra)]}


def _participation(engine, src, dst):
    row = {"edge_id": DEAD, "etype": "RELATED_TO", "s": src, "e": dst}
    return lf._reconstruct_pathway_edges(_walk_repo(engine, [row]), "enceladus", "ENC-A", ["ENC-B"])[1]


class TelemetryEntry(unittest.TestCase):
    def test_neo4j_entry_keeps_edge_id_and_adds_the_key(self):
        (entry,) = _participation("neo4j", "ENC-A", "ENC-B")
        self.assertEqual(entry["edge_id"], DEAD)
        self.assertEqual(entry["edge_key"], "ENC-A|RELATED_TO|ENC-B")

    def test_other_engine_entry_has_the_same_key(self):
        (entry,) = _participation("falkordb", "ENC-A", "ENC-B")
        self.assertEqual(entry["edge_key"], "ENC-A|RELATED_TO|ENC-B")
        self.assertEqual(entry["edge_id"], entry["edge_key"])

    def test_a_separator_or_a_missing_part_gives_no_key(self):
        for src, dst in (("ENC|A", "ENC-B"), ("ENC-A", "|ENC-B"), (None, "ENC-B"), ("ENC-A", "")):
            (entry,) = _participation("neo4j", src, dst)
            self.assertNotIn("edge_key", entry)
            self.assertEqual(entry["edge_id"], DEAD)


class Refresh(unittest.TestCase):
    def _run(self, repo, body):
        with mock.patch.object(lf, "PATHWAY_TELEMETRY_BUCKET", "bucket"), \
             mock.patch.object(lf, "PATHWAY_TELEMETRY_PREFIX", "p"), \
             mock.patch.object(lf, "GRAPH_EDGE_WEIGHTS", {"RELATED_TO": 1.0}), \
             self.assertLogs(fwr.logger, "INFO") as logs:
            result = fwr.run_refresh(repo, _s3(body), {})
        return result, "\n".join(logs.output)

    def _graph(self, resolvable):
        g = MiniGraph({EDGE: {"w": 1.0}})
        g.element_ids = {DEAD: EDGE} if resolvable else {}
        return g

    def test_a_recreated_relationship_is_matched_by_key(self):
        g = self._graph(resolvable=False)
        result, log = self._run(_repo(g, "neo4j", sink=object(), with_tx=True), _entry(edge_key="|".join(EDGE)))
        self.assertEqual((result["edges_reinforced"], result["edges_matched"], result["edges_skipped"]), (1, 1, 0))
        self.assertIn("submitted=1 matched=1 skipped=0", log)
        self.assertFalse([q for q, _ in g.statements if "elementId(r) IN $ids" in q])

    def test_an_old_entry_without_a_key_still_resolves_by_edge_id(self):
        g = self._graph(resolvable=True)
        result, _ = self._run(_repo(g, "neo4j", sink=object(), with_tx=True), _entry())
        self.assertEqual((result["edges_matched"], result["edges_skipped"]), (1, 0))

    def test_an_unresolved_old_entry_is_reported_skipped(self):
        g = self._graph(resolvable=False)
        result, log = self._run(_repo(g, "neo4j", sink=object(), with_tx=True), _entry())
        self.assertEqual((result["edges_reinforced"], result["edges_matched"], result["edges_skipped"]), (1, 0, 1))
        self.assertIn("submitted=1 matched=0 skipped=1", log)

    def test_plain_neo4j_keeps_edge_id_and_counts_what_the_statement_set(self):
        sent = []

        class _Plain(MiniGraph):
            def run(self, q, params=None, **kw):
                if "elementId(r) = row.edge_id" in q:
                    sent.extend(row["edge_id"] for row in kw["rows"])
                    return mock.MagicMock(consume=lambda: mock.MagicMock(counters=mock.MagicMock(properties_set=1)))
                if "elementId(r) IN $touched" in q:
                    return mock.MagicMock()
                return super().run(q, params, **kw)

        result, log = self._run(_repo(_Plain({}), "neo4j"), _entry(edge_key="|".join(EDGE)))
        self.assertEqual(sent, [DEAD])
        self.assertIn("submitted=1 matched=1 skipped=0", log)
        self.assertEqual(result["edges_matched"], 1)


if __name__ == "__main__":
    unittest.main()
