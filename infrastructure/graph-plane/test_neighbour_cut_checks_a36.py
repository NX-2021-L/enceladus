"""ENC-ISS-A36: the statement run's two checks of the reader's neighbour and vector_search statements, against a fake function that holds the fixture."""
import math
import unittest
from unittest import mock

import graph_plane_ops as ops


class _Fn:
    """Holds the six NbT nodes the check seeds and answers the two statements with the semantics of the cut-first statements; `filter_first`
    makes it answer as the old statements did (filter the candidates, then cut)."""

    def __init__(self, filter_first=False, reject=None, ready_at_read=1):
        self.nodes, self.filter_first, self.reject, self.calls = {}, filter_first, reject, []
        self.ready_at_read, self.index_reads = ready_at_read, 0       # the index reads OPERATIONAL from this read of CALL db.indexes() on (None: never)

    def query(self, cypher, params=None, **kw):
        params = dict(params or {})
        self.calls.append((cypher, params))
        if self.reject and self.reject in cypher:
            raise RuntimeError("engine refused the statement")
        if "DETACH DELETE" in cypher:
            self.nodes = {}
            return []
        if cypher.startswith("CREATE (:NbT"):
            self.nodes[params["rid"]] = (params["pid"], params.get("sup"), params["v"])
            return []
        if cypher.startswith("CREATE VECTOR INDEX"):
            return []
        if cypher == "CALL db.indexes()":
            self.index_reads += 1
            ready = self.ready_at_read is not None and self.index_reads >= self.ready_at_read
            return [{"label": ["NbT"], "properties": ["embedding"], "types": {"embedding": ["VECTOR"]},
                     "status": "OPERATIONAL" if ready else "[Indexing] 0/6"}]
        if "RETURN n.record_id AS a, h.b AS b" in cypher:
            q = self.nodes[params["rid"]][2]
            allr = self._near(q, 40)
            near = allr if self.filter_first else allr[: params["k"]]
            keep = [(r, sc) for r, sc in near if self.nodes[r][0] == params["pid"] and self.nodes[r][1] is None and r != params["rid"] and sc >= params["thr"]]
            return [{"a": params["rid"], "b": r, "score": sc} for r, sc in keep[: params["k"]]]
        if "ORDER BY score ASC LIMIT $k" in cypher:
            allr = self._near(params["vec"], params["fetch"])
            near = allr[: params["k"]]
            keep = [(r, sc) for r, sc in near if self.nodes[r][0] == params["pid"] and self.nodes[r][1] is None]
            return [{"rid": r, "dist": 2.0 * (1.0 - sc), "labels": ["NbT"]} for r, sc in keep]
        raise AssertionError(cypher)

    def _near(self, q, n):
        out = [(r, (1.0 + sum(a * b for a, b in zip(q, v[2]))) / 2.0) for r, v in self.nodes.items()]
        return sorted(out, key=lambda t: -t[1])[:n]


class _Clock:
    """A clock that moves only when the check sleeps."""

    def __init__(self, slept):
        self.slept = slept

    def __call__(self):
        return float(sum(self.slept))


class NeighbourCutChecks(unittest.TestCase):
    def test_cut_first_statements_pass_and_the_fixture_puts_other_project_and_superseded_nodes_inside_the_k(self):
        fn = _Fn()
        a, b = ops.neighbour_cut_checks(fn)
        self.assertEqual((a["name"], b["name"]), ("neighbours_cut_at_k_before_the_filters", "vector_search_cut_at_k_before_the_filters"))
        self.assertTrue(a["ok"] and a["required"], a)
        self.assertTrue(b["ok"] and b["required"], b)
        self.assertEqual(a["rows"][0]["b"], ["A", "B"])
        self.assertEqual(b["rows"][0]["rid"], ["N", "A", "B"])

    def test_a_filter_first_statement_is_caught(self):
        a, b = ops.neighbour_cut_checks(_Fn(filter_first=True))
        self.assertFalse(a["ok"])                                       # it would also return C
        self.assertIn("C", a["rows"][0]["b"])

    def test_the_check_waits_for_the_index_to_read_operational_and_passes_when_it_is_ready_at_the_second_read(self):
        fn, slept = _Fn(ready_at_read=2), []
        a, b = ops.neighbour_cut_checks(fn, wait_s=30.0, sleep=slept.append, clock=_Clock(slept))
        self.assertTrue(a["ok"] and b["ok"], (a, b))
        self.assertEqual(slept[0], ops.INDEX_WAIT_STEP_S)               # it slept once, after the first read said "[Indexing]"
        self.assertGreaterEqual(fn.index_reads, 2)
        # no search ran before the second read: the first statement of the check came after an OPERATIONAL read
        first_search = next(i for i, c in enumerate(fn.calls) if "queryNodes" in c[0] or "RETURN n.record_id AS a" in c[0])
        reads_before = [c for c in fn.calls[:first_search] if c[0] == "CALL db.indexes()"]
        self.assertEqual(len(reads_before), 2)

    def test_an_index_that_never_becomes_operational_fails_with_its_own_reason_not_an_empty_list(self):
        slept = []
        a, b = ops.neighbour_cut_checks(_Fn(ready_at_read=None), wait_s=9.0, sleep=slept.append, clock=_Clock(slept))
        for c in (a, b):
            self.assertFalse(c["ok"])
            self.assertTrue(c["required"])
            self.assertIn("index not operational after", c["error"])
            self.assertIn("[Indexing]", c["error"])
            self.assertNotIn("rows", c)

    def test_the_neighbour_text_comes_from_the_readers_statement_and_a_lost_border_stops_the_check(self):
        graph_repo = ops._seam_modules()[0]
        a, _ = ops.neighbour_cut_checks(_Fn())
        self.assertEqual(a["cypher"], ops.reader_neighbors_statement(ops.NB_LABEL))
        self.assertNotIn("$after", a["cypher"])
        with mock.patch.object(graph_repo, "NEIGHBORS_PAGE_QUERY", "MATCH (n:{label} {{project_id: $pid}}) WHERE n.{prop} IS NOT NULL RETURN n"):
            a, _ = ops.neighbour_cut_checks(_Fn())
        self.assertFalse(a["ok"])
        self.assertIn("page border", a["error"])

    def test_the_checks_run_the_readers_own_statements(self):
        graph_repo = ops._seam_modules()[0]
        fn = _Fn()
        ops.neighbour_cut_checks(fn)
        sent = [c[0] for c in fn.calls]
        self.assertIn(graph_repo.NEIGHBORS_PAGE_QUERY.format(label="NbT", prop="embedding").replace(
            "n.record_id > $after AND n.record_id <= $last", "n.record_id = $rid"), sent)
        self.assertIn(graph_repo.vector_search_statement("NbT", "embedding", True, True, "record_id")[0], sent)

    def test_an_engine_that_refuses_a_statement_fails_the_required_check_with_the_reason(self):
        a, b = ops.neighbour_cut_checks(_Fn(reject="UNWIND near AS h"))
        self.assertFalse(a["ok"])
        self.assertIn("refused", a["error"])
        self.assertTrue(b["ok"])

    def test_the_fixture_angles_make_the_expected_order(self):
        order = [r for r, _, _, ang in ops.NB_ANGLES]
        self.assertEqual(order, ["N", "A", "X", "B", "S", "C"])
        self.assertEqual([round(math.cos(a), 6) for _, _, _, a in ops.NB_ANGLES], sorted((round(math.cos(a), 6) for _, _, _, a in ops.NB_ANGLES), reverse=True))

    def test_they_are_part_of_the_statement_run(self):
        self.assertIn("checks.extend(neighbour_cut_checks(fn))", open(ops.__file__).read())


if __name__ == "__main__":
    unittest.main()
