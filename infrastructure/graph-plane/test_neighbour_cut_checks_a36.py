"""ENC-ISS-A36: the statement run's two checks of the reader's neighbour and vector_search statements, against a fake function that holds the fixture."""
import math
import unittest

import graph_plane_ops as ops


class _Fn:
    """Holds the six NbT nodes the check seeds and answers the two statements with the semantics of the cut-first statements; `filter_first`
    makes it answer as the old statements did (filter the candidates, then cut)."""

    def __init__(self, filter_first=False, reject=None):
        self.nodes, self.filter_first, self.reject, self.calls = {}, filter_first, reject, []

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
