"""ENC-TSK-T83-0I: in-process BM25F keyword scorer (DOC-137DC2ABDA6F)."""
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "graph_sync"))
import graph_repo  # noqa: E402
import keyword_scorer as ks  # noqa: E402


def _row(project="p", labels=("Task",), title=None, intent=None, description=None, ua="2026-01-01"):
    return {"project_id": project, "labels": list(labels), "title": title, "intent": intent,
            "description": description, "updated_at": ua}


class Byte4(unittest.TestCase):
    def test_exact_below_24_and_lucene_values(self):
        for n in range(24):
            self.assertEqual(ks.quantised_length(n), n)
        self.assertEqual([ks.quantised_length(n) for n in (24, 40, 100, 1000)], [24, 40, 96, 984])


class Tokens(unittest.TestCase):
    def test_regex_keeps_dot_and_apostrophe_not_slash(self):
        self.assertEqual(ks.tokenize("Don't use shadcn/ui v1.2 now_"),
                         ["don't", "use", "shadcn", "ui", "v1.2", "now_"])


class Scoring(unittest.TestCase):
    def setUp(self):
        self.idx = ks.KeywordIndex({
            "A": _row(title="graph repository seam", intent="seam contract"),
            "B": _row(title="repository", description="graph graph graph seam notes"),
            "C": _row(title="unrelated thing"),
            "D": _row(project="other", title="graph repository seam"),
            "E": _row(labels=("Issue",), title="graph repository seam"),
        })

    def test_title_outweighs_description_and_project_filter(self):
        hits = self.idx.search("graph repository seam", "p")
        rids = [r for r, _ in hits]
        self.assertNotIn("D", rids)
        self.assertNotIn("C", rids)
        self.assertLess(rids.index("A"), rids.index("B"))

    def test_label_filter(self):
        self.assertEqual([r for r, _ in self.idx.search("graph", "p", label="Issue")], ["E"])

    def test_ties_break_by_record_id(self):
        hits = self.idx.search("graph repository seam", "p")
        a = [h for h in hits if h[0] in ("A", "E")]
        self.assertEqual(a[0][0], "A")  # equal score, A < E

    def test_per_field_idf_uses_docs_with_the_field(self):
        idx = ks.KeywordIndex({"X": _row(title="alpha"), "Y": _row(title="beta", intent="alpha")})
        # intent field has one doc; alpha df=1 of 1 -> idf = ln(1 + 0.5/1.5)
        got = idx._idf("intent", 1)
        self.assertAlmostEqual(got, math.log(1 + 0.5 / 1.5))
        self.assertEqual(idx._doc_count["intent"], 1)

    def test_score_formula_single_term(self):
        idx = ks.KeywordIndex({"X": _row(title="alpha"), "Y": _row(title="beta gamma")})
        (rid, sc), = idx.search("alpha", "p")
        idf = math.log(1 + (2 - 1 + 0.5) / (1 + 0.5))
        want = 3.0 * idf * 1 / (1 + ks.K1 * (1 - ks.B + ks.B * 1 / 1.5))
        self.assertEqual(rid, "X")
        self.assertAlmostEqual(sc, want)

    def test_phrase_requires_adjacency(self):
        idx = ks.KeywordIndex({
            "P": _row(title="we use shadcn/ui here"),
            "Q": _row(title="ui and shadcn apart"),
        })
        self.assertEqual([r for r, _ in idx.search("shadcn/ui", "p")], ["P"])

    def test_query_deduplicated_and_empty(self):
        self.assertEqual(ks.KeywordIndex.analyse_query("Graph graph  GRAPH"), [("graph",)])
        self.assertEqual(self.idx.search("   ", "p"), [])


class EngineBranch(unittest.TestCase):
    def test_non_neo4j_engine_uses_in_process_scorer(self):
        import lambda_function as lf

        class _Repo(graph_repo.GraphRepository):
            engine_name = "falkordb"
            supports_gds = False

            def __init__(self):
                self.calls = 0

            def query(self, q, parameters=None, **kw):
                self.calls += 1
                return [{"rid": "A", "project_id": "p", "labels": ["Task"], "title": "graph seam",
                         "intent": None, "description": None, "updated_at": "2026-01-01"}]

        lf._KW_STATE.update(index=None, checked_at=0.0)
        repo = _Repo()
        timings = {}
        out = lf._hybrid_keyword_ranks(repo, "p", "graph seam", 5, timings=timings)
        self.assertEqual([r["record_id"] for r in out], ["A"])
        self.assertEqual(out[0]["rank"], 1)
        self.assertIn("keyword_rows", timings)
        lf._hybrid_keyword_ranks(repo, "p", "graph", 5)
        self.assertEqual(repo.calls, 1)  # index built once, refresh throttled
        lf._KW_STATE.update(index=None, checked_at=0.0)


if __name__ == "__main__":
    unittest.main()
