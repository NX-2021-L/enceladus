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

    def test_punctuated_pieces_are_or_terms_not_phrases(self):
        idx = ks.KeywordIndex({
            "P": _row(title="we use shadcn/ui here"),
            "Q": _row(title="ui and shadcn apart"),
        })
        self.assertEqual(ks.KeywordIndex.analyse_query("shadcn/ui"), ["shadcn", "ui"])
        self.assertEqual({r for r, _ in idx.search("shadcn/ui", "p")}, {"P", "Q"})

    def test_query_analysis_matches_reference_rules(self):
        self.assertEqual(ks.KeywordIndex.analyse_query("Graph graph  GRAPH a x b2-r2 enc-pln-093"),
                         ["graph", "b2", "r2", "enc", "pln", "093"])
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


# --- parity with the reference scorer (DOC-E67814D93229, bm25f_ref.py, verbatim logic) -------
import collections as _c
import random as _r
import re as _re

_RX = _re.compile(r"[A-Za-z0-9_]+(?:['.][A-Za-z0-9_]+)*")
_REF = {"field_boost": {"title": 3.0, "intent": 2.0, "description": 1.0}, "k1": 1.2, "b": 0.75}


def _i2l(i):
    bits = i & 7
    shift = (i >> 3) - 1
    return ((bits | 8) << shift) if shift >= 0 else bits


def _l2i(i):
    nb = i.bit_length()
    if nb < 4:
        return i
    shift = nb - 4
    return ((i >> shift) & 7) | ((shift + 1) << 3)


def _ref_byte4(n):
    return n if n < 24 else 24 + _i2l(_l2i(n - 24))


class _RefIndex:
    def __init__(self, docs):
        self.inv = {f: _c.defaultdict(list) for f in _REF["field_boost"]}
        self.ln = {f: {} for f in self.inv}
        dc = dict.fromkeys(self.inv, 0)
        tt = dict.fromkeys(self.inv, 0)
        self.proj = {}
        for d in docs:
            self.proj[d["record_id"]] = d["project_id"]
            for f in self.inv:
                ts = _RX.findall((d.get(f) or "").lower())
                if not ts:
                    continue
                dc[f] += 1
                tt[f] += len(ts)
                self.ln[f][d["record_id"]] = _ref_byte4(len(ts))
                for t, c in _c.Counter(ts).items():
                    self.inv[f][t].append((d["record_id"], c))
        self.dc = dc
        self.avg = {f: tt[f] / max(1, dc[f]) for f in self.inv}

    def search(self, query, project_id, limit=25):
        k1, b = _REF["k1"], _REF["b"]
        toks = list(dict.fromkeys(t for t in query.lower().split() if len(t) >= 2))
        terms = list(dict.fromkeys(x for t in toks for x in _RX.findall(t)))
        s = _c.defaultdict(float)
        for f, boost in _REF["field_boost"].items():
            for t in terms:
                pl = self.inv[f].get(t)
                if not pl:
                    continue
                idf = math.log(1 + (self.dc[f] - len(pl) + 0.5) / (len(pl) + 0.5))
                for d, c in pl:
                    s[d] += boost * idf * c / (c + k1 * (1 - b + b * self.ln[f][d] / self.avg[f]))
        out = [(d, v) for d, v in s.items() if self.proj[d] == project_id]
        out.sort(key=lambda x: (-x[1], x[0]))
        return out[:limit]


class ReferenceParity(unittest.TestCase):
    def test_same_ranking_and_scores_as_reference_on_a_fixture(self):
        rnd = _r.Random(7)
        vocab = [f"w{i}" for i in range(120)] + ["shadcn/ui", "b2-r2", "enc-pln-093", "don't", "v1.2"]

        def text(n):
            return " ".join(rnd.choice(vocab) for _ in range(n))

        rows = {}
        for i in range(400):
            rows[f"R{i:04d}"] = {"record_id": f"R{i:04d}", "label": "Task",
                                 "project_id": "p" if i % 7 else "q",
                                 "title": text(rnd.randint(1, 12)),
                                 "intent": text(rnd.randint(5, 40)) if i % 3 == 0 else None,
                                 "description": text(rnd.randint(20, 120)) if i % 2 == 0 else ""}
        ref = _RefIndex(rows.values())
        mine = ks.KeywordIndex({rid: {**r, "labels": [r["label"]]} for rid, r in rows.items()})
        for _ in range(60):
            q = text(rnd.randint(2, 14))
            a, b = ref.search(q, "p"), mine.search(q, "p")
            self.assertEqual([r for r, _ in a], [r for r, _ in b], q)
            for (_, x), (_, y) in zip(a, b):
                self.assertAlmostEqual(x, y, places=9)
