import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ranking_baseline as rb  # noqa: E402


def _answer(ids, algo="cypher_fallback", graph=True):
    body = {"nodes": [{"record_id": i} for i in ids], "signal_availability": {"vector": True, "graph": graph, "keyword": True}}
    if algo is not None:
        body["graph_algorithm"] = algo
    return json.dumps({"result": body})


def _runner(table):
    def run(args):
        rid = args[args.index("--record-id") + 1]
        v = table[rid]
        return types.SimpleNamespace(returncode=0 if v is not None else 1, stdout=v or "")
    return run


class Tests(unittest.TestCase):
    def test_the_answer_is_read_for_ids_and_algorithm(self):
        p = rb.parse_answer(_answer(["a", "b"], "inproc_ppr"))
        self.assertEqual((p["ids"], p["algorithm"]), (["a", "b"], "inproc_ppr"))
        self.assertTrue(rb.parse_answer("not json")["parse_error"])

    def test_take_records_ids_algorithm_and_flags_the_wrong_signal(self):
        clock = iter(range(0, 1000, 1)).__next__
        out = rb.take("gamma", ["x", "y", "z"], 3, "cypher_fallback",
                      runner=_runner({"x": _answer(["a", "b", "c", "d"]), "y": _answer(["a"], "inproc_ppr"), "z": None}),
                      clock=lambda: float(clock()))
        rows = {r["anchor"]: r for r in out["anchors"]}
        self.assertEqual(rows["x"]["ids"], ["a", "b", "c"])  # cut to top_n
        self.assertTrue(rows["y"]["mode_mismatch"])           # inproc_ppr must not run during the comparison
        self.assertFalse(rows["z"]["ok"])
        self.assertEqual((out["summary"]["ok"], out["summary"]["mode_mismatch"]), (2, 1))

    def test_an_answer_that_names_no_algorithm_is_unknown_and_stays_out_of_the_numbers(self):
        run = {"x": _answer(list("abc"), None), "y": _answer(list("abc"))}
        base = rb.take("gamma", ["x", "y"], 3, "cypher_fallback", runner=_runner(run))
        rows = {r["anchor"]: r for r in base["anchors"]}
        self.assertTrue(rows["x"]["algorithm_unknown"] and rows["x"]["mode_mismatch"])
        self.assertFalse(rows["y"]["algorithm_unknown"] or rows["y"]["mode_mismatch"])
        self.assertEqual((base["summary"]["algorithm_unknown"], base["summary"]["mode_mismatch"]), (1, 1))
        cand = rb.take("gamma", ["x", "y"], 3, "cypher_fallback", runner=_runner(run))
        r = rb.compare(base, cand)
        self.assertEqual(r["compared"], 1)
        self.assertTrue(r["skipped"][0]["why"].startswith("algorithm unknown"))

    def test_the_share_of_answers_without_a_graph_signal_is_reported_on_its_own_and_a_worse_candidate_is_flagged(self):
        base = rb.take("gamma", ["x", "y", "z", "w"], 3, "cypher_fallback", runner=_runner(
            {"x": _answer(list("abc")), "y": _answer(list("abc"), graph=False), "z": _answer(list("abc")), "w": _answer(list("abc"))}))
        self.assertEqual((base["summary"]["no_graph_signal"], base["summary"]["no_graph_signal_share"]), (1, 0.25))
        cand = rb.take("gamma", ["x", "y", "z", "w"], 3, "cypher_fallback", runner=_runner(
            {"x": _answer(list("abc")), "y": _answer(list("abc"), graph=False), "z": _answer(list("abc"), graph=False), "w": _answer(list("abc"))}))
        r = rb.compare(base, cand)
        self.assertEqual(r["no_graph_signal_share"], {"baseline": 0.25, "candidate": 0.5, "worse_on_candidate": True})
        same = rb.compare(base, base)
        self.assertFalse(same["no_graph_signal_share"]["worse_on_candidate"])

    def test_identical_lists_are_perfect_and_a_mismatched_anchor_is_left_out(self):
        base = rb.take("gamma", ["x", "y"], 5, "cypher_fallback", runner=_runner({"x": _answer(list("abcde")), "y": _answer(["q"], "inproc_ppr")}))
        cand = rb.take("gamma", ["x", "y"], 5, "cypher_fallback", runner=_runner({"x": _answer(list("abcde")), "y": _answer(["q"])}))
        r = rb.compare(base, cand)
        self.assertEqual((r["compared"], r["jaccard"]["mean"], r["spearman"]["mean"], r["top1_same_share"]), (1, 1.0, 1.0, 1.0))
        self.assertEqual(r["skipped"][0]["why"], "mode mismatch (not the same graph signal)")

    def test_overlap_and_rank_agreement_move_with_the_lists(self):
        self.assertAlmostEqual(rb.jaccard(list("abcd"), list("abxy")), 2 / 6)
        self.assertEqual(rb.spearman(list("abc"), list("cba")), -1.0)
        self.assertIsNone(rb.spearman(["a"], ["a"]))
        base = rb.take("gamma", ["x"], 4, "cypher_fallback", runner=_runner({"x": _answer(list("abcd"))}))
        cand = rb.take("gamma", ["x"], 4, "cypher_fallback", runner=_runner({"x": _answer(list("dcba"))}))
        r = rb.compare(base, cand)
        self.assertEqual(r["jaccard"]["mean"], 1.0)
        self.assertEqual(r["spearman"]["mean"], -1.0)
        self.assertEqual(r["top1_same_share"], 0.0)

    def test_a_failed_side_or_a_missing_anchor_is_skipped_not_scored(self):
        base = rb.take("gamma", ["x"], 3, "cypher_fallback", runner=_runner({"x": _answer(["a"])}))
        cand = rb.take("gamma", ["x", "w"], 3, "cypher_fallback", runner=_runner({"x": None, "w": _answer(["a"])}))
        r = rb.compare(base, cand)
        self.assertEqual(r["compared"], 0)
        self.assertEqual({s["why"] for s in r["skipped"]}, {"a side failed", "not in the baseline"})



class RealShapeTests(unittest.TestCase):
    def test_the_real_elr_answer_lists_its_ranking_as_rows_with_the_id_first(self):
        ans = {"ok": True, "ranking": [["ENC-TSK-C64", "task", 1, 1, 0.03], ["DOC-D7D98862DE5B", "document", 2, 2, 0.03]]}
        self.assertEqual(rb.find_ids(ans), ["ENC-TSK-C64", "DOC-D7D98862DE5B"])


if __name__ == "__main__":
    unittest.main()
