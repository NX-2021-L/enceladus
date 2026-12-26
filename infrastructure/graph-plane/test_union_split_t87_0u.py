"""ENC-TSK-T87-0U criterion 2, the union: the missing and extra pairs of ALL labels together are split into ties, edge scores and beyond, with up to 20 pairs
of the beyond kind and the records with a twin on one side only (fake function, no AWS, no engine)."""
import unittest

import graph_plane_ops as ops
import test_pair_set_exact_t87_0u as base

THR, K = base.THR, base.K


class TwoLabels(base.Dedup):
    DEFAULT_LABEL_VECTOR_INDEXES = {"Task": "x", "Issue": "y"}


def issue_nodes():
    """Issue: I-H and I-E at an EDGE score (0.95 + 5e-7) of each other, I-F far; no other pair."""
    return [base.node(31, "I-H", base.vec(0.0)), base.node(32, "I-E", base.vec(base.angle_for(0.95 + 5e-7))), base.node(33, "I-F", base.vec(2.0))]


def run(reader_by_label):
    task, issue = base.planted(), issue_nodes()
    units = lambda ns: {n[1]: n[4] for n in ns if n[2] == "p" and n[3] in (None, "")}  # noqa: E731
    return ops.pair_set_evidence(None, "p", fn_nodes={"Task": (task, units(task), 1), "Issue": (issue, units(issue), 1)},
                                 reader_rows=lambda lab: reader_by_label[lab], dedup=TwoLabels)


def exact_rows(nodes):
    ex = ops.exact_pair_set(nodes, "p", K, THR, base.norm)
    return [{"a": a, "b": b, "score": v["score"]} for (a, b), v in ex["pairs"].items()]


class UnionSplit(unittest.TestCase):
    def test_a_perfect_reader_has_an_empty_union_split(self):
        ev = run({"Task": exact_rows(base.planted()), "Issue": exact_rows(issue_nodes())})
        u = ev["union"]
        self.assertEqual((u["missing"], u["extra"]), (0, 0))
        self.assertEqual((u["missing_ties"], u["missing_edge"], u["missing_beyond"], u["extra_ties"], u["extra_edge"], u["extra_beyond"]), (0,) * 6)
        self.assertEqual((u["records_with_twin_exact_only"], u["records_with_twin_reader_only"]), (0, 0))

    def test_a_miss_in_one_label_and_an_edge_miss_in_the_other_add_up_in_the_union_by_kind(self):
        task_rows = [r for r in exact_rows(base.planted()) if {r["a"], r["b"]} != {"H", "A"}]       # a real miss (beyond) in Task
        ev = run({"Task": task_rows, "Issue": []})                                                  # Issue: the edge pair is missing
        self.assertEqual(ev["labels"]["Task"]["missing_beyond"], 1)
        self.assertEqual(ev["labels"]["Issue"]["missing_edge"], 1)
        u = ev["union"]
        self.assertEqual((u["missing"], u["missing_beyond"], u["missing_edge"], u["missing_ties"]), (2, 1, 1, 0))
        self.assertEqual([e["pair"] for e in u["missing_beyond_examples"]], [["A", "H"]])
        self.assertIn("I-E", u["records_with_twin_exact_only_examples"])                            # a twin in the exact set, none in the reader's
        self.assertIn("I-H", u["records_with_twin_exact_only_examples"])
        self.assertEqual(u["records_with_twin_reader_only"], 0)

    def test_an_extra_pair_of_the_reader_is_split_too(self):
        rows = exact_rows(base.planted()) + [{"a": "F1", "b": "F2", "score": 0.97}] + exact_rows(issue_nodes())
        ev = run({"Task": rows[:-len(exact_rows(issue_nodes()))], "Issue": exact_rows(issue_nodes())})
        u = ev["union"]
        self.assertEqual(u["extra"], 1)
        self.assertEqual(u["extra_beyond"], 1)
        self.assertIn("F1", u["records_with_twin_reader_only_examples"])
        self.assertEqual(u["records_with_twin_reader_only"], 2)

    def test_at_most_20_beyond_examples_in_the_union(self):
        ev = run({"Task": [], "Issue": []})
        self.assertLessEqual(len(ev["union"]["missing_beyond_examples"]), 20)
        self.assertEqual(ev["union"]["missing"], ev["union"]["missing_ties"] + ev["union"]["missing_edge"] + ev["union"]["missing_beyond"])

    def test_the_labels_keep_their_own_numbers_and_the_union_counts_are_the_sum_of_disjoint_labels(self):
        ev = run({"Task": [], "Issue": []})
        self.assertEqual(ev["union"]["missing"], ev["labels"]["Task"]["missing"] + ev["labels"]["Issue"]["missing"])
        self.assertEqual(ev["union"]["exact_pairs"], ev["union"]["exact_pairs_function_vectors"])


if __name__ == "__main__":
    unittest.main()
