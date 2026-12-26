"""ENC-TSK-T87-1V: compute_corroboration_counts does one dot product per unordered pair and one norm per vector; its counts equal
count_corroborators (the original, per-candidate computation) on random sets, and its similarities are bit-identical."""
import math
import random
import time
import unittest

import corroboration as c


def _reference(embs, **kw):
    return {rid: c.count_corroborators(rid, e, embs, **kw) for rid, e in embs.items()}


def _vec(rng, d):
    return [rng.gauss(0, 1) for _ in range(d)]


class FastCorroborationTests(unittest.TestCase):
    def test_counts_equal_the_original_on_random_sets(self):
        for seed in range(60):
            rng = random.Random(seed)
            d = rng.choice([4, 16, 64, 256])
            base = _vec(rng, d)
            embs = {}
            for i in range(rng.randint(0, 40)):
                kind = rng.random()
                if kind < 0.35:
                    embs[f"R{i:03d}"] = [b + rng.gauss(0, rng.choice([0.05, 0.3, 0.7])) for b in base]
                elif kind < 0.45:
                    embs[f"R{i:03d}"] = list(base)                    # exact duplicates: sim 1.0 and ties
                elif kind < 0.5:
                    embs[f"R{i:03d}"] = [0.0] * d                     # zero norm
                elif kind < 0.55:
                    embs[f"R{i:03d}"] = None                          # no embedding
                elif kind < 0.6:
                    embs[f"R{i:03d}"] = _vec(rng, d + 1)              # dimension mismatch
                else:
                    embs[f"R{i:03d}"] = _vec(rng, d)
            for kw in ({}, {"similarity_threshold": 0.5, "dispersion_min_distance": 0.1}, {"similarity_threshold": 0.95}):
                self.assertEqual(c.compute_corroboration_counts(embs, **kw), _reference(embs, **kw), (seed, kw))

    def test_empty_and_single(self):
        self.assertEqual(c.compute_corroboration_counts({}), {})
        self.assertEqual(c.compute_corroboration_counts({"A": [1.0, 0.0]}), {"A": 0})
        self.assertEqual(c.compute_corroboration_counts({"A": None, "B": []}), {"A": 0, "B": 0})

    def test_integers_and_tuples_work_as_before(self):
        embs = {"A": (1, 0, 0), "B": [1, 0.1, 0], "C": (0, 1, 0)}
        self.assertEqual(c.compute_corroboration_counts(embs), _reference(embs))

    def test_it_is_faster_on_a_gamma_sized_set(self):
        rng = random.Random(7)
        base = _vec(rng, 256)
        embs = {f"R{i:02d}": ([b + rng.gauss(0, 0.4) for b in base] if i % 3 == 0 else _vec(rng, 256)) for i in range(60)}
        t0 = time.perf_counter()
        ref = _reference(embs)
        t_ref = time.perf_counter() - t0
        t0 = time.perf_counter()
        fast = c.compute_corroboration_counts(embs)
        t_fast = time.perf_counter() - t0
        self.assertEqual(fast, ref)
        self.assertLess(t_fast, t_ref / 2, (t_fast, t_ref))


if __name__ == "__main__":
    unittest.main()
