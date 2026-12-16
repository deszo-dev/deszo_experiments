"""Synthetic checks of paired bounds, rank windows and per-ID accounting."""

import unittest
from itertools import product

from core import CASES, candidates, features, projection
from evaluate import Experiment, paired, possibilities, sign_test


def outcome(sources=(), yes=False, case="a"):
    return dict(case=case, unknown_ids=sources, lower=int(yes), upper=int(bool(sources) or yes))


class Evaluation(unittest.TestCase):
    def test_unknown_assignments(self):
        # Compare analytic task-level support with exhaustive assignments of the same URLs.
        for xs, ys in product([(), ("a",), ("b",), ("a", "b"), ("b", "c")], repeat=2):
            for left, right in product([True, False], repeat=2):
                oracle = set()
                for v in product([0, 1], repeat=3):
                    good = {k for k, flag in zip("abc", v) if flag}
                    oracle.add(
                        (int(left or bool(good.intersection(xs))), int(right or bool(good.intersection(ys))))
                    )
                self.assertEqual(possibilities(outcome(xs, left), outcome(ys, right)), oracle)

    def test_common_unknown_pair(self):
        x = outcome(["x"])
        result = paired([x], [x])
        self.assertEqual(
            (result["min_delta"], result["max_delta"], result["unknown"], result["same_unknown"]),
            (0, 0, 1, 1),
        )

    def test_sign_test_and_bounds(self):
        self.assertEqual(sign_test(0, 0), 1)
        self.assertEqual(sign_test(0, 6), 0.03125)
        self.assertEqual(sign_test(6, 1), 0.125)
        a = [outcome(yes=True, case=i) for i in range(6)]
        b = [outcome(case=i) for i in range(6)]
        c = paired(a + [outcome()], b + [outcome(["x"])])
        self.assertEqual((c["min_delta"], c["max_delta"], c["p_best"], c["p_worst"]), (5, 6, 0.03125, 0.125))
        with self.assertRaises(ValueError):
            paired(a, b[::-1])

    def test_slot_window_counts_positions(self):
        case = CASES["T01"]
        a = {"url": "https://energomera.ru/C"}
        b = {"url": "https://energomera.ru/D"}
        view = features(case, projection(case, [a] * 9 + [{}, b]))
        self.assertEqual([x["pos"] for x in candidates(view, "main", "U1")], [1])
        self.assertEqual([x["pos"] for x in candidates(view, "full", "U1")], [1, 11])

    def test_shared_requests_and_identical_version(self):
        exp = Experiment.__new__(Experiment)
        exp.docs = {
            "A": dict(trace=["robots", "one", "two"], parse_id="parse"),
            "B": dict(trace=["robots", "two"], parse_id="parse"),
            "C": dict(trace=["failed"], parse_id=None),
        }
        exp.ops = {x: x for x in ["robots", "one", "two", "parse", "failed"]}
        self.assertEqual(exp.charges(["A", "B", "A", "C"]), sorted(exp.ops))

    def test_unexamined_is_not_an_adverse_label(self):
        exp = Experiment.__new__(Experiment)
        exp.scope = {("T01", "x"): "policy"}
        self.assertEqual(exp.decision("T01", "y"), "unverified")
        self.assertEqual(exp.decision("T01", "x"), "no")


if __name__ == "__main__":
    unittest.main()
