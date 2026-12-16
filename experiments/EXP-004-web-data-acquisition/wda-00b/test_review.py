"""Regression checks on projections only. No network, browser or API key."""
import unittest
from itertools import product
from evaluate import sign_test, summed
from power import power_curve
from review_access import sensitivity


class Review(unittest.TestCase):
    def test_power_against_enumeration(self):
        self.assertEqual(sign_test(5, 0), 0.0625)
        self.assertEqual(sign_test(6, 0), 0.03125)
        for n, result in power_curve(.2, .05, limit=8):
            direct = 0
            for sample in product("wlt", repeat=n):
                w, l = sample.count("w"), sample.count("l")
                if w > l and sign_test(w, l) <= .05:
                    direct += .2**w * .05**l * .75**(n-w-l)
            self.assertAlmostEqual(result, direct)
        self.assertEqual(next(n for n, p in power_curve(.20, .05) if p >= .8), 92)

    def test_registered_addition_order(self):
        # A left fold reproduces the historical record on both sides of Python 3.12.
        self.assertEqual(summed([{"x": 1e16}, {"x": 1.0}, {"x": 1.0}], "x"), 1e16)
        self.assertEqual(summed([{"x": 10}, {"x": 4}], "x"), 14)

    def test_policy_sensitivity(self):
        result = sensitivity()
        self.assertEqual(result["observed_bytes"], 879172)
        case = result["sensitivity"]
        self.assertEqual(case["A"]["U1"], [2, 4])
        self.assertEqual(case["A"]["U2"], [2, 4])
        self.assertEqual([case["T"][f"U{n}"] for n in range(1, 7)], [[4, 8]] * 4 + [[4, 6]] * 2)
