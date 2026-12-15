import unittest
from economics import rate, pair, model, cluster95, quantiles


class CostAndPairing(unittest.TestCase):
    def test_denominators(self):
        self.assertIsNone(rate(0, 0)["rate"])
        self.assertEqual(rate(0, 20)["wilson95"][0], 0)
        self.assertGreater(rate(0, 20)["wilson95"][1], 0.15)
        self.assertIsNone(cluster95([(0, 0)] * 20))
        self.assertEqual(cluster95([(1, 1)] * 20), [0, 0])
        self.assertEqual(quantiles(range(1, 101)), {"p50": 50, "p95": 95, "p99": 99})

    def test_net_and_extra(self):
        def arm(flags):
            return [
                dict(requirement=i, cohort=i // 2, group="setup", sent=int(s))
                for i, s in enumerate(flags)
            ]

        a, b = arm("1110"), arm("0011")
        metrics = pair(a, b, True)
        self.assertEqual(
            (metrics["avoided"], metrics["extra"], metrics["net"]), (2, 1, 1)
        )
        self.assertEqual(metrics["company_count"], 2)
        with self.assertRaises(ValueError):
            pair(a, b[::-1], True)

    def test_marginal_and_amortized(self):
        base = dict(
            sent=5,
            fetch=2,
            review=2,
            new_edges=0,
            sufficient=1,
            episodes=5,
            sufficient_episodes=0,
        )
        arms = dict(A1=base, A2=base, A4=dict(base, new_edges=1))
        scenarios = model(arms)["scenarios"]
        self.assertEqual(scenarios["included_calls"]["arms"]["A1"]["marginal"], 0)
        self.assertIsNone(
            scenarios["illustrative"]["arms"]["A1"]["per_complete_research"]
        )
        self.assertLess(scenarios["illustrative"]["saving_A4_vs"]["A1"]["marginal"], 0)
        costs = scenarios["illustrative"]["arms"]["A4"]
        self.assertEqual(
            costs["with_seed"] - costs["marginal"],
            10 * (costs["amortized_10"] - costs["marginal"]),
        )
