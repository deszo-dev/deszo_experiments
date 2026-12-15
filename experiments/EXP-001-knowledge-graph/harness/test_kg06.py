import copy
import unittest

from fixtures.generate import encode, sha
from fixtures.replay import build
from harness.kg06_oracle import Timeline, verify_answer
from harness.kg06_candidates import evaluate
from harness.kg06_metrics import paired


class D3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = build()

    def start(self, group, cohort, part, unknown=50, arm="graph_attempts"):
        t = Timeline(self.spec)
        scenario = next(sc for sc in self.spec["scenarios"] if sc["unknown"] == unknown)
        for step in scenario["steps"]:
            a = t.evaluate(step["q"], arm)
            if step["group"] == group and step["cohort"] == cohort:
                if part == 0:
                    return t, step, a
                part -= 1
            t.advance(step, a["dispatch"] == "SEND_A")
        self.fail("missing step")

    def test_visibility(self):
        t, s, a = self.start("setup", 1, 0)
        self.assertEqual(a["dispatch"], "SEND_A")
        with self.assertRaises(ValueError):
            verify_answer(t, s, "graph_attempts", dict(answer=a, written=None))
        self.assertEqual(t.position, s["q"]["snapshot"])
        t, s, a = self.start("repeat", 1, 0)
        self.assertEqual(a["reason"], "EXACT")
        with self.assertRaises(ValueError):
            verify_answer(
                t,
                s,
                "graph_attempts",
                dict(answer=a, written=s["write"]["attempts"][0]["id"]),
            )

    def test_suppression(self):
        for group, n, why in [
            ("repeat", 1, "RETRY"),
            ("repeat", 2, "INCOMPLETE_ATTEMPT"),
            ("repeat", 4, "VERSION_UNKNOWN"),
            ("repeat", 15, "VERSION_CHANGED"),
            ("repeat", 16, "REUSE_ATTEMPT"),
            ("disjoint_or_freshness", 16, "TTL_EXPIRED"),
        ]:
            with self.subTest(group=group, n=n):
                t, s, a = self.start(group, n, 1)
                self.assertTrue(a["need_search"])
                self.assertEqual(a["reason"], why)
                self.assertEqual(
                    a["dispatch"], "HOLD_A" if why == "REUSE_ATTEMPT" else "SEND_A"
                )
                a["dispatch"] = "NONE"
                a["need_search"] = False
                self.reject(t, s, a)

    def reject(self, t, s, a):
        del a["id"]
        a["id"] = sha(encode(a))
        with self.assertRaises(ValueError):
            verify_answer(t, s, "graph_attempts", dict(answer=a, written=None))

    def test_path_and_evidence(self):
        t, s, a = self.start("overlap", 1, 1)
        self.assertEqual(a["reason"], "CLASS")
        for field in ("edges", "proof", "rules"):
            bad = copy.deepcopy(a)
            bad[field] = []
            self.reject(t, s, bad)
        a["proof"][0]["origin"] = "forged"
        self.reject(t, s, a)
        t.docs["relations"]["erp"] = dict(t.docs["relations"]["erp"], state="proposed")
        with self.assertRaises(ValueError):
            t.evaluate(s["q"], "graph_attempts")

    def test_strict_freshness_and_literal(self):
        for arm, status in [("literal", "MISSING"), ("alias", "SATISFIED")]:
            self.assertEqual(self.start("overlap", 1, 0, arm=arm)[2]["status"], status)
        self.assertEqual(self.start("stricter", 1, 0)[2]["reason"], "ORIGINS")
        self.assertEqual(
            self.start("disjoint_or_freshness", 1, 0)[2]["status"], "STALE"
        )

    def test_pairs(self):
        a = [dict(id=i, send=bool(i % 2)) for i in range(4)]
        b = [dict(id=i, send=i == 0) for i in range(4)]
        self.assertEqual(paired(a, b)["fraction"], 0.5)
        with self.assertRaises(ValueError):
            paired(a, b[::-1])

    def test_candidates(self):
        saved = evaluate()
        self.assertEqual(evaluate(saved), saved)
        saved["trigrams"]["rows"][0]["suggestion"] = "forged"
        with self.assertRaises(ValueError):
            evaluate(saved)


if __name__ == "__main__":
    unittest.main()
