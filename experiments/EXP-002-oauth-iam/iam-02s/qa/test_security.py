"""No provider, secret, email or network required."""

# ruff: noqa: E402
from copy import deepcopy
from pathlib import Path
import unittest
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from security import PROFILE, plan
from controls_s import clock_case
from gateway_s import Policy
from transport import A, B, READ, EXEC
from audit_s import evaluate, read, ARCHIVE, timeout_count, assessment

sys.path.insert(0, str(HERE.parent / "external"))
from check import offline


def profiles():
    return {
        mode: {**p, "targets": [{"A": A, "B": B}[k] for k in p["targets"]]}
        for mode, p in PROFILE["profiles"].items()
    }


def fixture(cid="chat", actor="synthetic"):
    return dict(iss="fixture", sub=actor, client_id=cid, scope=READ)


class Decisions(unittest.TestCase):
    def test_clock(self):
        self.assertTrue(all(clock_case(profiles()).values()))

    def test_limits(self):
        for cid, rule in profiles().items():
            with self.subTest(cid=cid):
                now = [500]
                p = Policy(profiles(), clock=lambda: now[0])
                item = fixture(cid)
                self.assertFalse(p.allow(item, A))
                p.bind(item, cid)
                now[0] += rule["seconds"] - 1
                self.assertTrue(p.allow(item, A))
                p.bind(item, cid)
                now[0] += 1
                self.assertFalse(p.allow(item, A))

    def test_separate_actors_clients(self):
        p = Policy(profiles())
        a, b, other = fixture(), fixture("cli"), fixture(actor="second")
        for x in (a, b, other):
            p.bind(x, x["client_id"])
        self.assertFalse(p.allow(dict(a, iss="elsewhere"), A))
        p.withdraw(a, "chat")
        self.assertFalse(p.allow(a, A))
        self.assertTrue(p.allow(b, A))
        p.withdraw(b)
        self.assertFalse(p.allow(b, A))
        self.assertTrue(p.allow(other, A))

    def test_scope_and_target(self):
        p = Policy(profiles())
        for name in profiles():
            c = fixture(name)
            p.bind(c, name)
            self.assertTrue(p.allow(c, A))
            self.assertEqual(p.allow(c, B), name == "third")
            write = dict(c, scope=READ + " " + EXEC)
            self.assertEqual(p.allow(write, A), name == "third")
            self.assertFalse(p.allow(write, B))
            self.assertFalse(p.allow(dict(c, scope=READ + " research:admin"), A))

    def test_no_execution_in_external_fixture(self):
        catalog = offline()["tools/list"]
        self.assertEqual([x["name"] for x in catalog["tools"]], ["research_list"])
        self.assertEqual(catalog["ttlMs"], 0)
        self.assertEqual(catalog["cacheScope"], "private")

    def test_coverage(self):
        self.assertEqual(
            {g: list(plan().values()).count(g) for g in set(plan().values())},
            dict(P0=23, P1=7, P2=22, S=13),
        )


class Archive(unittest.TestCase):
    def test_incomplete_issuer_control(self):
        row = dict(id="O14", profile="P0", verdict="PASS")
        self.assertEqual(assessment(row), "BLOCKED")
        self.assertEqual(row["verdict"], "PASS")
        self.assertEqual(assessment(dict(row, verdict="FAIL")), "FAIL")
        self.assertEqual(assessment(dict(row, profile="S", id="SDK")), "SUPPLEMENT")

    def test_timeout_count(self):
        sample = [
            {"reason": "TimeoutError"},
            {"reason": "ReadTimeout"},
            {
                "reason": "missing_event",
                "events": {
                    "one": {"reason": "TimeoutExpired"},
                    "two": {"reason": "ConnectTimeout"},
                },
            },
            {"reason": "missing_event"},
            {"verdict": "PASS"},
        ]
        self.assertEqual(timeout_count(sample), 3)

    def test_reject_unobserved_pass(self):
        run = read(HERE.parents[1] / "reports/IAM-02S-runs.json")["selected"]
        rows = read(ARCHIVE / run / "cases.json")
        evaluate(rows)
        for name in ("O11", "M04b", "M05a", "M05b", "M14", "I05", "O13a", "O13b"):
            with self.subTest(case=name):
                changed = deepcopy(rows)
                next(x for x in changed if x["id"] == name)["verdict"] = "PASS"
                with self.assertRaises(ValueError):
                    evaluate(changed)

    def test_reject_inconsistent_grant_and_sdk(self):
        run = read(HERE.parents[1] / "reports/IAM-02S-runs.json")["selected"]
        rows = read(ARCHIVE / run / "cases.json")
        for name, field, value in [
            ("CHAIN", "automatic_family_action", "confirmed"),
            ("DUAL", "code_target", "B"),
            ("SDK", "own_read", False),
            ("READERS", "sender_proven", True),
            ("M06a", "a_to_b", 200),
            ("M09a", "executions", 1),
            ("O14", "error_issuer", False),
            ("LIMITS", "reason", "published"),
        ]:
            with self.subTest(case=name):
                changed = deepcopy(rows)
                row = next(x for x in changed if x["id"] == name)
                row.update(verdict="PASS", **{field: value})
                with self.assertRaises(ValueError):
                    evaluate(changed)


if __name__ == "__main__":
    unittest.main()
