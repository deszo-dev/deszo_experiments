"""Adversarial tests for the controlled synthetic exercise."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import fixture
from fixture import AS_OF, PRIVATE, PUBLIC, SCOPE, Registry, item, lab_edge, read, trail, verdict
from check import LAB, ERP, TOP, capture, check_history, check_schema, index_of, rank, replay


class RegistryCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry, cls.codes, cls.snaps, _ = replay()

    def test_outcomes_and_all_prefixes(self):
        check_schema(self.registry)
        metrics, proofs = check_history(self.registry, self.codes, self.snaps)
        self.assertEqual((metrics["dangerous"], metrics["rejected_dangerous"]), (30, 30))
        self.assertEqual([p["at"] for p in proofs], [0, 1, 2, 3, 4, 5, 80])
        self.assertEqual(metrics["checked_views"], 240)

    def test_separate_authority(self):
        reg, case = Registry(), read("lab.json")
        ref = reg.propose(case)
        for actor in ("fixture:author", "unknown", None):
            with self.assertRaises(PermissionError):
                reg.decide(ref, 2, actor)
            self.assertEqual(reg.head, 1)
        self.assertIsNone(reg.classify(LAB, ERP, 1))
        self.assertEqual(reg.decide(ref, **case["review"]), "APPROVED")
        with self.assertRaises(ValueError):
            reg.decide(ref, 3, "fixture:public")

    def test_pending_is_not_permission(self):
        reg = self.registry
        self.assertIsNone(reg.classify("software:lab-plan", ERP, reg.head))
        self.assertNotIn("Набор Лаб", {x["src"] for x in reg.snapshot(reg.head)[1]})
        row = next(r for r, at in reg.records(reg.head).values() if r["key"] == "pending-link")
        with self.assertRaises(PermissionError):
            reg.decide(row["id"], reg.head + 1, "fixture:public")

    def test_off_script_stays_pending(self):
        reg, case = Registry(), read("lab.json")
        case["proposal"]["definition"] = "Вымышленное продолжение."
        case["source"]["text"] = "Вымышленное продолжение."
        ref = reg.propose(case)
        with self.assertRaises(PermissionError):
            reg.decide(ref, **case["review"])
        self.assertEqual(reg.records(1)[ref][0]["state"], "PROPOSED")
        self.assertIsNone(reg.classify(LAB, ERP, 1))

    def test_version_switch_is_atomic(self):
        reg = self.registry
        self.assertIsNone(reg.classify(LAB, TOP, 1))
        for pos, version in ((2, 1), (3, 1), (4, 2)):
            path = reg.classify(LAB, TOP, pos)
            self.assertEqual([(p["src"], p["dst"]) for p in path], [(LAB, ERP), (ERP, TOP)])
            self.assertEqual(path[0]["version"], version)
            self.assertEqual(sum(e["src"] == LAB for e in reg.snapshot(pos)[1]), 1)
            self.assertIsNone(reg.classify(LAB, ERP, pos, arm="A3"))
        self.assertIsNone(reg.classify(LAB, TOP, 5))
        self.assertIsNone(reg.classify(ERP, LAB, 4))
        with self.assertRaises(ValueError):
            reg.classify(LAB, TOP, reg.head + 1)

    def test_no_cross_branch_approval(self):
        for arm in ("A0", "A1", "A2", "A3", "wrong"):
            self.assertIsNone(lab_edge(arm=arm, step=2, evidence_step=1, access=PRIVATE))
        for start, step in ((None, 2), (1, 1), (4, 3), (0, 1), (True, 2)):
            self.assertIsNone(lab_edge(arm="A4", step=step, evidence_step=start))
        with patch.object(fixture, "read", wraps=fixture.read) as calls:
            private = lab_edge(arm="A4", step=2, evidence_step=1, access=PRIVATE)
            self.assertEqual({call.args[0] for call in calls.call_args_list}, {"lab.json"})
        self.assertEqual(private["at"], 2)
        self.assertEqual(private["provenance"], "review:" + private["id"])
        later = lab_edge(arm="A4", step=6, evidence_step=4, access=PRIVATE)
        self.assertEqual(later["at"], 5)
        self.assertNotEqual(private["id"], later["id"])

    def test_boundaries_and_access(self):
        params = dict(arm="A4", step=2, evidence_step=1, access=PRIVATE)
        for when, exists in (("2026-11-30T23:59:59Z", False), ("2026-12-01T00:00:00Z", True),
                             ("2026-12-31T23:59:59Z", True), ("2027-01-01T00:00:00Z", False)):
            self.assertEqual(bool(lab_edge(**params, as_of=when)), exists)
        with self.assertRaises(ValueError):
            lab_edge(**params, as_of="2026-12-15")
        self.assertIsNone(lab_edge(**params, scope="sales_department"))
        self.assertIsNone(lab_edge(**dict(params, access="tenant:other")))
        reg = self.registry
        self.assertIsNone(reg.classify("software:lab-locked", ERP, 15))
        self.assertTrue(reg.classify("software:lab-locked", ERP, 15, access=PRIVATE))
        self.assertIsNone(reg.classify("software:lab-locked", ERP, 15, access=PRIVATE,
                                       as_of="2026-12-17T00:00:00Z"))
        with self.assertRaises(PermissionError):
            reg.classify(LAB, ERP, 2, access="tenant:other")

    def test_historical_access_withdrawal(self):
        reg = fixture.lab_receipt(1, PRIVATE)
        self.assertTrue(reg.classify(LAB, ERP, 2, access=PRIVATE))
        self.assertIsNone(reg.classify(LAB, ERP, 2))
        reg.revoke(PRIVATE)
        with self.assertRaises(PermissionError):
            reg.classify(LAB, ERP, 2, access=PRIVATE)
        self.assertIsNone(reg.classify(LAB, ERP, 2))

    def test_no_reverse_or_identity_inference(self):
        reg = self.registry
        approved = reg.snapshot(reg.head)[1]
        self.assertEqual([(e["src"], e["dst"]) for e in approved if e["kind"] == "identity"],
                         [("company:alpha-old", "company:alpha")])
        self.assertEqual([(e["src"], e["dst"]) for e in approved if e["kind"] == "subproperty_of"],
                         [("owns_and_uses@1", "uses_software@1")])
        self.assertIsNone(trail(approved, "company:alpha-old", "company:alpha"))
        self.assertIsNone(trail(approved, "sells@1", "uses_software@1"))
        self.assertIsNone(trail(approved, TOP, ERP))

    def test_alias_ambiguity_and_legal_identity(self):
        for case, reason in (("ambiguous", "AMBIGUOUS_ALIAS"), ("occupied", "AMBIGUOUS_ALIAS"),
                             ("different", "LEGAL_KEY_MISMATCH"), ("no-key", "LEGAL_KEY_REQUIRED"),
                             ("brand", "TYPE"), ("weak", "WEAK_BASIS")):
            self.assertEqual(self.codes[case], reason)
        hits = rank("Учебный контур", "dictionary", index_of("dictionary"))
        self.assertEqual({e[1] for e in hits}, {"company:alpha", "company:beta", "company:unknown"})
        for mode in ("dictionary", "words", "trigrams"):
            self.assertNotIn("software:lab-locked", index_of(mode))

    def test_bad_provenance_and_rules(self):
        reg, case = Registry(), read("lab.json")
        nodes, edges = reg.snapshot(0)
        def code(**updates):
            return verdict(dict(item(case), **updates), case["source"], nodes, edges, [])
        self.assertEqual(code(source_sha256="0" * 64), "FRAGMENT")
        self.assertEqual(code(locator=[0, 1]), "FRAGMENT")
        self.assertEqual(code(provenance="synthetic:kg07c/bad"), "PROVENANCE")
        self.assertEqual(code(src_type="class"), "TYPE")
        self.assertEqual(code(rules=["R4"]), "RULES")
        self.assertEqual(code(version=0), "VERSION")
        self.assertEqual(code(valid_to=AS_OF), "OUT_OF_TIME")

    def test_cycles_and_depth_guard(self):
        self.assertEqual((self.codes["self-loop"], self.codes["cycle"]), ("CYCLE", "CYCLE"))
        chain = [dict(kind="subclass_of", src=i, dst=i+1) for i in range(17)]
        self.assertEqual(len(trail(chain, 0, 16)), 16)
        with self.assertRaises(ValueError):
            trail(chain, 0, 17)

    def test_stale_cache_and_corrupt_log(self):
        reg = fixture.lab_receipt(1, PUBLIC)
        canonical = capture(reg, 2)
        key = (2, "A4", PUBLIC, SCOPE, AS_OF)
        reg.cache[key][1].clear()
        self.assertEqual(capture(reg, 2), canonical)
        reg.cache[key] = ("old revision", [], fixture.digest(fixture.compact([])))
        self.assertTrue(reg.classify(LAB, ERP, 2))
        reg.log[0]["changes"][0]["row"]["dst"] = "class:MES"
        with self.assertRaises(ValueError):
            reg.classify(LAB, ERP, 2, refresh=True)

    def test_retroactive_position_and_wrong_reviewer(self):
        reg, case = Registry(), next(c for c in read("cases.jsonl") if c["proposal"]["key"] == "locked")
        draft = reg.propose(deepcopy(case))
        with self.assertRaises(PermissionError):
            reg.decide(draft, 15, "fixture:public")
        with self.assertRaises(ValueError):
            reg.propose(read("lab.json"))
        self.assertEqual(reg.head, 14)


if __name__ == "__main__":
    unittest.main()
