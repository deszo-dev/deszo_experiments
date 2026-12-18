"""Reproduce newly observed boundaries on public fictional material."""

import unittest

from diagnostics import audit
from fiction import suite
from rules import ai, hybrid, program
from summaries import COUNTS, read
from test_verification import decision


class Findings(unittest.TestCase):
    def setUp(self):
        self.controls = {r["id"]: r for r in suite()}

    def test_one_bad_verifier_quote_prevents_acceptance(self):
        p = self.controls["balance"]["packet"]
        v = decision(p, c="UNRESOLVED")
        v["evidence"] = [
            *v["evidence"][:3],
            dict(v["evidence"][3], quote="несуществующая дата"),
        ]
        check = ai(p, v)
        self.assertEqual(check["decision"], "open")
        self.assertEqual(check["reason"], "check_evidence")

    def test_scope_defect_stays_in_original_denominator(self):
        for code in ("commission", "alternative"):
            row = self.controls[code]
            self.assertEqual(row["coverage"], "SATISFIED")
            self.assertIn("завод", row["packet"]["requirement"])
            self.assertFalse(any("завод" in b["text"] for b in row["packet"]["blocks"]))

    def test_one_version_negative_must_not_win_a_conflict(self):
        row = self.controls["versions_disagree"]
        p = row["packet"]
        raw = decision(p, c="EXPLICIT_NEGATIVE")
        result = ai(p, raw, row["conflict"])
        self.assertEqual(result["closure"], "CONFLICT")
        self.assertEqual(raw["closure"], "EXPLICIT_NEGATIVE")
        self.assertEqual(
            hybrid(p, program(p, row["conflict"]), result)["closure"], "CONFLICT"
        )

    def test_diagnostic_release(self):
        if COUNTS.exists():
            audit()
            data = read(COUNTS)
            pilot = [
                r for r in data["cases"] if r["series"] in ("F", "I") and not r["gate"]
            ]
            self.assertEqual(len(pilot), 548)
            self.assertTrue(all(r["model_closure"] == "UNRESOLVED" for r in pilot))
            self.assertEqual(sum(r["V2"][2] == "check_evidence" for r in pilot), 1)
            self.assertTrue(all(r["V2"][:2] == r["V3"][:2] for r in pilot))


if __name__ == "__main__":
    unittest.main()
