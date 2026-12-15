"""Negative controls for the published decision and evidence, entirely offline."""

from copy import deepcopy
import csv
import unittest
from audit_final import RUN, ARCHIVE, OUTPUT, derive, read, verify_observations


class Integrity(unittest.TestCase):
    def setUp(self):
        self.rows = read(ARCHIVE / RUN / "cases.json")
        with (OUTPUT / "IAM-02S.csv").open(encoding="utf-8-sig", newline="") as f:
            self.original = [r for r in csv.DictReader(f) if r["profile"] != "S"]

    def test_only_absolute_deadline_reassessed(self):
        vector = derive(self.original)
        self.assertEqual(
            [r["case"] for r in vector if r["assessment_014"] != r["assessment_015"]],
            ["O16"],
        )
        self.assertEqual(
            next(r for r in vector if r["case"] == "O16")["assessment_015"], "BLOCKED"
        )
        self.assertEqual(
            next(r for r in vector if r["case"] == "O11")["historical_conflict"],
            "FAIL IAM-01",
        )

    def test_never_promote_missing_evidence(self):
        for name in (
            "O11",
            "O12",
            "O13a",
            "O13b",
            "O14",
            "M04b",
            "M05a",
            "M05b",
            "M14",
            "I05",
        ):
            with self.subTest(name=name):
                changed = deepcopy(self.original)
                next(r for r in changed if r["case"] == name)["assessment"] = "PASS"
                with self.assertRaises(ValueError):
                    derive(changed)

    def test_invalid_observation(self):
        verify_observations(self.rows)
        for name, k, v in [
            ("grant_claim", "api_match", False),
            ("lifetime", "span_s", 86400),
            ("independence", "different_instances", False),
            ("reconcile", "missing_in_directory", False),
            ("reconcile", "first_check_ms", 30000),
            ("reauthorize", "old_bearer_sent", True),
            (
                "reauthorize",
                "other_process",
                dict(decisions=[True] * 4, only_live_lookups=True),
            ),
            ("suspension", "sibling_denied_locally", False),
        ]:
            with self.subTest(case=name, field=k):
                bad = deepcopy(self.rows)
                next(r for r in bad if r["id"] == name)[k] = v
                with self.assertRaises(ValueError):
                    verify_observations(bad)

    def test_missing_and_duplicate(self):
        for bad in (self.rows[:-1], self.rows + [self.rows[0]]):
            with self.assertRaises(ValueError):
                verify_observations(bad)
        with self.assertRaises(ValueError):
            derive(self.original[1:] + self.original[1:2])


if __name__ == "__main__":
    unittest.main()
