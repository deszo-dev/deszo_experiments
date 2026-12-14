"""Regression tests for KG-00 input validation."""

import json
import unittest

import verify


class CandidateChecks(unittest.TestCase):
    def setUp(self):
        self.rows = verify.read_table(verify.content("kg-00/oracle.tsv"))
        self.policy, self.plan, self.pins = (
            json.loads(verify.content(f"kg-00/{name}.json")) for name in ("policy", "plan", "versions")
        )

    def validate(self):
        verify.validate(self.rows, self.policy, self.plan, self.pins)

    def test_current_candidate(self):
        self.validate()
        self.assertEqual(verify.content(verify.SUMS), verify.checksums())

    def test_duplicate_step_replacing_another(self):
        self.rows[1] = self.rows[0]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.validate()

    def test_protocol_status_is_not_overridable(self):
        self.rows[0].update(status="MISSING", need_search="true", dispatch="SEND_A")
        with self.assertRaisesRegex(ValueError, "protocol status"):
            self.validate()

    def test_suppression_cannot_close_a_gap(self):
        next(r for r in self.rows if r["case_id"] == "T11")["need_search"] = "false"
        with self.assertRaisesRegex(ValueError, "closure"):
            self.validate()

    def test_stack_budget_includes_harness(self):
        self.plan["environment"]["allocation"]["db"]["memory_mib"] = 4096
        with self.assertRaisesRegex(ValueError, "budget"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
