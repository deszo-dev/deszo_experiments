"""Regression tests for KG-00 input validation."""

import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import verify


class CandidateChecks(unittest.TestCase):
    def setUp(self):
        self.rows = verify.read_table(verify.content("kg-00/oracle.tsv"))
        self.policy, self.plan, self.pins = (
            json.loads(verify.content(f"kg-00/{name}.json")) for name in ("policy", "plan", "versions")
        )

    def validate(self):
        verify.validate(self.rows, self.policy, self.plan, self.pins)

    def row(self, case, step="K1"):
        return next(r for r in self.rows if (r["case_id"], r["step"]) == (case, step))

    def reject_after_rehash(self, error):
        # Exercise the same entry point after the ordinary file checksums have been rebuilt.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "kg-00").mkdir()
            for path in verify.INPUTS:
                (root / path).write_bytes(verify.content(path))
            with (root / "kg-00/oracle.tsv").open("w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=verify.FIELDS, delimiter="\t", lineterminator="\n")
                writer.writeheader()
                writer.writerows(self.rows)
            with patch.object(verify, "ROOT", root), patch("sys.argv", ["verify.py"]):
                (root / verify.SUMS).write_bytes(verify.checksums())
                with self.assertRaisesRegex(ValueError, error):
                    verify.main()

    def test_current_candidate(self):
        self.validate()
        self.assertEqual(verify.content(verify.SUMS), verify.checksums())

    def test_single_field_substitutions_without_file_checksums(self):
        protocol = verify.content("PROTOCOL.md").decode()
        for row in self.rows:
            for field in verify.FIELDS:
                alternative = next(r[field] for r in self.rows if r[field] != row[field])
                with self.subTest(case=row["case_id"], step=row["step"], field=field):
                    with patch.dict(row, {field: alternative}), self.assertRaises(ValueError):
                        verify.validate_oracle(self.rows, self.policy, self.plan, protocol)

    def test_duplicate_step_replacing_another(self):
        self.rows[1] = self.rows[0]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.validate()

    def test_t14_must_send_only_b_even_after_rehash(self):
        self.row("T14")["dispatch"] = "SEND_A"
        self.reject_after_rehash("dispatch T14")

    def test_t33_replay_must_not_return_k2(self):
        replay, current = self.row("T33", "replay"), self.row("T33", "K2")
        for field in ("status", "need_search", "dispatch", "proof", "gap", "reason"):
            replay[field] = current[field]
        self.reject_after_rehash("status T33/replay")

    def test_t33_same_status_wrong_proof(self):
        self.row("T33", "replay")["proof"] = "C1_USE@K2"
        self.reject_after_rehash("proof T33/replay")

    def test_mandatory_step_names_and_order(self):
        self.row("T33", "replay")["step"] = "later"
        self.reject_after_rehash("mandatory steps")
        self.row("T33", "later")["step"] = "replay"
        self.rows.remove(self.row("T33", "K2"))
        self.rows.append({**self.row("T33"), "step": "K2"})
        self.reject_after_rehash("mandatory steps")

    def test_both_conflict_proofs_and_class_membership_required(self):
        for case in ("T09", "E33", "E34"):
            with self.subTest(case=case):
                row = self.row(case)
                with patch.dict(row, proof=row["proof"].split("+")[0]):
                    self.reject_after_rehash(f"proof {case}")

    def test_proof_description_after_rehash(self):
        self.row("T09")["check"] = "Only the positive evidence is sufficient"
        self.reject_after_rehash("scenario input, reason or check")

    def test_missing_gap_after_rehash(self):
        self.row("T14")["gap"] = "-"
        self.reject_after_rehash("gap T14")

    def test_unknown_version_cannot_suppress_web_search(self):
        self.policy["search"]["reuse"]["source_version"]["UNKNOWN"] = True
        with self.assertRaisesRegex(ValueError, "search reuse"):
            self.validate()

    def test_reuse_cannot_cross_access_scopes(self):
        self.policy["search"]["reuse"]["require_equal"].remove("access_scope")
        with self.assertRaisesRegex(ValueError, "search compatibility"):
            self.validate()

    def test_only_verified_parts_are_reusable(self):
        for case in ("T50", "E41", "E42", "E43", "E45", "E47", "E48"):
            with self.subTest(case=case), patch.dict(self.row(case), dispatch="HOLD_A"):
                with self.assertRaisesRegex(ValueError, f"dispatch {case}"):
                    self.validate()

    def test_quantifier_is_part_of_identity(self):
        self.policy["assertion_key"].remove("quantifier")
        with self.assertRaisesRegex(ValueError, "quantifier domain"):
            self.validate()

    def test_conflict_guard_is_shared(self):
        self.policy["conflict_guard"]["all_arms"] = False
        with self.assertRaisesRegex(ValueError, "conflict guard"):
            self.validate()

    def test_r4_conflict_must_block_both_arms(self):
        for case in ("E57", "E58", "E63"):
            with self.subTest(case=case), patch.dict(self.row(case), b0="MISS"):
                with self.assertRaisesRegex(ValueError, "B0"):
                    self.validate()
            with self.subTest(case=case), patch.dict(self.row(case), proof="POSITIVE+NEGATIVE"):
                self.reject_after_rehash(f"proof {case}")

    def test_month_cannot_be_collapsed_to_its_first_day(self):
        self.policy["time_vectors"]["E04"]["to"] = "2026-09-02T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "calendar interval E04"):
            self.validate()

    def test_interval_crossing_freshness_boundary(self):
        self.policy["time_vectors"]["E53"]["to"] = "2026-09-02T00:00:01Z"
        with self.assertRaisesRegex(ValueError, "freshness E53"):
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

    def test_vhdx_growth_is_required_for_wsl2(self):
        self.plan["environment"]["storage"]["preflight"].remove("docker_vhdx_growth_on_wsl2")
        with self.assertRaisesRegex(ValueError, "load preflight"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
