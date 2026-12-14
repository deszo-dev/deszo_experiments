"""Checks for the review rules. No network or Docker is used."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "iam-01"))
from review import decision
from verify import verify


class EvidenceTests(unittest.TestCase):
    def test_untrusted_html(self):
        first = dict(verdict="FAIL", other_host=200, port_change="200")
        for extra in [{}, dict(verdict="PASS", alternative_success=True)]:
            self.assertEqual(decision("A7", "O06b", first, extra)[0], "BLOCKED")
        explicit = dict(
            verdict="PASS", alternative_success=True, explicit_refusal=True, on_as=True
        )
        self.assertEqual(decision("A7", "O06b", first, explicit)[0], "PASS")

    def test_no_implicit_upgrade(self):
        for first, extra, expected in [
            ("FAIL", "BLOCKED", "FAIL"),
            ("FAIL", "PASS", "BLOCKED"),
            ("PASS", "FAIL", "BLOCKED"),
            ("BLOCKED", "NOT RUN", "BLOCKED"),
            ("BLOCKED", "PASS", "PASS"),
        ]:
            self.assertEqual(
                decision("A1", "O08", dict(verdict=first), dict(verdict=extra))[0],
                expected,
            )
        self.assertEqual(
            decision("A5", "I03", dict(verdict="NOT RUN"), dict(verdict="BLOCKED"))[0],
            "NOT RUN",
        )

    def test_evidence_root(self):
        for name in ["../other", "", "iam01-a6-0123456789/../"]:
            with self.assertRaisesRegex(ValueError, "invalid run name"):
                verify(name)


if __name__ == "__main__":
    unittest.main()
