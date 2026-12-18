"""Synthetic continuation tests. No model calls, credentials or corpus."""

import unittest
from unittest.mock import patch
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from pathlib import Path

import resume
from guard import sha, save


def budget():
    return dict(
        sent=False,
        completed=False,
        status="budget",
        failure="budget",
        attempt=119,
        quota=73,
        usage=None,
        messages=0,
        seconds=0,
        items=[],
        events={},
        errors=[],
        answer_sha=sha(b""),
    )


class ResumeTests(unittest.TestCase):
    def test_no_delivery_evidence(self):
        resume.unsent(budget())
        for k, value in dict(
            sent=True,
            usage={},
            attempt=120,
            submitted="unknown",
            session_sha="x",
            events={"turn/started": 1},
            answer_sha=sha(b"body"),
            errors=["timeout"],
        ).items():
            with self.subTest(field=k), self.assertRaises(ValueError):
                resume.unsent(dict(budget(), **{k: value}))

    def test_no_unknown_or_duplicate(self):
        files = resume.expected_index()
        self.assertIn("attempt/116.json", files)
        self.assertNotIn("reserve/116.json", files)
        self.assertFalse(any("117.json" in name for name in files))
        self.assertEqual(len([p for p in files if p.startswith("reserve/")]), 118)
        previous = {p.split("/")[1] for p in files if p.startswith("reserve/")}
        remaining = {
            resume.blind.call_name(i) for i in range(resume.START, resume.blind.CALLS)
        }
        self.assertFalse(previous & remaining)
        self.assertEqual(len(remaining), 248)
        self.assertEqual(len(previous | remaining), 366)

    def test_unknown_quota(self):
        for v in (None, "89", True, -1, 101, float("nan")):
            with self.subTest(value=v), self.assertRaises(ValueError):
                resume.quota_percent(v)
        self.assertLess(resume.quota_percent(89), resume.STOP_AT)
        self.assertEqual(resume.quota_percent(90), resume.STOP_AT)

    def test_active_duration(self):
        elapsed = resume.interval_ms(
            "2026-12-18T11:11:11.724+00:00", "2026-12-18T11:57:55.001+00:00"
        )
        self.assertEqual(elapsed + resume.REMAINING_MS, 7200000)

    def test_original_never_reopened_for_writes(self):
        with TemporaryDirectory() as temp, patch.object(resume, "SEGMENT", Path(temp)):
            with self.assertRaisesRegex(ValueError, "continuation exists"):
                resume.execute()

    def test_continue_at_116_then_stop_before_reserve(self):
        # A synthetic preflight stops before any new session can be billed.
        calls = []

        def one(raw, credit, reserve, attempt):
            calls.append(attempt)
            return dict(budget(), attempt=attempt, quota=90), b""

        transport = SimpleNamespace(one=one, quota=lambda rpc: 90)
        with TemporaryDirectory() as temp:
            old = Path(temp) / "old"
            new = Path(temp) / "new"
            save(old / "canary.json", ["a", "b"])
            reg = dict(code="frozen", stamp="stamp")
            with (
                patch.object(resume, "SEGMENT", new),
                patch.object(resume, "REGISTER", new / "registered.json"),
                patch.object(resume, "END", new / "end.json"),
                patch.object(resume.blind, "RUN", old),
                patch.object(resume, "live"),
                patch.object(resume, "runtime", return_value="frozen"),
                patch.object(resume, "prefix", return_value=(reg, [None] * 364, set())),
                patch.object(resume.blind, "adapter", return_value=transport),
                patch.object(resume.blind, "inventory", return_value=("stamp", [])),
                patch.object(resume.blind, "get_packet", return_value=(b"test", "")),
                patch.object(
                    resume,
                    "bound_event",
                    return_value=(dict(budget(), attempt=120, quota=90), "lock"),
                ),
            ):
                resume.execute()
                self.assertEqual(calls, [120])
                self.assertTrue((new / "attempt" / "116.json").is_file())
                self.assertFalse((new / "reserve").exists())
                self.assertEqual(transport.WEEK_STOP, 90)
                self.assertEqual(resume.read(new / "end.json")["reason"], "budget")
                self.assertEqual(len(list(old.iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
