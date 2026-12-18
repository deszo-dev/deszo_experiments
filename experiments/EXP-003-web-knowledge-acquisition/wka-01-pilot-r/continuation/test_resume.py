"""Synthetic continuation controls. No CLI, vault, model, corpus or labels."""

import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import resume as r  # noqa: E402
import run  # noqa: E402
from source import save  # noqa: E402


class ResumeTests(unittest.TestCase):
    def test_partial_group_reuses_c_and_two_singletons(self):
        g = dict(pair=30, order="CA", calls=dict(C=[0], A=list(range(6))))
        done = {"30-A-1", "30-A-2", "30-C-1"}
        self.assertEqual(
            r.remaining([g], done), ["30-A-3", "30-A-4", "30-A-5", "30-A-6"]
        )
        self.assertEqual(r.remaining([g], done | set(r.remaining([g], done))), [])

    def test_h_budget_only_for_whole_groups(self):
        g = dict(tasks=list(range(6)))
        self.assertEqual(r.allocation(g, [], 31)["assigned"], 0)
        self.assertEqual(r.allocation(g, ["identity"], 54)["assigned"], 6)
        self.assertEqual(r.allocation(g, ["identity"], 55)["assigned"], 0)

    def test_weekly_threshold(self):
        with tempfile.TemporaryDirectory() as path, patch.object(run, "THRESHOLD", 90):
            try:
                for quota in (89, 90):
                    run.LOCAL.key = "test"
                    run.LOCAL.folder = Path(path) / str(quota)
                    with patch.object(run, "ORIGINAL_QUOTA", return_value=quota):
                        self.assertEqual(run.metered(None), quota)
                    self.assertEqual(run.PAUSED.is_set(), quota >= 90)
            finally:
                run.PAUSED.clear()

    def test_skip_only_proven_unsent(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            save(path / "planned.json", dict(request="x"))
            job = dict(sha="x")
            self.assertIsNone(r.old_slot("30-A-5", path, job))
            save(
                path / "1/log.json",
                dict(
                    sent=False,
                    completed=False,
                    attempt=1,
                    request_sha="x",
                    status="budget",
                    usage=None,
                    quota=73,
                ),
            )
            save(path / "1/meter.json", dict(used_percent=73))
            save(path / "1/answer", b"")
            self.assertIsNone(r.old_slot("30-A-3", path, job))
            save(path / "reservation.json", dict(request="x"))
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                r.old_slot("30-A-3", path, job)
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                r.old_slot("30-A-5", path, job)

    def test_duplicate_dispatch_invalidates_count(self):
        with tempfile.TemporaryDirectory() as d, patch.object(
            r, "PREVIOUS", Path(d) / "first"
        ), patch.object(r, "LOG", Path(d) / "next"):
            for folder in (r.PREVIOUS, r.LOG):
                save(folder / "30-A-1/1/log.json", dict(sent=True))
            with self.assertRaisesRegex(ValueError, "duplicate delivery"):
                r.status()

    def test_aggregate_status_and_pending(self):
        with tempfile.TemporaryDirectory() as d, patch.object(
            r, "PREVIOUS", Path(d) / "first"
        ), patch.object(r, "LOG", Path(d) / "next"), patch.object(
            run, "PROBE", Path(d) / "synthetic"
        ), patch.object(
            r, "REG", Path(d) / "registration.json"
        ), patch.object(
            r, "SEAL", Path(d) / "seal.json"
        ), patch.object(
            r, "FAILURE", Path(d) / "failure.json"
        ), patch.object(
            run, "FAILURE", Path(d) / "failure.json"
        ), patch.object(
            run, "DIAG", Path(d) / "diagnostic.json"
        ):
            save(r.REG, {})
            for folder, key in ((r.PREVIOUS, "30-A-1"), (r.LOG, "30-A-3")):
                save(folder / key / "reservation.json", {})
                save(
                    folder / key / "1/log.json",
                    dict(sent=True, usage=dict(totalTokens=123), status="ok", quota=77),
                )
            save(
                r.PREVIOUS / "30-A-3/1/log.json",
                dict(sent=False, status="budget", quota=73),
            )
            save(r.LOG / "30-A-4/reservation.json", {})
            out = r.status()
            self.assertEqual(
                (out["calls"], out["attempts"], out["pending"], out["tokens"]),
                (2, 3, 1, 246),
            )
            self.assertEqual(
                (out["weekly_stop"], out["weekly_used"], out["stage"]), (90, 77, "main")
            )

    def test_active_time_not_elapsed_wall_clock(self):
        with tempfile.TemporaryDirectory() as d, patch.object(
            r, "SEG", Path(d)
        ), patch.object(r, "REG", Path(d) / "reg"), patch.object(
            r, "bindings", return_value={}
        ), patch.object(
            r.s, "frozen"
        ), patch.object(
            r, "digest", return_value="h"
        ):
            val = dict(
                parent="h",
                first="h",
                plan="h",
                probe="h",
                sources={},
                time="2026-12-18T12:00:00.000+00:00",
                active_ms=2751119,
            )
            save(r.REG, val)
            stamp = datetime.fromisoformat(r.current(val)["time"])
            self.assertEqual(
                (datetime.fromisoformat(val["time"]) - stamp).total_seconds(), 2751.119
            )
            save(r.SEG / "STOP", b"")
            with self.assertRaisesRegex(ValueError, "stopped"):
                r.current(val)


if __name__ == "__main__":
    unittest.main()
