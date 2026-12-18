"""Offline tests for the final fixed suffix. No model calls or private data."""

import contextlib
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch

import finish as f
from common import save


def preflight(**changes):
    r = dict(
        index=385,
        kind="dev",
        sent=False,
        completed=False,
        turn_ms=0,
        usage=None,
        items=[],
        events={},
        answer_sha=f.sha(b""),
        status="meter",
        errors=["RuntimeError"],
        elapsed_ms=12,
        started="2026-12-18T10:00:00+00:00",
        ended="2026-12-18T10:00:01+00:00",
    )
    return dict(r, **changes)


def successful(**changes):
    return dict(
        preflight(
            status="ok",
            sent=True,
            completed=True,
            turn_ms=100,
            usage={"totalTokens": 12},
            submitted="2026-12-18T10:00:12+00:00",
            started="2026-12-18T10:00:11+00:00",
            ended="2026-12-18T10:00:13+00:00",
            session_sha="test",
            errors=[],
            quota=89,
        ),
        **changes
    )


class FinishChecks(TestCase):
    def test_time_and_tokens_no_longer_stop_the_queue(self):
        f.origins()
        self.assertEqual(f.SIZE - f.NEXT, 368)
        self.assertEqual(f.WEEK, 90)
        self.assertEqual(f.isolation.t.TIMEOUT, 240)

    def test_preflight_only(self):
        for status in ("incomplete", "meter", "setup", "timeout"):
            self.assertTrue(f.retryable(preflight(status=status)))
        for change in [
            dict(sent=True),
            dict(usage={}),
            dict(items=["userMessage"]),
            dict(errors=["ValueError"]),
            dict(status="isolation"),
            dict(session_sha="uncertain"),
            dict(status="budget"),
            dict(quota=90),
            dict(status="unknown"),
            dict(submitted="uncertain"),
            dict(answer_sha="changed"),
        ]:
            self.assertFalse(f.retryable(preflight(**change)), change)

    def test_backoff_and_issuance(self):
        rows = [("0385-1", preflight()), ("0385-2", successful())]
        self.assertEqual(f.check_tail(rows), 386)
        self.assertRaises(ValueError, f.check_tail, rows + [("0385-3", successful())])
        self.assertRaises(ValueError, f.check_tail, [("0385-1", successful(quota=90))])
        self.assertRaises(
            ValueError,
            f.check_tail,
            [rows[0], ("0385-2", successful(started="2026-12-18T10:00:05+00:00"))],
        )
        self.assertRaises(
            ValueError, f.check_tail, [("0385-1", preflight(sent=True)), rows[1]]
        )

    def test_worker_starts_only_at_385_with_prior_spend(self):
        with TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            p = Path(folder)
            stack.enter_context(
                patch.multiple(
                    f,
                    DIR=p,
                    REG=p / "reg",
                    END=p / "end",
                    live=lambda: None,
                    stopped=lambda: False,
                    trusted=lambda path: path,
                    SIZE=386,
                )
            )
            stack.enter_context(
                patch.multiple(
                    f.pilot,
                    START=p / "start",
                    ANS=p / "ans",
                    LOG=p / "log",
                    REGISTER=p / "old",
                    SEAL=p / "sealed",
                    QUEUE=p / "queue",
                    permit=lambda: "grant",
                    queue_data=lambda j: j["input"],
                )
            )
            (p / "log").mkdir()
            save(p / "old", dict(fake=True))
            save(p / "queue", dict(fake=True))
            reg = dict(
                base=dict(
                    base=f.sha((p / "old").read_bytes()),
                    queue=f.sha((p / "queue").read_bytes()),
                ),
                grant="grant",
            )
            save(f.REG, reg)
            records = [
                (
                    "0384-1",
                    successful(
                        index=384, session_sha="prior", usage={"totalTokens": 2506054}
                    ),
                )
            ]
            q = [None] * 385 + [dict(kind="dev", credit="", input="expected")]

            def fake(raw, kind, credit, guard):
                guard()
                return (
                    (preflight(), b"")
                    if len(records) == 1
                    else (successful(), b"response")
                )

            stack.enter_context(patch.object(f.isolation, "audit"))
            wait = stack.enter_context(patch.object(f, "pause"))
            transport = stack.enter_context(
                patch.object(f.isolation, "attempt", side_effect=fake)
            )
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(f.issue(q, records, reg), "complete")
            wait.assert_called_once_with(10)
            self.assertEqual(transport.call_count, 2)
            self.assertEqual(f.check_tail(records[1:]), 386)
            self.assertFalse((p / "start" / "0384-1.json").exists())
            self.assertTrue((p / "start" / "0385-2.json").exists())

    def test_stop_during_wait(self):
        with patch.object(f, "live"), patch.object(
            f, "stopped", return_value=True
        ), patch.object(f.time, "sleep") as wait:
            self.assertRaises(ValueError, f.pause, 10)
            wait.assert_not_called()


if __name__ == "__main__":
    main()
