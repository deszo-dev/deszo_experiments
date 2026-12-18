"""Offline continuation regressions. No private files or live requests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch
from contextlib import ExitStack
import io
import contextlib

import resume as r
from common import save


def old_logs():
    logs = []
    for i in range(r.NEXT):
        kind = "probe" if i < 2 else "controls" if i < 50 else "judge"
        logs.append(
            (
                f"{i:04d}-1",
                dict(
                    index=i,
                    status="ok",
                    sent=True,
                    completed=True,
                    kind=kind,
                    quota=72,
                    usage={"totalTokens": 1_234_421 if not i else 0},
                ),
            )
        )
    logs.append(
        (
            "0193-1",
            dict(
                index=193,
                status="budget",
                sent=False,
                completed=False,
                kind="judge",
                quota=73,
                usage=None,
                errors=[],
                items=[],
                answer_sha=r.sha(b""),
                turn_ms=0,
            ),
        )
    )
    return logs


class ResumeChecks(TestCase):
    def test_original_bound(self):
        r.checked_v1()
        logs = old_logs()
        r.prefix(logs)
        with r.weekly_limit(90):
            logs[9][1]["quota"] = 73
            self.assertRaises(ValueError, r.prefix, logs)
        self.assertEqual(r.isolation.LIMIT, 73)

    def test_uncertain_submission_or_overwrite(self):
        for mutation in (
            {"sent": True},
            {"status": "unknown"},
            {"session_sha": "attempted"},
            {"usage": {"totalTokens": 1}},
        ):
            logs = old_logs()
            logs[-1][1].update(mutation)
            self.assertRaises(ValueError, r.prefix, logs)
        self.assertEqual(r.attempt_key(193, 1), "0193-2")
        self.assertEqual(r.attempt_key(194, 1), "0194-1")

    def test_new_threshold_and_unique_send(self):
        logs = old_logs()
        log = dict(
            index=193, kind="judge", quota=89, sent=True, completed=True, status="ok"
        )
        logs.append(("0193-2", log))
        r.check_tail(logs)
        self.assertRaises(ValueError, r.check_tail, logs + [("0193-3", dict(log))])
        log["quota"] = 90
        self.assertRaises(ValueError, r.check_tail, logs)

    def test_cumulative_guards(self):
        d = r.first.totals(old_logs())
        self.assertIsNone(r.limit_reason(d, 14399))
        self.assertEqual(r.limit_reason(d, 14400), "time")
        self.assertEqual(r.limit_reason(dict(d, sent=825), 0), "calls")
        self.assertEqual(
            r.limit_reason(dict(d, tokens=2499999, missing_usage=1), 0), "tokens"
        )
        self.assertEqual(r.limit_reason(dict(d, tokens=2500000), 0), "tokens")
        d = datetime.now(timezone.utc)
        self.assertEqual(
            r.active(d.isoformat(), (d + timedelta(seconds=123)).isoformat()),
            r.FIRST_SECONDS + 123,
        )

    def test_dry_worker_does_not_repeat_prefix(self):
        with TemporaryDirectory() as folder, ExitStack() as stack:
            base = Path(folder)
            stack.enter_context(
                patch.multiple(
                    r,
                    DIR=base,
                    REG=base / "reg",
                    END=base / "end",
                    live=lambda: None,
                    trusted=lambda p: p,
                )
            )
            stack.enter_context(
                patch.multiple(
                    r.first,
                    START=base / "start",
                    ANS=base / "ans",
                    LOG=base / "log",
                    REGISTER=base / "old",
                    SEAL=base / "sealed",
                    permit=lambda: "grant",
                    queue_data=lambda p: p["input"],
                )
            )
            (base / "log").mkdir()
            save(r.first.REGISTER, dict(fake=True))
            reg = dict(
                base={
                    "files": {"registration.json": r.sha(r.first.REGISTER.read_bytes())}
                },
                grant="grant",
            )
            save(r.REG, reg)
            blocked = b"first unsubmitted reservation"
            save(r.first.START / "0193-1.json", blocked)

            def fake(raw, kind, credit, guard):
                guard()
                return (
                    dict(
                        sent=False,
                        completed=False,
                        status="budget",
                        quota=90,
                        kind=kind,
                        elapsed_ms=5,
                    ),
                    b"",
                )

            stack.enter_context(patch.object(r.isolation, "audit"))
            client = stack.enter_context(
                patch.object(r.isolation, "attempt", side_effect=fake)
            )
            q = [None] * 193 + [
                dict(kind="judge", input="expected", credit=""),
                dict(kind="dev", input="later", credit=""),
            ]
            recorded = [(k, dict(v, session_sha=k)) for k, v in old_logs()]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(r.issue(q, recorded, reg, lambda: 3000), "weekly")
            self.assertEqual(client.call_count, 1)
            self.assertEqual(client.call_args.args[0], "expected")
            self.assertEqual((r.first.START / "0193-1.json").read_bytes(), blocked)
            self.assertEqual(r.read(r.first.LOG / "0193-2.json")["index"], 193)
            self.assertFalse((r.first.START / "0194-1.json").exists())


if __name__ == "__main__":
    main()
