"""Synthetic accounting regressions, independent of confidential ledgers."""

from collections import Counter
from unittest import TestCase
from unittest.mock import patch

from usage import BLIND, CHECK, PILOT, PLAN, count, reconcile, validate


def send(session):
    return dict(
        sent=True, completed=True, status="ok", quota=78, session_sha=session,
        config=dict(auth="chatgpt", tools=0), request_sha="example", echo="example",
        usage=dict(inputTokens=24, cachedInputTokens=10, outputTokens=6,
                   reasoningOutputTokens=3, totalTokens=30),
    )


class Accounting(TestCase):
    def test_repeat_is_distinct_and_cache_is_included(self):
        rows = count([(PILOT, "A", "01-A-1", 90, send("a")),
                      (PILOT, "H", "01-H-1", 90, send("b"))])
        self.assertEqual(sum(r["tokens"] for r in rows.values()), 60)
        self.assertEqual(sum(r["cached"] for r in rows.values()), 20)
        self.assertEqual(sum(r["reasoning"] for r in rows.values()), 6)

    def test_preflight_is_not_a_call(self):
        stop = dict(sent=False, completed=False, usage=None)
        rows = count([(BLIND, "dev", 5, 73, stop), (BLIND, "dev", 5, 90, send("x"))])
        row = rows[BLIND, "dev"]
        self.assertEqual((row["calls"], row["attempts"], row["tokens"]), (1, 2, 30))
        with self.assertRaises(ValueError):
            count([(BLIND, "dev", 5, 73, dict(stop, submitted="unknown"))])
        with self.assertRaises(ValueError):
            validate(rows)

    def test_repeated_slot_and_shared_session(self):
        first = (BLIND, "dev", 5, 90, send("a"))
        for second in ((BLIND, "dev", 5, 90, send("b")),
                       (CHECK, "dev", 206, 90, send("a"))):
            with self.assertRaises(ValueError):
                count([first, second])

    def test_limit_and_partial_receipt(self):
        for event in (dict(send("a"), quota=90), dict(send("b"), completed=False),
                      dict(send("c"), echo="other"), dict(send("d"), request_sha="", echo="")):
            with self.assertRaises(ValueError):
                count([(CHECK, "dev", 205, 90, event)])
        with self.assertRaises(ValueError):
            count([(PILOT, "C", "01-C-1", 73, send("a"))])

    def test_out_of_range_and_wrong_stage(self):
        for key in ((PILOT, "C", "01-C-2"), (PILOT, "A", "01-H-2"),
                    (BLIND, "dev", 364), (CHECK, "judge", 205), (CHECK, "dev", 753)):
            with self.assertRaises(ValueError):
                count([(*key, 90, send("a"))])

    def test_compare_physical_and_strategy_totals(self):
        one = dict(attempts=1, calls=1, input=23, cached=3, output=7, tokens=30)
        pilot = dict(split="plan", series="FI", view="strict")
        tables = {
            "WKA-01-PILOT-R-start.csv": [dict(one, stage="probe", sent=1)],
            "WKA-01-PILOT-R-final.csv": [
                dict(pilot, mode=mode, **{k: v * (2 if mode == "H" else 1) for k, v in one.items()})
                for mode in "ACH"
            ],
            "WKA-01D-costs.csv": [
                dict(arm=arm, input_tokens=23, cached=3, output_tokens=7, total=30, calls=1, attempts=1)
                for arm in ("probe", "original")
            ],
            "WKA-02-operations.csv": [
                dict(one, phase=phase) for phase in ("probe", "controls", "judge", "dev")
            ],
        }
        rows = {k: Counter(one) for k in PLAN}
        with patch("usage.table", side_effect=tables.__getitem__):
            reconcile(rows)
            rows[PILOT, "H"].update(rows[PILOT, "C"])
            with self.assertRaises(ValueError):
                reconcile(rows)
