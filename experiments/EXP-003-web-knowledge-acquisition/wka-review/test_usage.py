"""Synthetic accounting regressions, independent of confidential ledgers."""

from unittest import TestCase

from usage import BLIND, CHECK, PILOT, count, validate


def send(session):
    return dict(
        sent=True, completed=True, status="ok", quota=78, session_sha=session,
        config=dict(auth="chatgpt", tools=0), request_sha="example", echo="example",
        usage=dict(inputTokens=24, cachedInputTokens=10, outputTokens=6,
                   reasoningOutputTokens=3, totalTokens=30),
    )


class Accounting(TestCase):
    def test_repeat_is_distinct_and_cache_is_included(self):
        rows = count([(PILOT, "A", "one", 90, send("a")),
                      (PILOT, "H", "one", 90, send("b"))])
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
                       (CHECK, "dev", 6, 90, send("a"))):
            with self.assertRaises(ValueError):
                count([first, second])

    def test_limit_and_partial_receipt(self):
        for event in (dict(send("a"), quota=90), dict(send("b"), completed=False),
                      dict(send("c"), echo="other")):
            with self.assertRaises(ValueError):
                count([(CHECK, "dev", 4, 90, event)])
        with self.assertRaises(ValueError):
            count([(PILOT, "C", "one", 73, send("a"))])
