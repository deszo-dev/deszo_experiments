"""Synthetic only. No user settings, CLI, snapshots, server, files outside repository or DNS."""

import unittest
from unittest.mock import patch

from core import (
    CASES,
    CFG,
    candidates,
    clean,
    features,
    jobs,
    payload,
    projection,
    search_state,
    unique_charges,
    valid_url,
    validate,
)


class Core(unittest.TestCase):
    def setUp(self):
        self.case = CASES["T01"]
        self.items = projection(
            self.case,
            [
                dict(url=u)
                for u in [
                    "https://example.com/a",
                    "https://energomera.ru/B#here",
                    "https://ENERGOMERA.ru:443/B",
                    "https://energomera.ru/b",
                    "https://energomera.ru/z",
                ]
            ],
        )
        self.f = features(self.case, self.items)

    def test_before_after(self):
        self.assertEqual([x["pos"] for x in candidates(self.f, "main", "U1")[:3]], [1, 2, 4])
        self.assertEqual([x["pos"] for x in candidates(self.f, "main", "U2")[:3]], [2, 4, 5])
        self.assertFalse(self.f[0]["permitted"])
        self.assertEqual(self.f[2]["first"], 2)
        self.assertEqual(self.f[3]["unique"], 3)

    def test_normalize(self):
        self.assertNotEqual(clean("https://a.com/B?x=1"), clean("https://a.com/b?x=1"))
        self.assertNotEqual(clean("https://a.com/B?x=1"), clean("https://a.com/B?x=2"))
        self.assertFalse(valid_url("https://energomera.ru.bad/a", self.case))
        self.assertFalse(valid_url("https://foo@energomera.ru/a", self.case))
        self.assertFalse(valid_url("https://energomera.ru/a?token=test", self.case))

    def test_empty(self):
        self.assertEqual(candidates([], "main", "U4"), [])
        self.assertEqual(validate('{"ids":[]}', []), ("abstained", []))
        self.assertEqual(
            search_state("ok", [dict(type="search", queries=["q"], results=[], error=False)], "q"), "empty"
        )

    def test_bad_id(self):
        for result, expected in [
            ('{"ids":["b"]}', "unknown_id"),
            ('{"ids":["a","a"]}', "duplicate_id"),
            ('{"ids":["a","b","c","d"]}', "too_many"),
            ("xx", "invalid_json"),
            ("{}", "invalid_shape"),
        ]:
            self.assertEqual(validate(result, ["a"]), (expected, []))

    def test_missing(self):
        self.assertIsNone(self.f[1]["snippet_hash"])
        self.assertIsInstance(self.f[1]["s4"], int)
        self.assertIsNone(projection(self.case, [{}])[0]["id"])

    def test_tool_failure_despite_process_success(self):
        e = dict(type="search", queries=["q"], results=[{"url": "https://x.org/"}], error=True)
        self.assertEqual(search_state("ok", [e], "q"), "tool_error")
        self.assertEqual(search_state("ok", [], "q"), "no_event")
        self.assertEqual(search_state("ok", [dict(e, error=False, queries=["r"])], "q"), "off_query")

    def test_ledger(self):
        self.assertEqual(sum(unique_charges({"a": 4, "b": 9}, [["a"], ["a", "b"]])), 13)

    def test_fields_and_depth(self):
        xs = projection(self.case, [dict(url=f"https://energomera.ru/{i}", title="test") for i in range(15)])
        a, v = payload(self.case, xs, "main", "U5")
        b, w = payload(self.case, xs, "main", "U6")
        self.assertEqual((len(v), len(w)), (10, CFG["M"]))
        self.assertNotIn('s4"', b)
        self.assertNotIn('"oracle"', a)
        self.assertEqual(len(payload(self.case, xs, "full", "U5")[1]), 15)

    def test_blind(self):
        import socket
        from pathlib import Path

        with (
            patch.object(Path, "home", side_effect=AssertionError),
            patch.object(socket, "getaddrinfo", side_effect=AssertionError),
        ):
            for u in ["U1", "U2", "U3", "U4", "U5", "U6"]:
                s, x = payload(CASES["A2"], self.items, "main", u)
                self.assertNotIn("nist.gov", s)
            self.assertEqual(len(set(jobs())), 342)

    def test_version(self):
        xs = projection(
            CASES["A1"],
            [
                dict(url="https://debian.org/a", title="Договор 1.1"),
                dict(url="https://debian.org/b", title="Договор 1.2"),
            ],
        )
        self.assertEqual(payload(CASES["A1"], xs, "main", "U4")[1][0]["pos"], 2)


if __name__ == "__main__":
    unittest.main()
