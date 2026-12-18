"""Synthetic regression cases for scoring, concealment, and family aggregation."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import metrics as m
import private
import derive
import handoff
from test_repeat import example
from evaluate import locate, representation


def example_row():
    req, answer = example()
    req["version"] = "example-original-version"
    req["tasks"][0]["id"] = answer["id"] = "example-original-task"
    labels = {
        b["id"]: "example-original-block-" + str(i) for i, b in enumerate(req["blocks"])
    }
    for block in req["blocks"]:
        block["id"] = labels[block["id"]]
    for evidence in answer["evidence"]:
        evidence["block"] = labels[evidence["block"]]
    rep = private.sha(representation(req))
    hits = locate(req, dict(answers=[answer], version=req["version"]), rep)[
        answer["id"]
    ]
    task = req["tasks"][0]
    req["tasks"].append(dict(id="second", requirement="second"))
    return dict(
        answer=answer,
        req=req,
        task=task,
        loc=hits,
        sha=rep,
        credit="",
        gold="blocked",
        flags=["blocked"],
    )


class Results(unittest.TestCase):
    def test_utf8_framing(self):
        originals = [{"q": 'текст } [ { "', "next": [{"key": "a\\b"}]}, {}]
        data = private.dump(originals)
        self.assertEqual(list(map(json.loads, private.objects(data))), originals)
        with self.assertRaises(ValueError):
            list(private.objects(data[:-2]))

    def test_source_preserved_and_dispatch_isolated(self):
        row = example_row()
        original = deepcopy(row)
        first, raw = handoff.project(row, b"a" * 32, "A")
        second, other = handoff.project(row, b"a" * 32, "C")
        self.assertNotEqual(first, second)
        self.assertNotEqual(raw, other)
        self.assertEqual(row, original)
        self.assertNotIn(b"blocked", raw)
        self.assertNotIn(b"example-original-", raw)
        self.assertNotIn(b"second", raw)
        packet = json.loads(raw)
        self.assertEqual(len(packet["request"]["tasks"]), 1)
        self.assertEqual(len(packet["spans"]), len(row["loc"]))
        self.assertEqual(packet["candidate"]["id"], packet["request"]["tasks"][0]["id"])

    def test_reject_changed_locator(self):
        row = example_row()
        row["loc"][0]["source"][0] += 1
        with self.assertRaisesRegex(ValueError, "locator drift"):
            handoff.project(row, b"a" * 32, "A")

    def test_reject_auxiliary_data(self):
        row = example_row()
        row["answer"]["reason"] = r"C:\private\test"
        with self.assertRaisesRegex(ValueError, "auxiliary data"):
            handoff.project(row, b"a" * 32, "A")

    def test_stop_handoff(self):
        with tempfile.TemporaryDirectory() as d, patch.object(
            handoff, "PACKAGE", Path(d)
        ), patch.object(handoff, "EVAL", Path(d)):
            handoff.storage()
            (Path(d) / "REVOKED").touch()
            with self.assertRaises(ValueError):
                handoff.storage()

    def test_unique_fact_not_number_of_mentions(self):
        yes = dict(truth="a", found="a", proved=True)
        wrong = dict(truth="b", found="b", proved=False)
        c, keys = derive.fact_keys([yes, yes, wrong], "proved")
        self.assertEqual(keys, {"a"})
        self.assertEqual(c, dict(tp=1, fp=1, fn=1, duplicates=1, direct=3))

    def test_false_positive_and_lost_answer(self):
        x = dict(
            expected="insufficient", prediction="insufficient", truth=None, proved=True
        )
        y = dict(x, prediction="supported", proved=False)
        self.assertEqual(derive.delta([x], [y]), dict(won=0, lost=1, new_false=1))
        self.assertEqual(derive.delta([x, y], [y, x]), dict(won=1, lost=1, new_false=1))

    def test_H_replaces_every_answer_or_reuses_C(self):
        def result(i):
            return dict(scores={"strict": i})

        group = {"modes": dict(C={"x": result(1), "y": result(2)})}
        self.assertEqual(derive.answers(group, "H", "strict"), [1, 2])
        group["modes"]["H"] = {"x": result(3), "y": result(4)}
        self.assertEqual(derive.answers(group, "H", "strict"), [3, 4])

    def test_zero_denominators(self):
        self.assertIsNone(m.ratio(0, 0))
        self.assertEqual(m.ratio(0, 2), 0)
        self.assertIsNone(m.rates(dict(tp=0, fp=0, fn=1))["precision"])
        self.assertEqual(
            m.bounds([1] * 998 + [None]), dict(valid=998, lo=None, hi=None)
        )

    def test_bootstrap_indices_and_bounds(self):
        sample = list(m.indices(4))
        self.assertEqual(len(sample), 999)
        self.assertEqual(sample, list(m.indices(4)))
        self.assertTrue(any(len(set(draw)) < 4 for draw in sample))
        self.assertEqual(
            m.bounds(list(reversed(range(999)))), dict(valid=999, lo=24, hi=973)
        )

    def test_same_family_repeated_as_unit(self):
        def item(n):
            return dict(
                family=5,
                n=n,
                views={"strict": {"sides": {k: dict(correct=n) for k in m.MODES}}},
                costs={
                    k: dict(tokens=n * (2 if k == "A" else 1), process_ms=n, turn_ms=n)
                    for k in m.MODES
                },
            )

        facts = {
            5: dict(
                strict={
                    "proved": {"sides": {k: dict(tp=1, fp=0, fn=0) for k in m.MODES}}
                }
            )
        }
        result = m.interval([item(2), item(5)], facts)
        rate = next(
            row
            for row in result
            if row["pair"] == "AC" and row["metric"] == "token_saving"
        )
        self.assertEqual((rate["point"], rate["lo"], rate["hi"]), (0.5, 0.5, 0.5))

    def test_append_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sealed"
            private.attest(path, b"x", True)
            with self.assertRaisesRegex(ValueError, "changed artifact"):
                private.attest(path, b"y", True)
            self.assertEqual(path.read_bytes(), b"x")


if __name__ == "__main__":
    unittest.main()
