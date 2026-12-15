"""Derivation and tamper checks use only controlled inputs and in-memory events."""

import unittest
from copy import deepcopy
from unittest.mock import patch
from pathlib import Path
import measure

from common import digest, encode, sha
import episodes
import source
from test_independent import _frames


class Research(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items, cls.refs = source.synthetic()
        cls.spec = source.timeline(cls.items, cls.refs) | dict(arm="A4")
        cls.events = _frames(cls.spec)
        cls.usage, _ = episodes.summary(cls.spec, cls.events, cls.refs, None)
        cls.job = dict(
            profile="observed", trial=1, arm="A4", sha256=sha(encode(cls.spec) + b"\n")
        )
        cls.parts = ["controlled"] * len(cls.items)

    def collect(self, **overrides):
        args = dict(
            job=self.job,
            spec=self.spec,
            events=self.events,
            items=self.items,
            receipts=self.refs,
            partitions=self.parts,
            usage=self.usage,
            link="a" * 64,
        )
        return list(episodes.records(**(args | overrides)))

    def test_one_per_research(self):
        left = self.collect()
        right = self.collect(job=self.job | dict(trial=2))
        self.assertEqual(len({x["research_id"] for x in left}), 140)
        self.assertEqual(len({x["id"] for x in left + right}), 280)
        for row, other in zip(left, right, strict=True):
            body = {
                k: v
                for k, v in episodes.validate(row).items()
                if k not in ("id", "trial")
            }
            self.assertEqual(row["id"], digest([1, body]))
            self.assertEqual(other["id"], digest([2, body]))
        self.assertEqual(
            [(x["final_snapshot"]) for x in left[:-1]],
            [x["initial_snapshot"] for x in left[1:]],
        )
        summary = episodes.accumulate(left)["controlled"]
        self.assertEqual((summary["requirements"], summary["sent"]), (220, 166))
        for q in (
            q for entry in left for q in entry["requirements"] if not q["usage"]["sent"]
        ):
            self.assertTrue(
                all(q[k] is None for k in ("delivery", "source", "request", "response"))
            )

    def test_reject_misbound_step(self):
        for field in ("subject_id", "id", "as_of"):
            with self.subTest(field=field), self.assertRaisesRegex(
                ValueError, "binding"
            ):
                spec = deepcopy(self.spec)
                spec["steps"][0]["q"][field] = "wrong"
                self.collect(spec=spec)
        events = deepcopy(self.events)
        events[0]["record"]["after"]["snapshot"] = "K3"
        with self.assertRaisesRegex(ValueError, "decision binding"):
            self.collect(events=events)
        with self.assertRaisesRegex(ValueError, "research binding"):
            self.collect(receipts=self.refs[::-1])

    def test_deliveries(self):
        bad = deepcopy(self.events)
        bad[0]["record"]["delivery"]["position"] += 1
        with self.assertRaisesRegex(ValueError, "delivery binding"):
            self.collect(events=bad)
        bad[0]["record"]["delivery"] = None
        with self.assertRaisesRegex(ValueError, "causal delivery"):
            self.collect(events=bad)

    def test_mixed_repeated_or_truncated(self):
        with self.assertRaisesRegex(ValueError, "trajectory shape"):
            self.collect(events=self.events[:-1])
        parts = self.parts[:]
        parts[40] = "held_out"
        with self.assertRaisesRegex(ValueError, "split or duplicate"):
            self.collect(partitions=parts)
        items = self.items[:]
        items[3] = items[3] | dict(research_id=items[0]["research_id"])
        with self.assertRaisesRegex(ValueError, "split or duplicate"):
            self.collect(items=items)

    def test_recomputed_package_rejects_changed_output(self):
        folder = Path("control-750b9123660d")
        published = dict(run=folder.name, output_sha256=digest({"observed": 1}))
        with patch.object(
            measure, "evaluate", return_value={"observed": 0}
        ), patch.object(
            measure, "verify_run", return_value=published
        ), self.assertRaisesRegex(
            ValueError, "sealed run"
        ):
            measure.check_run(folder)
