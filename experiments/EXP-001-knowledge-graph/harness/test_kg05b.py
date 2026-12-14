"""Invariants for the grouped read and its independent replay."""

import json
import unittest
import subprocess
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
from harness import kg05b, kg05b_stack as stack
from copy import deepcopy
from fixtures import scaling
from harness import kg05_review as audit, kg05b_review as check, kg05b_data as data


class Grouped(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.gold, cls.fixture, cls.proofs = data.prepare(10000, False)

    def test_legacy_answers_and_bad_witness(self):
        answers = json.loads((check.BASE / "answers.json").read_bytes())
        audit.verify_answers(b"", self.gold, answers, self.proofs)
        original = json.loads((check.BASE / "run.json").read_bytes())
        self.assertEqual(self.fixture["records"], original["fixture"]["records"])
        first = next(v for v in answers.values() if v["proof"])
        forged = deepcopy(first)
        forged["proof"][0]["origin"] = "other"
        forged["id"] = audit.sha(
            audit.encode({k: v for k, v in forged.items() if k != "id"})
        )
        with self.assertRaisesRegex(ValueError, "broken proof chain"):
            audit.verify_answers(
                b"", self.gold, {forged["requirement"]: forged}, self.proofs
            )

    def test_spool(self):
        with TemporaryDirectory() as d:
            stream, manifest, oracle = [
                Path(d) / name for name in ("source", "fixture", "oracle")
            ]
            kg05b.spool(10000, False, stream, manifest, oracle)
            self.assertEqual(json.loads(manifest.read_bytes()), self.fixture)
            self.assertEqual(
                kg05b.restore(oracle, self.fixture), (self.base, self.gold, self.proofs)
            )
            self.assertEqual(
                audit.sha(stream.read_bytes()), self.fixture["input_sha256"]
            )

    @patch.object(stack, "guest_stats", return_value=["fresh"])
    @patch.object(stack.env, "WINDOWS", True)
    @patch.object(stack.time, "sleep")
    def test_probe(self, sleep, stats):
        fail = subprocess.CalledProcessError(1, ("docker",))
        with patch.object(stack.env, "resources", side_effect=[fail, {"fresh": True}]):
            self.assertEqual(stack.resources(), {"fresh": True})
            sleep.assert_called_once_with(1)
            self.assertEqual(stats.call_count, 2)
        with patch.object(stack.env, "resources", side_effect=fail) as probe:
            with self.assertRaises(subprocess.CalledProcessError):
                stack.resources()
            self.assertEqual(probe.call_count, 3)
        with patch.object(stack.env, "resources", side_effect=RuntimeError) as probe:
            with self.assertRaises(RuntimeError):
                stack.resources()
            self.assertEqual(probe.call_count, 1)

    def test_schedule(self):
        spec = data.requests(self.base, False, [1, 10, 100])
        self.assertEqual(len(check.subset(spec, self.gold)), 400)
        for width in spec["widths"]:
            samples = [
                s
                for s in spec["schedule"]
                if s["kind"] == "sample" and s["width"] == width
            ]
            self.assertEqual(
                len({(s["start"] + j) % 400 for s in samples for j in range(width)}),
                3 * width,
            )
        for c in (1, 4, 8):
            for t in (1, 2, 3):
                spec = data.requests(self.base, True, [1], c, t)
                self.assertEqual(
                    [s["kind"] for s in spec["schedule"]],
                    ["restart"] + ["warmup"] * 30 + ["sample"] * 100,
                )
                self.assertEqual(
                    {(s["trial"], s["width"]) for s in spec["schedule"]}, {(t, c)}
                )
        with self.assertRaises(ValueError):
            data.requests(self.base, True, [1, 10], 4, 1)
        self.assertEqual(len(list(check.jobs("confirm", "B1-C"))), 18)

    def test_branched(self):
        k, last, rows = next(scaling.chunks(10000, True))
        self.assertEqual((k, last), (1, False))
        self.assertEqual(len(rows["relations"]), 108)
        self.assertEqual(sum(x["src"] == "class:level8" for x in rows["relations"]), 41)
        self.assertEqual(
            [len(rows[x]) for x in ("events", "attempts", "certificates")], [10] * 3
        )

    def test_load_binds_the_entire_stream(self):
        f = self.fixture
        rows = [
            dict(event="chunk", sequence=i, write_us=1, **p)
            for i, p in enumerate(f["parts"])
        ]
        rows.append(dict(event="loaded", counts=f["counts"], stream_us=10))
        check.validate_load("B1", f, rows)
        rows[0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "chunk identity"):
            check.validate_load("B1", f, rows)

    def test_percentiles(self):
        self.assertEqual(check.percentiles(range(1, 101)), dict(p50=50, p95=95, p99=99))
