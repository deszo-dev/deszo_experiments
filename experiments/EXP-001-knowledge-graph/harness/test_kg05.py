"""KG-05 negative controls, runnable without Docker."""

import unittest
from fixtures.scaling import requests, encode, sha
from harness.kg05_review import summary, validate_samples, comparison


class Workload(unittest.TestCase):
    def setUp(self):
        self.data = dict(queries=[dict(id=str(i)) for i in range(12)])
        self.answers = {q["id"]: dict(proof=[q["id"]]) for q in self.data["queries"]}

    def rows(self, spec):
        out = []
        for seq, s in enumerate(spec["schedule"]):
            encoded = encode(
                [self.answers[str((s["start"] + i) % 12)] for i in range(s["width"])]
            )
            us = 10000 if s["kind"] != "sample" else 20
            out.append(
                dict(
                    seq=seq,
                    event="sample",
                    count=s["width"],
                    proofs=s["width"],
                    bytes=len(encoded),
                    answers_sha256=sha(encoded),
                    read_us=us,
                    elapsed_us=us + 1,
                    usage=dict(peak_bytes=50, cpu_us=seq),
                )
            )
        return out

    def test_invalid_width(self):
        for widths in ([], [0], [13], [1, 1]):
            with self.assertRaises(ValueError):
                requests(self.data, widths, "screen", 100)

    def test_warmup_and_restart_are_excluded(self):
        spec = requests(self.data, [1, 10], "confirm", 100)
        rows = self.rows(spec)
        self.assertEqual(len(rows), 1 + 2 * 3 * 130)
        validate_samples(spec, self.answers, rows)
        result = summary(spec, rows, dict(peak_bytes=15))
        self.assertEqual(result["peak_upper_bytes"], 65)
        for cell in result["widths"].values():
            self.assertEqual(
                (cell["median_us"], cell["n"], cell["max_us"]), (21, 300, 21)
            )
            self.assertEqual(cell["trials"], [dict(p50=21, p95=21, p99=21)] * 3)

    def test_incomplete_late_reordered_and_changed_samples_fail(self):
        spec = requests(self.data, [1, 10], "screen", 100)
        rows = self.rows(spec)
        validate_samples(spec, self.answers, rows)
        for mutation in (
            rows[:-1],
            rows[::-1],
            [rows[0] | dict(elapsed_us=100001)] + rows[1:],
            [rows[0] | dict(answers_sha256="0" * 64)] + rows[1:],
        ):
            with self.assertRaises(ValueError):
                validate_samples(spec, self.answers, mutation)

    def test_no_forced_single_crossover(self):
        def arm(values):
            return dict(
                widths={
                    w: dict(min_us=v - 1, median_us=v, max_us=v + 1)
                    for w, v in zip(("1", "4", "10"), values, strict=True)
                }
            )

        arms = {
            engine + suffix: arm(values)
            for engine in ("B2", "B3")
            for suffix, values in (("-B", [7, 7, 7]), ("-T", [4, 8, 6]))
        }
        result = comparison(arms)["B2"]
        self.assertEqual(result["median_changes"], [[1, 4], [4, 10]])
        self.assertTrue(result["points"][1]["ranges_overlap"])
        self.assertFalse(result["points"][0]["ranges_overlap"])


if __name__ == "__main__":
    unittest.main()
