"""Score and handoff adversarial cases, stdlib only, open material only."""

import unittest
from copy import deepcopy
from unittest.mock import patch

import score
from common import ROOT, lines, load, offline
from packet import fetch


class ScoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = ROOT / "dev"
        cls.gold = load(ROOT / "open/gold.json")
        cls.manifest = load(ROOT / "open/manifest.json")
        cls.tpl = {
            t: load(ROOT / "templates" / (t + ".json")) for t in ("both", "initial")
        }
        cls.ops = lines(cls.dev / "operations.jsonl")
        cls.answers = load(cls.dev / "answers.json.gz")
        cls.op = next(
            r for r in cls.ops if r["id"] == "O1-html" and r["profile"] == "E00"
        )
        cls.data = cls.answers[cls.op["index"]]
        cls.packet = fetch(cls.dev, cls.op["address"])

    def evaluate(self):
        return score.evaluate(self.dev, self.gold, self.manifest, self.tpl)

    def score_rows(self, rows):
        return score.version(
            self.gold["O1-html"],
            self.packet,
            {"full": {"rows": rows}},
            self.tpl["both"],
            self.op,
            True,
        )

    def test_silence_is_not_a_refusal(self):
        s = self.score_rows([])
        self.assertEqual((s["silent"], s["correct_refusals"]), (4, 0))
        self.assertEqual(s["stats"]["B"]["observation"], dict(tp=0, fp=0, fn=8))

    def test_spurious_and_duplicate(self):
        rows = self.data["full"]["rows"]
        extra = deepcopy(rows[0])
        extra["fields"]["year"]["value"] = 1990
        for result in (rows + [extra], [extra] + rows):
            detail = self.score_rows(result)
            self.assertEqual(
                detail["stats"]["B"]["observation"], dict(tp=8, fp=1, fn=0)
            )
            self.assertEqual(detail["wrong_auto"], 1)

    def test_omission(self):
        with patch(
            "score.lines",
            side_effect=lambda p: (
                lines(p)[:-1] if p.name == "operations.jsonl" else lines(p)
            ),
        ):
            with self.assertRaisesRegex(ValueError, "missing_profile"):
                self.evaluate()

    def test_phases_and_common_domain(self):
        checks = lines(self.dev / "reopen.jsonl")
        checks[self.op["index"]]["reopened"]["extend"]["sha256"] = "bad"
        with patch(
            "score.lines",
            side_effect=lambda p: checks if p.name == "reopen.jsonl" else lines(p),
        ):
            report = self.evaluate()
        html = report[self.op["index"]]
        self.assertFalse(html["expanded"])
        self.assertFalse(html["audit"])
        self.assertEqual(html["stats"]["B"]["observation"]["tp"], 8)
        self.assertEqual(
            sum(r["digital_part"]["positives"] for r in report if "digital_part" in r),
            21,
        )
        self.assertEqual(
            sum(
                r["positives"]
                for r in report
                if r["kind"] == "mixed" and r["profile"] == "E03"
            ),
            21,
        )

    def test_network(self):
        ops = deepcopy(self.ops)
        ops[0]["extract"]["denied"] = ["socket.connect"]
        with patch(
            "score.lines",
            side_effect=lambda p: ops if p.name == "operations.jsonl" else lines(p),
        ):
            with self.assertRaisesRegex(ValueError, "job_safety"):
                self.evaluate()


if __name__ == "__main__":
    offline()
    unittest.main()
