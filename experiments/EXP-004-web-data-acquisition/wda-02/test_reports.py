"""Regression checks for the published, post-measurement calculations."""
import csv
import json
import unittest
from fixtures import HERE, digest
from report import OUT, REPORT, loads, accepted


@unittest.skipUnless((REPORT/"WDA-02.csv").exists() and (OUT/"pairs.jsonl").exists(),
                     "published paired results required")
class Publication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {x["run"]: x for x in loads(OUT/"measure.jsonl")}
        with (REPORT/"WDA-02.csv").open(encoding="utf-8", newline="") as f:
            cls.rows = list(csv.DictReader(f))

    def test_registration(self):
        original = (HERE/"inputs-registered.json").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(digest(original), "24644bae0f0b4f11681313ebe45bedc58b1e0eddeeb2b3eec385e74cea246838")
        old, now = json.loads(original), json.loads((HERE/"inputs.json").read_bytes())
        self.assertEqual(set(old), set(now))
        self.assertEqual([k for k in old if old[k] != now[k]], ["report.py"])
        source = (HERE/"report.py").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(digest(source.replace(b'(2 if r["graph"].startswith("D3-") else 1)', b"1")),
                         old["report.py"])

    def test_depth_comparison(self):
        self.assertEqual(len(self.rows), 64)
        for row in self.rows:
            current = self.runs[row["pair"]+"-"+row["adapter"]]
            a0 = self.runs[row["pair"]+"-A0"]
            n = len(set(accepted(current))-set(accepted(a0)))
            self.assertEqual(int(row["gain"]), n)
            for key in ("gets", "traffic", "elapsed_us", "cpu_us"):
                value = row["delta_"+key+"_per_new"]
                if n:
                    self.assertEqual(float(value), (current[key]-a0[key])/n)
                else:
                    self.assertEqual(value, "")
            if not row["graph"].startswith("D3-"):
                continue
            if current["depth"] == 2:
                self.assertEqual(row["gain_vs_previous"], "")
                self.assertEqual(row["delta_gets_vs_previous"], "")
            else:
                self.assertEqual(current["depth"], 3)
                twin, = [x for x in self.rows if x["depth"] == "2"
                         and all(row[k] == x[k] for k in ("graph", "adapter", "order"))]
                self.assertEqual(row["gain_vs_previous"], row["gain"])
                self.assertEqual(int(row["delta_gets_vs_previous"]), current["gets"]-int(twin["gets"]))

    def test_handoff(self):
        handoff = loads(OUT/"wda-03.jsonl")
        index = {r["operation_id"]: r for r in handoff}
        self.assertEqual(len(index), 322)
        for x in handoff:
            self.assertEqual(x["rights"], "synthetic_test_only")
            for ref in [x["original"], x["dom"], *x["resources"]]:
                if ref:
                    b = (HERE/ref["ref"]).read_bytes()
                    self.assertEqual((len(b), digest(b)), (ref["bytes"], ref["sha256"]))
            if x["parent"]:
                parent = index[x["parent"]["operation_id"]]
                self.assertEqual(parent["run"], x["run"])
                self.assertEqual(parent["depth"]+1, x["depth"])
                self.assertEqual(parent["version_id"], x["parent"]["version_id"])
                self.assertEqual((parent["dom"] or parent["original"])["sha256"], x["parent"]["representation"])
            if x["ready"]:
                self.assertEqual(len(x["resources"]), 1)
                self.assertNotIn(b'id="ready"', (HERE/x["ref"]).read_bytes())
                self.assertIn(b'id="ready"', (HERE/x["dom"]["ref"]).read_bytes())

    def test_archive(self):
        old = HERE/"v020"/"results"
        receipts = loads(old/"attempts.jsonl")
        self.assertEqual((len(receipts), sum(x["gets"] for x in receipts), sum(x["traffic"] for x in receipts)),
                         (75, 319, 178534))
        real = [e["operation_id"] for x in receipts for e in x["origin"]]
        self.assertEqual(real, [e["operation_id"] for x in receipts for e in x["gate"] if e["decision"] == "allow"])
        self.assertFalse(set(real) & {e["operation_id"] for x in self.runs.values() for e in x["origin"]})
        for r in loads(old/"measure.jsonl")[:64]:
            trial = self.runs[r["run"]]
            self.assertEqual((accepted(r), r["gets"], r["stop"]), (accepted(trial), trial["gets"], trial["stop"]))
            for x in r["reads"]:
                self.assertEqual(digest((old/"objects"/x["version"]).read_bytes()), x["version"])


if __name__ == "__main__":
    unittest.main()
