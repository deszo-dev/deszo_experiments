"""Offline checks. All assessment calls use calibration cases only."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from adjudicate import (
    REVIEWS,
    adjudicate,
    blind,
    differences,
    import_labels,
    read_rows,
    subset,
)
from audit import binding, expected, verify
from compare import build, evaluate, execute, paired, score
from corpus import HERE, encode, immutable, jsonl, records, sha


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = blind("calibration")
        cls.labels = import_labels(REVIEWS / "calibration.jsonl", cls.cases)

    def test_separate_splits(self):
        manifest = json.loads((HERE / "preregistered.json").read_bytes())
        a, b = (manifest["splits"][name] for name in ("calibration", "held"))
        for key in ("branches", "wording_families"):
            self.assertTrue(set(a[key]).isdisjoint(b[key]))
        held = blind("held")
        self.assertTrue(set(self.cases).isdisjoint(held))

        def entity_ids(rows):
            return {e["id"] for c in rows.values() for e in c["tables"]["entities"]}

        self.assertTrue(entity_ids(held).isdisjoint(entity_ids(self.cases)))
        self.assertEqual(len(subset(held, "strict")), 333)
        self.assertEqual(len(subset(held, "all")), 336)
        self.assertEqual(set(a["domains"].values()), {24})
        self.assertEqual(set(b["domains"].values()), {56})

    def test_bad_imports(self):
        key = next(iter(self.labels))
        label = self.labels[key]
        with TemporaryDirectory(dir=HERE) as d:
            path = Path(d) / "label.jsonl"
            for data in (
                b"",
                jsonl([label, label]),
                b'{"case_id":"x","case_id":"x"}\n',
            ):
                with self.subTest(data=data[:30]), self.assertRaises(ValueError):
                    path.write_bytes(data)
                    import_labels(path, self.cases)
            path.write_bytes(jsonl([label]))
            self.assertEqual(read_rows(path)[key], label)
            with self.assertRaises(ValueError):
                immutable(path, b"replacement")
        for changes in (
            dict(proof=["absent"]),
            dict(case_id="other"),
            dict(rationale=""),
            dict(need_search=0),
            dict(unknown=True),
            dict(deficit=-1),
            dict(edges=["forged"]),
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                binding(self.cases[key], label | changes)

    def test_disagreement_requires_explanation(self):
        first = self.labels
        key = next(iter(first))
        second = deepcopy(first)
        second[key]["rationale"] = "A separate explanation"
        passes = {"one": first, "two": second}
        self.assertEqual(differences(passes), {})
        second[key]["reason"] = "OTHER"
        conflicts = differences(passes)
        self.assertEqual(conflicts[key]["fields"], ["reason"])
        args = self.cases, passes, conflicts
        with self.assertRaises(ValueError):
            adjudicate(*args, {})
        choice = dict(
            case_id=key,
            method="documented_agreement",
            justification="",
            label=first[key],
        )
        with self.assertRaises(ValueError):
            adjudicate(*args, {key: choice})
        choice["justification"] = "Test resolution of the deliberately changed reason"
        self.assertEqual(adjudicate(*args, {key: choice}), first)

    def test_paired_denominators(self):
        gold = {
            i: dict(domain="demo", branch="demo", expected=dict(need_search=i == 4))
            for i in range(5)
        }
        pairs = {i: dict(B0=i == 0, B1=i > 0) for i in range(5)}
        lift = paired(gold, pairs)
        self.assertEqual(
            (lift["denominator"], lift["n01"], lift["n10"], lift["recall_gain_pp"]),
            (4, 3, 1, 50),
        )
        self.assertEqual(lift["paired_cluster_bootstrap95_pp"], [50, 50])


class CalibrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = blind("calibration")
        cls.labels = import_labels(REVIEWS / "calibration.jsonl", cls.cases)
        cls.keys = {kind: c["case_id"] for c, kind, _, _ in records("calibration")}
        cls.binary = build()
        cls.results = evaluate(cls.binary, cls.cases)

    def test_full_contract_and_replay(self):
        errors, metrics, _ = score(self.cases, self.labels, *self.results)
        self.assertEqual(errors, [])
        for result in metrics.values():
            self.assertEqual(result["full_contract"]["x"], 144)
            self.assertEqual(result["replayed"]["x"], 144)
            self.assertEqual(result["false_closure"]["x"], 0)
            self.assertGreater(result["private_inequivalence"]["n"], 0)
            self.assertEqual(result["private_inequivalence"]["x"], 0)

    def test_guard_and_direction(self):
        for kind, pair in {
            "class_negative": ("MISSING", "EXPLICIT_NEGATIVE"),
            "class_conflict": ("CONFLICT", "CONFLICT"),
            "reverse": ("MISSING", "MISSING"),
            "unit": ("SATISFIED", "SATISFIED"),
            "dimension": ("MISSING", "MISSING"),
            "alias": ("SATISFIED", "SATISFIED"),
        }.items():
            row = self.results[0][self.keys[kind]]
            self.assertEqual(tuple(row[a]["status"] for a in ("B0", "B1")), pair)

    def test_rehashed_tampering(self):
        changes = {
            "direct": lambda r: r["proof"][0].update(source="fake"),
            "class_negative": lambda r: r["edges"].reverse(),
            "ancestor": lambda r: r["rules"].pop(),
            "partial_count": lambda r: r["gap"].update(deficit=0),
            "partial_set": lambda r: r["gap"].update(missing=[]),
            "class_conflict": lambda r: r["proof"].pop(),
            "hold_send": lambda r: r["parts"][1].update(action="HOLD"),
            "unknown": lambda r: r["parts"][0].update(action="HOLD"),
            "negative": lambda r: r.update(need_search=True),
            "missing": lambda r: r.update(access="tenant:other"),
            "unit": lambda r: r.update(as_of="2026-11-01T00:00:00Z"),
            "copies": lambda r: r.update(fact_reason="NO_MATCH"),
            "independent": lambda r: r["proof"][1].update(
                origin=r["proof"][0]["origin"]
            ),
        }
        for kind, alter in changes.items():
            k = self.keys[kind]
            response = deepcopy(self.results[0][k]["B1"])
            del response["id"]
            alter(response)
            response["id"] = sha(encode(response))
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                verify(
                    self.cases[k],
                    response,
                    expected(self.cases[k], self.labels[k], "B1"),
                )

    def test_broken_source_rejected(self):
        key = self.keys["direct"]
        case = deepcopy(self.cases[key])
        case["tables"]["versions"][0]["content"] += " изменено"
        output = execute(self.binary, {key: case})[key]
        for arm in ("B0", "B1"):
            self.assertEqual(output[arm]["status"], "INSUFFICIENT_EVIDENCE")
            self.assertEqual(output[arm]["proof"], [])

    def test_rust_rejects_labels_and_edited_keys(self):
        key = self.keys["direct"]
        case = deepcopy(self.cases[key])
        clean = {"query": case["query"], "tables": case["tables"]}
        for data in (
            clean | {"gold": self.labels[key]},
            clean | {"query": case["query"] | {"scope": "edited"}},
        ):
            run = subprocess.run(
                [str(self.binary)], input=jsonl([data]), capture_output=True, timeout=10
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(run.stdout)


if __name__ == "__main__":
    unittest.main()
