"""Public synthetic checks. Never touch the preparation tree."""

import unittest
from copy import deepcopy
from common import dump, get, HERE, proof
from dispatch import material, partition, display
from prepare import authored, make_doc
from pairs import compare, classify, fact
from diagnostics import (
    descriptors,
    explicit,
    project,
    structural,
    shown_numbers,
    statistics,
)
from agreement import difference
from selector import select, baseline, FEATURES
from metrics import check_doc
from reader import validate

KEY = b"public-synthetic"
LABEL = "головной организации без дочерних обществ"


def example():
    spec = get(HERE / "example.json")
    d = make_doc(
        {"origin": "synthetic"},
        {"sha256": "0" * 64},
        "test/3",
        [(b["kind"], b["text"], {}) for b in spec["blocks"]],
        "организация публикации",
        spec["subject"],
        "one",
        "dev",
        "I",
        [],
    )
    d.update(id=spec["version"], series="I")
    for i, t in enumerate(spec["tasks"]):
        job = authored(
            d,
            [i + 1],
            t["requirement"],
            "supported",
            ["три", "апреле"][i],
            "actual",
            "test",
        )
        job["id"] = t["id"]
        d["jobs"].append(job)
    return d


def packet(d):
    return material(d, d["jobs"], display(d, KEY), b"order", b"marker")


def table(d, g, blobs):
    rows = compare([d], [g], blobs, KEY)[0]
    return {x["pair"]: x for x in rows if x["part"] == "dev" and x["series"] == "I"}


class ProofTests(unittest.TestCase):
    def test_two_against_one(self):
        d = example()
        g, blobs = packet(d)
        r = table(d, g, blobs)
        self.assertEqual((r["AC"]["both"], r["BD"]["both"]), (2, 1))
        self.assertEqual((r["AB"]["lost"], r["CD"]["lost"]), (1, 1))
        self.assertEqual(
            (r["BD"]["left"], r["BD"]["right"], r["BD"]["lost"]), (1, 1, 0)
        )

    def test_mandatory_block_removed(self):
        d = example()
        for modes in ("A", "AC", "BD"):
            g, b = packet(d)
            for m in modes:
                for name in g["calls"][m]:
                    p = validate(b[name])
                    p["blocks"].pop()
                    b[name] = dump(p)
            with self.assertRaisesRegex(ValueError, "unequal material"):
                table(d, g, b)

    def test_version_question_and_body(self):
        d = example()
        for field in ("version", "tasks", "blocks"):
            g, b = packet(d)
            k = g["calls"]["C"][0]
            p = validate(b[k])
            if field == "version":
                p[field] = "9" * 32
            elif field == "tasks":
                p[field][0]["requirement"] = "Кто?"
            else:
                p[field][1]["text"] += " три"
            b[k] = dump(p)
            with self.assertRaises(ValueError):
                table(d, g, b)

    def test_absence_and_alternative(self):
        j = example()["jobs"][0]
        whole = {0, 1, 2, 3}
        self.assertEqual(classify(j, {0, 2}, whole), "value")
        self.assertEqual(classify(j, {1}, whole), "context")
        j["alternatives"] = [dict(refs=[0, 3], focus=3)]
        self.assertEqual(classify(j, {0, 3}, whole), "alternative")
        j.update(outcome="insufficient", absence={"scope": "whole"})
        self.assertEqual(classify(j, {0, 1, 3}, whole), "boundary")
        self.assertEqual(classify(j, whole, whole), "ok")

    def test_qualification_after_answer(self):
        j = dict(
            evidence=[{"block": "b" + str(i)} for i in (0, 1, 2, 3)],
            alternatives=[dict(refs=[0, 4, 2], focus=2)],
            outcome="supported",
        )
        self.assertEqual(classify(j, {0, 1, 3}, set(range(5))), "value")
        self.assertEqual(classify(j, {0, 1, 2}, set(range(5))), "context")
        self.assertEqual(classify(j, {0, 2, 4}, set(range(5))), "alternative")

    def test_repeated_values_require_right_cell(self):
        j = dict(
            evidence=[{"block": "b" + str(i)} for i in (0, 1, 2, 3, 5, 6)],
            outcome="supported",
        )
        self.assertEqual(classify(j, {0, 1, 2, 4, 5, 7}, set(range(14))), "value")
        self.assertEqual(classify(j, {0, 1, 2, 4, 5, 6}, set(range(14))), "context")
        self.assertEqual(classify(j, {1, 2, 3, 5, 6}, set(range(14))), "context")

    def test_empty_single_identical(self):
        d = example()
        d["jobs"].pop()
        g, b = packet(d)
        result = table(d, g, b)
        self.assertEqual(result["AC"]["tasks"], 0)
        self.assertEqual(result["CD"]["compatible"], 0)
        self.assertEqual(result["AB"]["tasks"], 1)
        g.update(selected=[0, 1, 2], kept_bytes=g["full_bytes"])
        for m in "BD":
            b[g["calls"][m][0]] = b[g["calls"]["A"][0]]
        x = table(d, g, b)["AB"]
        self.assertEqual((x["identical"], x["compatible"], x["informative"]), (1, 1, 0))

    def test_family_fact_and_work(self):
        d = example()
        a = d["jobs"][0]
        dup = deepcopy(a)
        dup["id"] = "a" * 32
        self.assertEqual(fact(dup), fact(a))
        dup["assertion"]["scope"] = "другой субъект"
        self.assertNotEqual(fact(dup), fact(a))
        x = table(d, *packet(d))["AC"]
        self.assertEqual((x["families"], x["unique_direct"]), (1, 2))

    def test_compatibility(self):
        d = example()
        a, b = d["jobs"]
        b["requirement"] = "На заводе три линии?"
        self.assertEqual(len(partition([a, b])[0]), 2)
        b.update(parent=a["id"], series="K", requirement="Верно ли утверждение?")
        self.assertEqual(len(partition([a, b])[0]), 2)

    def test_byte_integrity(self):
        d = example()
        check_doc(d)
        j = d["jobs"][0]
        j["evidence"][1] = proof(d["doc"], 1, "три")
        j["evidence"][1]["range"][0] += 1
        with self.assertRaises(ValueError):
            check_doc(d)

    def test_budget(self):
        d = example()
        b = display(d, KEY)
        for method in FEATURES:
            self.assertEqual(
                len(select(b, d["jobs"], d["subject"], method)),
                len(baseline(b, d["jobs"])),
            )


class LeakTests(unittest.TestCase):
    def test_synthetic_parities_and_scope(self):
        for channel in ("id_parity", "block_parity", "scope"):
            rows = []
            for i in range(8):
                p = get(HERE / "example.json")
                y = i % 2
                task = p["tasks"][0]
                if channel == "scope":
                    task["requirement"] = (
                        "Верно ли значение " + (LABEL if y else "группы") + "?"
                    )
                else:
                    x = task if channel == "id_parity" else p["blocks"][0]
                    x["id"] = ("01" if y else "02") + "1" * 30
                packet = validate(dump(p))
                fields = descriptors(packet, task["id"])
                rows.append(
                    dict(fields=fields, outcome="insufficient" if y else "supported")
                )
                if channel == "scope":
                    self.assertEqual(
                        explicit(task["requirement"], "outcome"), rows[-1]["outcome"]
                    )
            self.assertIn(channel, structural(rows))

    def test_private_fields_and_redaction(self):
        p = get(HERE / "example.json")
        t = p["tasks"][0]["id"]
        for view in ("redacted", "meta"):
            x = project(p, t, view)
            self.assertEqual(x["blocks"][0]["id"], p["blocks"][0]["id"])
            self.assertTrue(all("text" not in b for b in x["blocks"]))
        p["outcome"] = "supported"
        with self.assertRaises(ValueError):
            validate(dump(p))

    def test_proposal_not_hidden(self):
        self.assertIn("123.4", shown_numbers("Результат равен 123,40 млн?"))
        self.assertNotIn("123", shown_numbers(dict(ids=["123"])))

    def test_sampling_and_adjustment(self):
        record = dict(
            series="I",
            part="dev",
            mode="A",
            goal="number",
            view="question",
            method="nearest",
            clusters=[[5, 5, 0]] * 5,
            abstain=0,
            matrix={},
            flags=[],
        )
        result = statistics([record, {**record, "method": "rule"}])
        self.assertEqual(result, statistics([record, {**record, "method": "rule"}]))
        self.assertEqual(result[0]["lo95"], 1)
        self.assertEqual(result[0]["p_holm"], 2 * result[0]["p"])

    def test_refusal_needs_reason_and_references(self):
        a = dict(
            outcome="insufficient",
            reason="period",
            missing="дата",
            refs=[0, 1],
            search=None,
        )
        b = dict(a, reason="scope", refs=[])
        self.assertEqual(difference(a, b, False), ["reason", "evidence"])
        a.update(search="all", refs=[])
        self.assertIn("evidence", difference(a, b, False))
