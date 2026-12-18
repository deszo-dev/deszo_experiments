"""Synthetic WKA-01D regression fixtures. No private materials or model required."""

import unittest
from guard import dump, load, permitted, member, sha, offline
from blind import packet, parse, synthetic
from inputs import question
from review_blind import compare
from semantics import (
    canonical,
    quantity,
    incompatible,
    refutation,
    number,
    moment,
    locator,
    anchored,
    financial,
    local_subject,
)
from review_rules import classification_gate


def document(lines):
    data = bytearray()
    blocks = []
    for line in lines:
        a = len(data)
        data.extend(line.encode())
        blocks.append(dict(kind="paragraph", range=[a, len(data)]))
        data.extend(b"\n")
    return dict(
        version_id="r1",
        blocks=blocks,
        representation=dict(text=data.decode(), sha256=sha(data)),
    )


def sample(**changes):
    row = dict(
        index=0,
        outcome="supported",
        mention="Мастерская",
        subject_kind="local",
        namespace="",
        identifier="",
        identity_block=-1,
        role="producer",
        relation="production",
        scope="site",
        modality="actual",
        polarity="positive",
        event_at="2025",
        event_end="",
        observed_at="",
        proposed="",
        value="567",
        upper="",
        unit="шт",
        scale="1",
        qualifier="exact",
        condition="",
        refs=[0, 1],
        focus=1,
        missing="",
        reason="",
        coverage="",
        checked=[],
        method="",
    )
    return dict(row, **changes)


def claim(value):
    return dict(
        subject="A",
        scope="site",
        predicate="production",
        role="producer",
        time="2025",
        modality="actual",
        polarity="positive",
        condition="",
        version="r1",
        object=quantity(sample(value=value)),
    )


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.doc = document(
            [
                "Мастерская",
                "В 2025 году мастерская выпустила 567 шт.",
                "Выпуск — 567 шт.",
            ]
        )
        self.q = "Какой выпуск подтверждён в 2025 году?"
        self.job = dict(
            evidence=[dict(block="b0"), dict(block="b1")],
            alternatives=[dict(refs=[0, 2])],
        )

    def test_envelope(self):
        p = packet(synthetic("z", False))
        self.assertEqual(parse(dump(dict(rows=[sample()])), p), [sample()])
        for change in (
            dict(index=1),
            dict(role="producerX"),
            dict(focus=True),
            dict(extra=1),
        ):
            with self.assertRaises(ValueError):
                parse(dump(dict(rows=[sample(**change)])), p)
        with self.assertRaises(ValueError):
            packet(dump(dict(p, outcome="supported")))

    def test_mixed_and_traversal(self):
        for path in (
            "evaluator/gate.json",
            "evaluator/origin.json",
            "evaluator/relations.json",
            "evaluator/aggregate.json",
            "../../blind/second.json",
            "input/../aliases",
            "I-first.json",
        ):
            self.assertFalse(permitted(path))
            with self.assertRaises(ValueError):
                member({}, path)
        with self.assertRaises(ValueError):
            load('{"a": 1, "a": 2}')
        for kind in ("socket.connect", "subprocess.Popen"):
            with self.assertRaises(PermissionError):
                offline(kind, ())

    def test_decimal_scale_precision(self):
        self.assertEqual(number("1,20", "1000"), ("1200", "10"))
        self.assertEqual(number("-0", "1"), ("0", "1"))
        self.assertEqual(quantity(sample(unit="шт.")), quantity(sample(unit="шт")))
        self.assertNotEqual(quantity(sample(value="1.00")), quantity(sample(value="1")))
        self.assertNotEqual(quantity(sample(qualifier="le")), quantity(sample()))
        for bad in ["1e3", "NaN", "1 2", "", "1,234,567"]:
            with self.assertRaises(ValueError):
                number(bad, "1")

    def test_intervals(self):
        a = quantity(sample(qualifier="closed", value="1", upper="4"))
        b = quantity(sample(value="4"))
        self.assertFalse(incompatible(a, b))
        self.assertTrue(incompatible(quantity(sample(value="4", qualifier="lt")), b))
        self.assertFalse(incompatible(quantity(sample(value="4", qualifier="le")), b))
        with self.assertRaises(ValueError):
            quantity(sample(qualifier="open", value="3", upper="2"))

    def test_refutation_requires_same_context(self):
        a, b = claim("567"), claim("999")
        self.assertTrue(refutation(a, b))
        for k in (
            "time",
            "subject",
            "scope",
            "version",
            "modality",
            "condition",
            "role",
        ):
            self.assertFalse(refutation(a, dict(b, **{k: "other"})))
        self.assertFalse(
            refutation(a, dict(b, object=quantity(sample(value="999", unit="RUB"))))
        )
        self.assertFalse(
            refutation(a, dict(b, object=quantity(sample(value="999", qualifier="le"))))
        )

    def test_moment(self):
        self.assertEqual(moment("2024-02")["until"], "2024-03-01")
        self.assertEqual(moment("2025")["precision"], "year")
        self.assertIsNone(moment(""))
        with self.assertRaises(ValueError):
            moment("2023-02-29")
        self.assertIsNone(
            canonical(self.doc, sample(event_at=""), self.q)["semantic"]["event"][0]
        )

    def test_local_identity(self):
        a = canonical(self.doc, sample(), self.q)
        b = canonical(dict(self.doc, version_id="r2"), sample(), self.q)
        self.assertNotEqual(a["local_key"], b["local_key"])
        with self.assertRaises(ValueError):
            local_subject(
                self.doc,
                sample(
                    subject_kind="entity",
                    identifier="0000000000",
                    namespace="inn",
                    identity_block=1,
                ),
            )
        linked = document(["Мастерская и поставщик 0000000000"])
        subject, proof = local_subject(
            linked,
            sample(
                subject_kind="entity",
                identifier="0000000000",
                namespace="inn",
                identity_block=0,
            ),
        )
        self.assertNotIn("identifier", subject)
        self.assertTrue(proof)

    def test_anchoring(self):
        self.assertFalse(anchored("567", "1567"))
        self.assertFalse(anchored("567", "567,01"))
        self.assertTrue(anchored("567", "До 567 шт."))
        with self.assertRaises(ValueError):
            canonical(self.doc, sample(value="999"), self.q)
        with self.assertRaises(UnicodeError):
            locator(self.doc, 0, 0, 1)
        with self.assertRaises(ValueError):
            locator(
                dict(
                    self.doc,
                    representation=dict(self.doc["representation"], sha256="0" * 64),
                ),
                0,
                0,
                2,
            )

    def test_realized_and_target(self):
        for row in [
            sample(relation="measured_effect", modality="plan"),
            sample(relation="target_effect"),
            sample(relation="sale", role="operator"),
            sample(relation="operation", role="seller"),
        ]:
            with self.assertRaises(ValueError):
                canonical(self.doc, row, self.q)

    def test_gaps(self):
        a = sample(
            outcome="insufficient",
            value="",
            qualifier="unavailable",
            unit="",
            focus=-1,
            refs=[],
            missing="year",
            reason="absent",
            coverage="whole",
            checked=[0, 1, 2],
            method="read_all",
        )
        self.assertIsNone(canonical(self.doc, a, self.q)["local_key"])
        b = dict(a, missing="supplier")
        result = compare(self.doc, dict(self.job, absence=True), self.q, a, b)
        self.assertFalse(result["normalized"])
        for x in (
            dict(a, checked=[0]),
            dict(a, coverage="limited"),
            dict(a, method="read_context"),
            dict(a, missing=""),
        ):
            with self.assertRaises(ValueError):
                canonical(self.doc, x, self.q)

    def test_alternative_support(self):
        x = sample()
        y = sample(index=1, focus=2, refs=[0, 2])
        result = compare(self.doc, self.job, self.q, x, y)
        self.assertTrue(result["normalized"])
        self.assertFalse(result["raw"])
        self.assertFalse(
            compare(self.doc, self.job, self.q, x, sample(refs=[1]))["normalized"]
        )

    def test_ledger(self):
        rows = [
            dict(requirement=q, outcome=y)
            for q, y in (
                ("Какой год?", "supported"),
                ("Какой вид?", "supported"),
                ("Что указано?", "refuted"),
                ("Указано ли?", "insufficient"),
            )
        ]
        self.assertEqual(classification_gate(rows)["status"], "BLOCKED")
        for arm in ("which", "confirmed"):
            changed = [
                dict(r, requirement=question(r["requirement"], arm)) for r in rows
            ]
            self.assertEqual(classification_gate(changed)["status"], "REVIEW_REQUIRED")
            self.assertTrue(
                all(
                    x["requirement"] in y["requirement"]
                    for x, y in zip(rows, changed, strict=True)
                )
            )

    def test_table(self):
        lines = [
            "Отчёт",
            "Сводный",
            "млн руб.",
            "2025-01-01",
            "2024-01-01",
            "Активы",
            "567",
            "12",
            "Обязательства",
            "367",
            "5",
            "Капитал",
            "200",
            "7",
        ]
        q = "Какова сумма активов группы на 2025-01-01?"
        a = sample(
            scope="consolidated",
            subject_kind="group",
            relation="balance_assets",
            role="reporter",
            scale="1000000",
            unit="RUB",
            refs=[0, 1, 2, 3, 5, 6],
            focus=6,
            observed_at="2025-01-01",
        )
        financial(a, lines, q)
        for field, value in (
            ("refs", [0, 1, 2, 4, 5, 6]),
            ("unit", "шт"),
            ("scale", "1"),
            ("focus", 7),
            ("observed_at", "2024-01-01"),
            ("scope", "entity"),
            ("relation", "balance_equity"),
        ):
            with self.assertRaises(ValueError):
                financial(dict(a, **{field: value}), lines, q)


if __name__ == "__main__":
    unittest.main()
