"""Fictitious assessment, routing and recovery cases, independent of the dev release."""

import unittest
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory

import finish
from guard import sha
from test_contract import document, sample
from assess import pair_check, field_checks
from panel import isolated_labels, visible_references, eligible
from review_blind import compare


def fiscal():
    lines = [
        "АО Пример",
        "Отчёт о финансовом положении · консолидированные данные",
        "млн российских рублей",
        "2025-01-01",
        "2024-01-01",
        "Активы",
        "567",
        "500",
        "Обязательства",
        "302",
        "271",
        "Капитал",
        "265",
        "229",
    ]
    doc = document(lines)
    kinds = ["heading", "heading", "unit", "header", "header"] + [
        "row",
        "cell",
        "cell",
    ] * 3
    for i, b in enumerate(doc["blocks"]):
        b["kind"] = kinds[i]
        if b["kind"] == "cell":
            b.update(
                row=i // 3 - 1,
                column=i % 3 + 1,
                header=f"b{3+i%3}",
                row_header=f"b{3*(i//3)-1}",
                unit="b2",
            )
    view = [dict(kind=k, text=t) for k, t in zip(kinds, lines, strict=True)]
    d = dict(doc=doc, series="F", subject="Группа АО Пример")
    return d, view


def fiscal_case(outcome):
    date = "2023-01-01" if outcome == "insufficient" else "2025-01-01"
    proposed = "567" if outcome == "supported" else "999"
    q = f"Верно ли, что итог активов группы на {date} равен {proposed} млн российских рублей?"
    gap = outcome == "insufficient"
    refs = [0, 1, 2, 3, 4, 5] if gap else [0, 1, 2, 3, 5, 6]
    job = dict(
        series="K",
        outcome=outcome,
        method="period" if gap else "cell",
        evidence=[dict(block=f"b{i}") for i in refs],
        actual=None if gap else "567",
        proposed=proposed,
        requirement=q,
        assertion=(
            None
            if gap
            else dict(
                unit="млн российских рублей",
                time=date,
                relation="итог активов",
                scope="консолидированные данные",
                modality="actual",
                polarity="positive",
                value=proposed,
            )
        ),
    )
    row = sample(
        outcome=outcome,
        mention="АО Пример",
        subject_kind="group",
        role="reporter",
        scope="consolidated",
        relation="balance_assets",
        event_at="",
        observed_at="" if gap else date,
        refs=refs,
        focus=-1 if gap else 6,
        value="" if gap else "567",
        proposed=proposed,
        unit="руб.",
        scale="1000000",
    )
    if gap:
        row.update(
            missing="period",
            reason="period",
            coverage="limited",
            checked=refs,
            method="read_context",
            qualifier="unavailable",
        )
    return q, job, row


def controls():
    d, blocks = fiscal()
    rows = []
    for outcome in ("supported", "refuted", "insufficient"):
        q, j, x = fiscal_case(outcome)
        result = pair_check(d, j, q, blocks, dict(x=x, y=x))
        rows.append(dict(case=outcome, expected=True, retained=result["retained"]))
        for name, edit in [
            ("other_company", {"mention": "Чужой завод"}),
            (
                "wrong_id",
                {"namespace": "inn", "identifier": "0000000000", "identity_block": 1},
            ),
            ("other_scope", {"scope": "entity"}),
            ("wrong_row", {"relation": "balance_equity"}),
            ("wrong_scale", {"scale": "1000"}),
            ("unit_swap", {"unit": "шт"}),
            ("wrong_period", {"observed_at": "2024-01-01"}),
            ("missing_unit_header", {"refs": [k for k in x["refs"] if k != 2]}),
            ("missing_context", {"refs": [0]}),
            ("spurious_event", {"event_at": "2025-01-01"}),
        ]:
            y = dict(x, **edit)
            # Two identical wrong decisions must not turn into a validated observation.
            result = pair_check(d, j, q, blocks, dict(x=y, y=y))
            rows.append(
                dict(
                    case=outcome + "_" + name,
                    expected=False,
                    retained=result["retained"],
                )
            )
    q, j, a = fiscal_case("refuted")
    for name, edit in [
        ("unsupported_number", dict(value="999")),
        ("same_measurement", dict(proposed="567")),
        ("claim_limit", dict(qualifier="le")),
        ("offered_period", dict(focus=7)),
    ]:
        wrong = dict(a, **edit)
        result = pair_check(d, j, q, blocks, dict(x=wrong, y=wrong))
        rows.append(dict(case=name, expected=False, retained=result["retained"]))
    q, j, a = fiscal_case("insufficient")
    for name, edit in [
        ("changed_field", dict(missing="supplier")),
        ("partial_scan", dict(checked=[0])),
        ("missing_reason", dict(reason="")),
    ]:
        wrong = dict(a, **edit)
        result = pair_check(d, j, q, blocks, dict(x=wrong, y=wrong))
        rows.append(dict(case=name, expected=False, retained=result["retained"]))
    return rows


class FinalTests(unittest.TestCase):
    def test_controls(self):
        rows = controls()
        self.assertEqual(len(rows), 40)
        self.assertEqual(
            [r["case"] for r in rows if r["retained"] != r["expected"]], []
        )

    def test_full_field_review(self):
        d, blocks = fiscal()
        q, j, x = fiscal_case("refuted")
        y = dict(
            x, scope="branch", observed_at="2012", focus=11, role="operator", scale="1"
        )
        self.assertTrue(
            {"scope", "observed_at", "focus", "role", "scale"}
            <= set(field_checks(d, j, q, blocks, y))
        )

    def test_alternative(self):
        d = document(["Мастерская", "Выпуск 567 шт.", "Мастерская выпустила 567 шт."])
        j = dict(
            evidence=[dict(block="b0"), dict(block="b1")],
            alternatives=[dict(refs=[0, 2])],
        )
        result = compare(d, j, "Какой выпуск?", sample(), sample(focus=2, refs=[0, 2]))
        self.assertTrue(result["normalized"])
        self.assertFalse(result["raw"])

    def test_scan_scope(self):
        row = sample(
            reason="absent",
            missing="period",
            coverage="whole",
            method="read_all",
            outcome="insufficient",
            checked=[0, 1, 2],
            refs=[],
        )
        self.assertFalse(visible_references(row, {0, 1}, {0, 1, 2}))
        self.assertTrue(visible_references(row, {0, 1, 2}, {0, 1, 2}))
        self.assertFalse(
            visible_references(dict(row, missing=""), {0, 1, 2}, {0, 1, 2})
        )

    def test_distinct_readers(self):
        docs = [
            dict(
                family="a",
                jobs=[dict(id=1, series="I", assertion="legacy", outcome="refuted")],
            )
        ]
        labels = {("original", 1): dict(x=sample(), y=sample(outcome="insufficient"))}
        a, b = (
            isolated_labels(docs, labels, "original", s)[0]["jobs"][0]
            for s in ("x", "y")
        )
        self.assertEqual(a["outcome"], "supported")
        self.assertEqual(a["assertion"]["value"], "567")
        self.assertEqual(b["outcome"], "insufficient")
        self.assertIsNone(b["assertion"])

    def test_singletons_after_exclusion(self):
        jobs = {
            t: (None, dict(series="I", id=t, kind="natural")) for t in ("a", "b", "c")
        }
        data = dict(schedule=[dict(tasks=list(jobs))], jobs=jobs)
        self.assertEqual(list(eligible(data, "I", "AC", {"a"})), [])
        self.assertEqual(len(list(eligible(data, "I", "AB", {"a"}))), 1)
        self.assertEqual(list(eligible(data, "I", "BD", {"b", "c"}))[0][1], ["b", "c"])

    def test_no_delivery(self):
        log = dict(
            sent=False,
            completed=False,
            status="transport",
            failure="transport",
            usage=None,
            messages=0,
            seconds=0,
            events={},
            items=[],
            errors=["account/read: -32603"],
            answer_sha=sha(b""),
        )
        self.assertTrue(finish.preflight(log, False))
        self.assertFalse(finish.preflight(log, True))
        for edit in (
            dict(sent=True),
            dict(submitted="unknown"),
            dict(echo="something"),
            dict(usage={}),
            dict(events={"turn/started": 1}),
            dict(errors=["other"]),
        ):
            self.assertFalse(finish.preflight(dict(log, **edit), False))
        for error in finish.TRANSIENT:
            self.assertTrue(finish.preflight(dict(log, errors=[error]), False))

    def test_reentry(self):
        with TemporaryDirectory() as temp, patch.object(finish, "ROOT", Path(temp)):
            with self.assertRaisesRegex(ValueError, "already started"):
                finish.execute()


if __name__ == "__main__":
    unittest.main()
