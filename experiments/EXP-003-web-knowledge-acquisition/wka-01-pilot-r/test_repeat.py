"""Open tests. All subjects, claims and IDs below are fictitious."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import source
from controls import case, run as legacy_controls
from evaluate import representation
from routing import assess, dated_event, restrict
import run


def example(series="F"):
    req, a, _ = case(series)
    req["tasks"] = [t for t in req["tasks"] if t["id"] == a["id"]]
    a.update(
        identifier=dict(kind="", value="", block="", quote=""),
        effect_evidence=dict(block="", quote=""),
        publication="",
        observation="",
        time_precision="day" if series == "F" else "year",
    )
    return req, a


def flags(req, answer):
    response = dict(
        version=req["version"], as_of=req["as_of"], answers=[answer], extras=[]
    )
    source.parse(source.dump(response), req)
    return assess(req, response, source.sha(representation(req)))["reasons"]


class Routing(unittest.TestCase):
    def test_pilot(self):
        legacy_controls()

    def test_identity_only(self):
        req, a = example()
        self.assertEqual(flags(req, a), [])
        a["identity"] = "explicit"
        self.assertEqual(flags(req, a), ["identity_evidence"])
        limited = restrict(a, flags(req, a))
        self.assertEqual(limited, dict(a, identity="unresolved"))
        self.assertEqual(a["identity"], "explicit")
        self.assertEqual(limited["value"], "567")
        self.assertEqual(limited["unit"], a["unit"])
        self.assertEqual(limited["time"], a["time"])

    def test_identity_direct_and_wrong_entity(self):
        req, a = example("I")
        a["identity"] = "explicit"
        a["subject"] = req["subject"] = a["mention"] = "АО Модель"
        b = req["blocks"][0]

        def set_name(text):
            b["text"] = text
            a["identifier"] = dict(
                kind="inn", value="1234567890", block=b["id"], quote=text
            )
            a["evidence"][0]["quote"] = text
            return flags(req, a)

        self.assertEqual(set_name("АО Модель, ИНН 1234567890"), [])
        self.assertIn(
            "identity_evidence", set_name("АО Модель и ООО Другое, ИНН 1234567890")
        )
        self.assertIn(
            "identity_ambiguous", set_name("АО Модель, ИНН 1234567890 и ООО Другое")
        )
        a["scope"] = "дочерняя компания"
        self.assertIn("identity_ambiguous", set_name("АО Модель, ИНН 1234567890"))
        a["scope"] = "консолидированная отчётность"
        self.assertIn("identity_ambiguous", set_name("АО Модель, ИНН 1234567890"))

    def test_direct_id_must_match_block_kind_and_quote(self):
        req, a = example("I")
        a["identity"] = "explicit"
        a["subject"] = req["subject"] = a["mention"] = "АО Модель"
        b = req["blocks"][0]
        b["text"] = a["evidence"][0]["quote"] = "АО Модель (ИНН 1234567890)"
        ident = dict(kind="inn", value="1234567890", block=b["id"], quote=b["text"])
        for edit in (
            dict(kind="ogrn"),
            dict(value="1234567891"),
            dict(block="bad"),
            dict(quote="АО Модель"),
        ):
            a["identifier"] = dict(ident, **edit)
            self.assertIn("identity_evidence", flags(req, a))

    def test_event_date(self):
        self.assertFalse(
            dated_event(["Опубликовано 5 мая 2024 года.", "Завод открыл цех."])
        )
        self.assertTrue(dated_event(["Завод в мае предложил построить цех."]))
        req, a = example("I")
        self.assertFalse(flags(req, a))
        a.update(time="", time_precision="unknown", publication="2026")
        self.assertIn("event_time", flags(req, a))
        a.update(modality="actual")
        self.assertIn("plan", flags(req, a))

    def test_effect_requires_attached_result(self):
        req, a = example("I")
        a.update(
            relation="measured_effect",
            modality="actual",
            time="",
            time_precision="unknown",
        )
        block = req["blocks"][2]

        def check(text):
            block["text"] = text
            a["evidence"][1]["quote"] = text
            a["effect_evidence"] = dict(a["evidence"][1])
            return flags(req, a)

        self.assertIn("effect", check("Начались работы по сокращению времени на 15%."))
        self.assertIn(
            "effect", check("Чтобы сократить время на 15%, завод внедрил стандарт.")
        )
        self.assertFalse(check("Завод сократил время на 15%."))
        a["effect_evidence"]["quote"] = ""
        self.assertIn("effect", flags(req, a))

    def test_table_and_quotes(self):
        req, a = example()
        for k, v, cause in (
            ("mention", "Другой", "subject"),
            ("scale", "1000", "scale"),
            ("time", "2023-12-31", "report_date"),
        ):
            self.assertIn(cause, flags(req, dict(a, **{k: v})))
        a["evidence"][1]["quote"] = "Нет"
        self.assertIn("locator", flags(req, a))

    def test_mixed_scale(self):
        req, a = example()
        b = deepcopy(a)
        b.update(id="f" * 32, scale="1000")
        req["tasks"].append(dict(req["tasks"][0], id=b["id"]))
        response = dict(version=req["version"], answers=[a, b])
        verdict = assess(req, response, source.sha(representation(req)))
        self.assertIn("mixed_scale", verdict["reasons"])

    def test_duplicate_ids(self):
        req, a = example()
        answer = dict(
            version=req["version"], as_of=req["as_of"], answers=[a, a], extras=[]
        )
        with self.assertRaisesRegex(ValueError, "duplicate id"):
            source.parse(source.dump(answer), req)


class Budget(unittest.TestCase):
    def tearDown(self):
        run.PAUSED.clear()
        run.UNAVAILABLE.clear()
        run.RESERVED.clear()
        run.SENT = run.TOKENS = 0

    def test_meter_unavailable(self):
        with tempfile.TemporaryDirectory() as path:
            run.LOCAL.key = "demo"
            run.LOCAL.folder = Path(path) / "test"
            with patch.object(run, "ORIGINAL_QUOTA", side_effect=EOFError):
                with self.assertRaises(EOFError):
                    run.metered(None)
                self.assertIn("demo", run.UNAVAILABLE)
            run.LOCAL.folder = Path(path) / "next"
            with patch.object(run, "ORIGINAL_QUOTA", return_value=73):
                self.assertEqual(run.metered(None), 73)
                self.assertFalse(run.UNAVAILABLE)
                self.assertTrue(run.PAUSED.is_set())

    def test_no_retry_after_unknown_send(self):
        def fake(raw, credit, reserve, n):
            reserve()
            return (
                dict(
                    sent=True,
                    usage=None,
                    completed=False,
                    errors=[],
                    elapsed=0.1,
                    status="transport",
                ),
                b"",
            )

        with tempfile.TemporaryDirectory() as path, patch.object(
            run, "technical"
        ), patch.object(
            run, "frozen", return_value={"time": source.utc()}
        ), patch.object(
            run.wire, "one", side_effect=fake
        ) as send:
            with patch.object(run, "SEAL", Path(path) / "seal"):
                self.assertIsNone(run.send(Path(path) / "fake", b"x", ""))
            self.assertEqual(send.call_count, 1)
            self.assertEqual(run.SENT, 1)
            self.assertTrue(run.PAUSED.is_set())
            self.assertEqual(run.TOKENS, 65536)

    def test_no_spend_before_send(self):
        with tempfile.TemporaryDirectory() as path, patch.object(
            run, "technical"
        ), patch.object(run, "frozen"), patch.object(run.time, "sleep"), patch.object(
            run.wire,
            "one",
            return_value=(
                dict(sent=False, status="transport", errors=[], elapsed=0.2),
                b"",
            ),
        ) as send:
            self.assertIsNone(run.send(Path(path) / "fake", b"x", ""))
            self.assertEqual(send.call_count, 3)
            self.assertEqual(run.SENT, 0)
            self.assertTrue(run.PAUSED.is_set())
            self.assertFalse((Path(path) / "fake" / "reservation.json").exists())


if __name__ == "__main__":
    unittest.main()
