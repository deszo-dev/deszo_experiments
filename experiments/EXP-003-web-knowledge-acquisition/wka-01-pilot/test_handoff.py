"""Synthetic WKA-01C / WKA-02 regressions. No pilot data or ID mapping required."""

from unittest import TestCase, main
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path

from common import dump, sha, save
from controls import case
from evaluate import adjudicate, compare, covers, locate, representation
from schedule import request_for, live
from synthetic import sample


def hits_for(req, a):
    return locate(
        req, dict(version=req["version"], answers=[a]), sha(representation(req))
    )[a["id"]]


class Handoff(TestCase):
    def test_whole_not_selected(self):
        req, a, gold = case("I")
        hits = hits_for(req, a)
        self.assertTrue(covers(hits, gold["evidence"]))
        self.assertFalse(
            covers([h for h in hits if h["block"] in [0, 1]], gold["evidence"])
        )

    def test_name_is_not_legal_id(self):
        req, a, gold = case()
        changed = dict(a, identity="explicit")
        hits = hits_for(req, changed)
        self.assertEqual(hits, hits_for(req, a))
        self.assertEqual(compare(changed, gold, hits, req), ["subject"])

    def test_missing_event_time_despite_quote(self):
        req, a, gold = case("I")
        self.assertEqual(
            compare(dict(a, time=""), gold, hits_for(req, a), req), ["time"]
        )

    def test_intervention_does_not_prove_effect(self):
        req, a, gold = case("I")
        claim = "Учебный завод проводил работы по уменьшению длины очереди."
        req["blocks"][2]["text"] = claim
        a.update(relation="уменьшил", value="длину очереди", time="", modality="actual")
        a["evidence"][1]["quote"] = claim
        hits = hits_for(req, a)
        self.assertTrue(all(h["match"] == "exact" for h in hits))
        decision = dict(
            reason="Измерений до и после нет. Подтверждается только работа над задачей.",
            raw=[],
            answer=sha(dump(a)),
            errors=["context"],
        )
        self.assertEqual(adjudicate([], decision, a, hits, gold), ["context"])

    def test_reviewed_alternative(self):
        req, a, gold = case("I")
        original = req["blocks"][2]["text"]
        req["blocks"][2]["text"] += " Работает заводская столовая."
        gold["evidence"][1]["range"][1] += len(" Работает заводская столовая.".encode())
        self.assertEqual(a["evidence"][1]["quote"], original)
        hits = hits_for(req, a)
        raw = compare(a, gold, hits, req)
        self.assertEqual(raw, ["context"])
        decision = dict(
            raw=raw,
            errors=[],
            alternative=[0, 1],
            answer=sha(dump(a)),
            reason="Цитата целиком содержит план, дату и число. Фраза о столовой к ним не относится.",
        )
        self.assertEqual(adjudicate(raw, decision, a, hits, gold), [])

    def test_no_unlisted_or_changed_bytes(self):
        with TemporaryDirectory() as folder:
            p = Path(folder) / "fixture"
            req = sample("F")
            raw = dump(req)
            save(p, raw)
            j = dict(
                name="1" * 32,
                tasks=[t["id"] for t in req["tasks"]],
                mode="C",
                sha=sha(raw),
                version=req["version"],
            )
            allowed = {j["name"]: j}
            with patch("schedule.input_file", return_value=p):
                self.assertEqual(request_for(j, allowed), raw)
                self.assertRaises(ValueError, request_for, dict(j, mode="D"), allowed)
                self.assertRaises(
                    ValueError, request_for, dict(j, tasks=j["tasks"][::-1]), allowed
                )
                p.write_bytes(raw + b"\n")
                self.assertRaises(ValueError, request_for, j, allowed)

    def test_revocation(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with (
                patch("schedule.VAULT", root),
                patch("schedule.ACCESS", root / "permit"),
            ):
                save(root / "permit", dict(enabled=False))
                self.assertRaises(ValueError, live)
                save(root / "STOP", b"")
                self.assertRaisesRegex(ValueError, "revoked", live)


if __name__ == "__main__":
    main()
