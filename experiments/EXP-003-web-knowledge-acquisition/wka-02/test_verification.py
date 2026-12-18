"""These tests never inspect the archive or call a model."""

from copy import deepcopy
from unittest import TestCase, main
from unittest.mock import patch
from collections import Counter
from archive import gate, prepare
from contract import addresses, envelope, parse, dump
from fiction import suite
from rules import program, baseline, ai, route, hybrid, expected, linked, CLOSED


def decision(p, d="accept", c="SATISFIED"):
    return dict(
        version=p["version"],
        decision=d,
        closure=c,
        field="value",
        reason="Контроль.",
        gap="Нужна проверка",
        next="Повторный разбор",
        evidence=p["candidate"]["evidence"],
    )


class Regressions(TestCase):
    def setUp(self):
        self.rows = suite()
        self.by_name = {r["id"]: r for r in self.rows}

    def sample(self, tag):
        return self.by_name[tag]["packet"]

    def test_complete_cohort(self):
        self.assertEqual(
            Counter(r["series"] for r in self.rows),
            dict(valid=16, mutant=27, shared=6, combined=1, conflict=1),
        )
        self.assertEqual(len({r["family"] for r in self.rows}), 8)
        for row in self.rows:
            if row["parent"]:
                original = self.by_name[row["parent"]]
                self.assertEqual(row["family"], original["family"])
                self.assertEqual(row["fact"], original["fact"])
                self.assertEqual(
                    row["packet"]["version"], original["packet"]["version"]
                )

    def test_dispatch_before_access(self):
        with patch(
            "archive.launch.bound", side_effect=AssertionError("material dispatched")
        ):
            denied = [r for r in self.rows if r["block"]]
            self.assertEqual(
                set(r["block"] for r in denied), {"hash", "rights", "version"}
            )
            jobs, links = prepare(denied)
            self.assertEqual(jobs, [])
            self.assertTrue(all(not item for item in links.values()))
        q, links = prepare(self.rows)
        self.assertEqual(len(q), 48)
        self.assertEqual(prepare(self.rows), (q, links))
        self.assertEqual(sum(bool(v) for v in links.values()), 48)

    def test_blind_fields(self):
        for key in ["map", "evaluator", "mode", "grade", "label", "history", "control"]:
            p = dict(self.sample("balance"), **{key: "A"})
            with self.assertRaises(ValueError):
                envelope(p, version=p["version"], digest=p["digest"])
        p = deepcopy(self.sample("balance"))
        p["candidate"]["reason"] = "file:///illegal"
        with self.assertRaises(ValueError):
            envelope(p, version=p["version"], digest=p["digest"])

    def test_no_adversarial_acceptance(self):
        for r in self.rows:
            if not gate(r):
                continue
            p = r["packet"]
            result = program(p, r["conflict"])
            if r["truth"] != "accept":
                self.assertNotEqual(result["decision"], "accept", r["id"])
                self.assertNotIn(result["closure"], CLOSED)
            else:
                self.assertNotEqual(result["decision"], "reject", r["id"])

    def test_exact_quote_does_not_imply_amount(self):
        p = self.sample("true_quote_wrong_number")
        self.assertEqual(p["candidate"]["evidence"][-1]["quote"], "567")
        self.assertEqual(p["candidate"]["value"], "999")
        self.assertFalse(addresses(p))
        self.assertEqual(program(p)["reason"], "amount")
        self.assertEqual(program(self.sample("equivalent_unit"))["decision"], "accept")
        for tag in ("date", "column_value", "row_value", "scale", "currency", "group"):
            self.assertEqual(program(self.sample(tag))["decision"], "reject")

    def test_unresolvable_legal_person(self):
        p = self.sample("balance")
        self.assertEqual(program(p)["decision"], "accept")
        self.assertNotIn(program(p)["closure"], CLOSED)
        claimed = [r["packet"] for r in self.rows if r["group"] == "six_claims"]
        self.assertEqual(len(claimed), 6)
        self.assertTrue(all(program(v)["reason"] == "identity" for v in claimed))
        self.assertTrue(all(baseline(v)["closure"] in CLOSED for v in claimed))

    def test_ranges_and_credit(self):
        for tag, reason in [
            ("repeated", "ambiguous"),
            ("truncation", "absent"),
            ("boundary", "boundary"),
        ]:
            p = self.sample(tag)
            self.assertEqual(addresses(p), reason)
            self.assertFalse(route(program(p)))
            self.assertEqual(ai(p, decision(p))["decision"], "reject")
        p = self.sample("commission")
        with self.assertRaises(ValueError):
            envelope(p, version=p["version"], digest=p["digest"], credit="lost license")

    def test_semantic_routing_and_abstention(self):
        for tag in (
            "intent_changed",
            "plan_changed",
            "sale_changed",
            "quote_time",
            "ceiling",
            "alternative",
            "gap",
            "denial",
            "number_refutation",
        ):
            p = self.sample(tag)
            v1 = program(p)
            self.assertTrue(route(v1), tag)
            default = hybrid(p, v1, ai(p, None))
            self.assertEqual(default["decision"], "open")
            self.assertTrue(default["technical"])
        self.assertEqual(program(self.sample("partial_search"))["reason"], "search")
        self.assertEqual(
            program(self.sample("different_gap"))["reason"], "missing_field"
        )

    def test_entity_and_negative(self):
        p = self.sample("neighbour_id")
        self.assertFalse(linked(p))
        self.assertNotIn(ai(p, decision(p))["closure"], CLOSED)
        p = self.sample("commission")
        self.assertTrue(linked(p))
        self.assertEqual(ai(p, decision(p))["closure"], "SATISFIED")
        for tag in ("number_refutation", "denial"):
            p = self.sample(tag)
            d = ai(p, decision(p, c="EXPLICIT_NEGATIVE"))
            self.assertEqual(d["closure"] in CLOSED, tag == "denial")

    def test_conflict_retains_both_versions_outside_model(self):
        row = self.by_name["versions_disagree"]
        p = row["packet"]
        self.assertNotIn(row["conflict"]["version"].encode(), gate(row))
        r = ai(p, decision(p), row["conflict"])
        self.assertEqual(r["closure"], "CONFLICT")
        self.assertEqual(len(set(r["versions"])), 2)
        self.assertEqual(r["gap"]["action"], "reconcile_versions")

    def test_schema_rejects_rewrites(self):
        p = self.sample("balance")
        out = decision(p)
        self.assertEqual(parse(dump(out), p), out)
        for update in [{"revised": {}}, {"version": "wrong"}, {"reason": ""}]:
            with self.assertRaises(ValueError):
                parse(dump(dict(out, **update)), p)

    def test_indeterminate_without_independent_review(self):
        row = dict(self.by_name["gap"], judge=True, pilot="accept")
        self.assertEqual(expected(row, None), "disputed")
        d = decision(row["packet"], c="UNRESOLVED")
        self.assertEqual(expected(row, d), "accept")
        self.assertEqual(expected(row, dict(d, decision="reject")), "disputed")
        self.assertEqual(expected(row, dict(d, evidence=[])), "disputed")

    def test_seal_required_for_real_scoring(self):
        import replay
        from tempfile import TemporaryDirectory
        from pathlib import Path

        with TemporaryDirectory() as folder, patch.object(
            replay, "SEAL", Path(folder) / "none"
        ):
            self.assertRaisesRegex(ValueError, "unsealed", replay.replay)

    def test_replay_separates_verifier_and_assessor(self):
        import replay

        r = dict(self.by_name["gap"], judge=True, pilot="accept")
        a = decision(r["packet"], c="UNRESOLVED")
        recorded = replay.assess(r, a, dict(a, decision="reject"))
        self.assertEqual(recorded["truth"], "accept")
        self.assertEqual(recorded["V2"]["decision"], "reject")
        self.assertEqual(recorded["V2"], recorded["V3"])
        self.assertEqual(replay.assess(r, None, a)["truth"], "disputed")
        missing = dict(r, packet=None, block="missing", truth="missing", judge=False)
        self.assertTrue(replay.assess(missing, None, None)["V1"]["technical"])
        self.assertEqual(
            replay.assess(self.by_name["revoked"], None, None)["V3"]["reason"], "rights"
        )


if __name__ == "__main__":
    main()
