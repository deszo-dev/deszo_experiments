"""Tests use invented case decisions only. The pilot contributes public job counts."""

import unittest
from collections import Counter
from copy import deepcopy
from unittest.mock import patch

from contract import dump, load, read
from fiction import suite, U, S
import report as r
import summaries as s


def row(**changes):
    ok = ["accept", U, "ok", False]
    d = dict(
        case="R001",
        truth="accept",
        raw="accept",
        pilot="accept",
        assessor="",
        gate="",
        series="F",
        coverage=U,
        mode="A",
        fact="f",
        family="family",
        share=1,
        call="x",
        group="g",
        routed=False,
        local=dict.fromkeys(s.VARIANTS, 0),
        extraction=dict(input=500, output=20, cached=400, attempts=1, calls=1),
        verification={
            **dict.fromkeys(s.COST_KEYS, 0),
            "input": 100,
            "output": 20,
            "cached": 80,
            "calls": 1,
            "attempts": 1,
        },
        field="",
        model_decision="",
        model_closure="",
        **{"class": "supported"},
        **dict.fromkeys(s.VARIANTS, ok),
    )
    d.update(changes)
    return d


class Arithmetic(unittest.TestCase):
    def test_one_fact_all_costs(self):
        rows = [row(share=2), row(share=2)]
        d = s.sum_group(r.family_counts(rows))
        paid = s.money_row(d, "V2")
        self.assertEqual(paid["unique_correct"], 1)
        self.assertEqual(paid["tokens"], 240)
        self.assertEqual(paid["x_tokens"], 520)
        self.assertEqual(paid["end_to_end_tokens_per_unique"], 760)
        self.assertEqual(paid["calls"], 2)
        self.assertEqual(s.money_row(d, "V3")["calls"], 0)
        self.assertIsNone(paid["monetary_price"])

    def test_both_sides_of_change_and_duplicate_keys(self):
        lost = ["reject", U, "proof", False]
        rows = [row(fact="a", V2=lost), row(fact="b", V0=lost), row(fact="b", V0=lost)]
        d = s.sum_group(r.family_counts(rows))
        self.assertEqual(d["V0_V2_gained"], 1)
        self.assertEqual(d["V0_V2_lost"], 1)
        self.assertEqual(s.effects(d, "V0", "V2")["unique_delta"], 0)
        self.assertRaises(ValueError, r.family_counts, [row(), row(family="second")])

    def test_open_dispute_and_missed_research(self):
        false = ["accept", S, "as_submitted", False]
        danger = row(truth="reject", V0=false)
        disputed = row(truth="disputed", V0=false)
        neutral = row(V0=["open", U, "wait", False], coverage=S)
        blocked = row(
            gate="missing", truth="missing", V0=["missing", U, "missing", True]
        )
        d = s.metrics(s.counters([danger, disputed, neutral, blocked], "V0"))
        self.assertEqual(
            (d["wrong_accept"], d["accepted_disputed"], d["missed_research"]), (1, 1, 2)
        )
        self.assertEqual((d["technical"], d["unavailable"], d["n"]), (1, 1, 4))
        self.assertEqual(d["wrong_among_accepted_min"], 0.5)
        self.assertEqual(d["wrong_among_accepted_max"], 1)
        self.assertEqual(d["extra_research"], 1)
        self.assertFalse(s.complete(disputed))
        self.assertFalse(s.complete(blocked))

    def test_zero_denominators_and_cost_unknown(self):
        self.assertIsNone(s.metrics(Counter())["false_among_closed"])
        self.assertIsNone(
            s.money_row(Counter(), "V1")["verification_tokens_per_unique"]
        )
        d = Counter(V2_unique=1, V2_missing_usage=60)
        self.assertIsNone(s.money_row(d, "V2")["end_to_end_tokens_per_unique"])

    def test_whole_family_resampling(self):
        one = r.family_counts([row()])
        self.assertTrue(all(v["lo95"] is None for v in s.intervals(one)))
        both = r.family_counts([row(), row(family="another", fact="next")])
        target = next(
            d
            for d in s.intervals(both)
            if d["base"] == "V2" and d["metric"] == "tokens_saved"
        )
        self.assertEqual(
            (
                target["delta"],
                target["lo95"],
                target["hi95"],
                target["defined_resamples"],
            ),
            (1, 1, 1, 999),
        )

    def test_retry_wait_and_pause(self):
        records = [
            dict(
                started="2026-12-18T10:00:00Z",
                ended="2026-12-18T10:00:01Z",
                status="meter",
                usage=None,
                sent=False,
                elapsed_ms=1000,
            ),
            dict(
                started="2026-12-18T10:00:11Z",
                ended="2026-12-18T10:00:13Z",
                status="ok",
                usage=None,
                sent=True,
                elapsed_ms=2000,
            ),
        ]
        self.assertEqual(r.call_cost(records)[0]["elapsed_ms"], 13000)
        records[0]["status"] = "budget"
        self.assertEqual(r.call_cost(records)[0]["elapsed_ms"], 3000)

    def test_no_free_text_fields(self):
        self.assertEqual(
            r.model_field({"field": "sensitive unrecognised example"}), "other"
        )
        self.assertEqual(r.model_field({"field": "time of private event"}), "time")

    def test_synthetic_render_roundtrip(self):
        # Force arbitrary decisions to cover missing, switched and blocked rows without an AI.
        examples = []
        for i, entry in enumerate(suite()):
            disabled = entry["block"]
            examples.append(
                row(
                    case=entry["id"],
                    series=entry["series"],
                    gate=disabled,
                    truth=entry["truth"],
                    coverage=entry["coverage"],
                    family=entry["family"],
                    fact=entry["fact"],
                    mode="single",
                    call=entry["group"],
                    extraction={},
                    verification=(
                        {**row()["verification"]}
                        if not disabled
                        else dict.fromkeys(s.COST_KEYS, 0)
                    ),
                    V0=["reject", U, "fixture", False],
                )
            )
        groups = read(s.REPORTS / "WKA-01-PILOT-counts.json")["groups"]
        n = 0
        for g in groups:
            for mode in ("A", "C"):
                if mode not in g:
                    continue
                d = g[mode]
                share = g["n"] if mode == "C" else 1
                costs = {
                    k: d[k] for k in ("attempts", "calls", "input", "output", "cached")
                }
                for j in range(g["n"]):
                    n += 1
                    exists = j < d["valid"]
                    examples.append(
                        row(
                            case=f"R{n:03d}",
                            series="F" if g["series"] == "F" else "I",
                            gate="" if exists else "missing",
                            extraction=costs if mode == "C" or j == 0 else {},
                            verification=(
                                row()["verification"]
                                if exists
                                else dict.fromkeys(s.COST_KEYS, 0)
                            ),
                            family=str(g["family"]),
                            mode=mode,
                            share=share,
                            fact=str(g["family"]),
                            call=str(n),
                        )
                    )
        clusters = {
            a: {b: r.family_counts(s.select(examples, a, b)) for b in s.SCOPES}
            for a in s.SERIES
        }
        data = dict(
            schema=s.DATASET,
            operations=[
                dict(phase=k, tokens=120 * v, calls=v, attempts=v)
                for k, v in [("dev", 548), ("controls", 48)]
            ],
            groups=r.group_results(examples),
            calls=596,
            attempts=596,
            positions=596,
            tokens=120 * 596,
            cases=examples,
            clusters=clusters,
        )
        with patch.object(s, "intervals", return_value=[dict(metric="fiction")]):
            tables = s.create_tables(data)
            self.assertEqual(len(tables), 12)
            self.assertEqual(tables, s.create_tables(load(dump(data))))
        damaged = deepcopy(data)
        damaged["clusters"]["FI"]["plan"][0]["V0_unique"] = 1000
        self.assertRaises(ValueError, s.validate, damaged)

    def test_final_release_when_present(self):
        if s.COUNTS.exists() or s.MANIFEST.exists():
            s.verify_results()


if __name__ == "__main__":
    unittest.main()
