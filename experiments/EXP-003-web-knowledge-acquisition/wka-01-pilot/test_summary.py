"""Recalculation and scoring regressions. Only invented data."""

from copy import deepcopy
from unittest import TestCase, main

from common import dump, load
from offline import facts, counts, transitions, cohort, receipt
from summary import (
    classify,
    intervals,
    ratio,
    metrics_csv,
    pairs_csv,
    recalculate,
    side,
)


def example(family, n, number, series="F", missing=False):
    slots = [str(x) for x in range(n)]
    g = dict(
        series=series,
        number=number,
        family=family,
        order="A" if series == "S" else "AC",
        tasks=slots,
        modes={},
    )
    for mode in g["order"]:
        failure = missing and mode == "C"
        answers = {}
        for tid in slots:
            truth = family + "/" + tid
            score = dict(
                expected="supported",
                prediction="technical" if failure else "supported",
                truth=truth,
                found=None if failure else truth,
                semantic=not failure,
                proved=not failure,
                errors=["technical"] if failure else [],
            )
            answers[tid] = dict(
                score=score,
                sent=True,
                completed=not failure,
                call=tid if mode == "A" else "C",
                gold=dict(series=series),
                answer={"ok": True} if not failure else None,
                raw=[],
                hits=[],
            )
        logs = [
            dict(
                sent=True,
                usage=dict(
                    inputTokens=11, cachedInputTokens=5, outputTokens=3, totalTokens=14
                ),
                started="2026-01-01T01:00:00+00:00",
                ended="2026-01-01T01:00:01+00:00",
                seconds=0.123,
                elapsed=1.0,
                status="timeout" if failure else "ok",
                items=[],
                events={},
                session_sha=f"{number}{mode}{i}",
            )
            for i in range(n if mode == "A" else 1)
        ]
        g["modes"][mode] = dict(answers=answers, logs=logs, extras=0)
    return g


class Tests(TestCase):
    def test_repeat(self):
        s = dict(truth="one", found="one", semantic=True, proved=False)
        rows = [
            s,
            dict(s, proved=True),
            dict(s, truth="two", found="bad", semantic=False),
        ]
        self.assertEqual(
            facts(rows, "proved"),
            (dict(tp=1, fp=1, fn=1, duplicates=1, direct=3), {"one"}),
        )
        self.assertEqual(facts([s], "proved")[0]["fn"], 1)
        self.assertEqual(facts([s], "proved")[0]["fp"], 1)

    def test_grouped_failure(self):
        g = example("alpha", 6, 1, missing=True)
        self.assertEqual(transitions(g), (0, 6, 0))
        self.assertEqual(counts(g["modes"]["C"])["attempts"], 1)
        self.assertEqual(counts(g["modes"]["C"])["valid"], 0)
        self.assertEqual(counts(g["modes"]["A"])["tokens"], 84)
        c = cohort([g], "AC")
        self.assertEqual(intervals(c["families"])["proved"]["interval"], [-1, -1])
        self.assertEqual(classify(c["C"]["confusion"])["macro"], 0)

    def test_matrix(self):
        m = classify(
            dict(
                supported=dict(supported=1, technical=1),
                insufficient=dict(supported=1, insufficient=1),
            )
        )
        self.assertEqual(m["by_class"]["supported"]["precision"], 0.5)
        self.assertEqual(m["by_class"]["insufficient"]["false_support_rate"], 0.5)
        self.assertEqual(m["classes"], ["supported", "insufficient"])
        self.assertIsNone(ratio(0, 0))

    def test_independent_seed(self):
        a = example("alpha", 6, 1)
        b = example("beta", 2, 2, missing=True)
        c = cohort([a, b], "AC")
        self.assertEqual(intervals(c["families"]), intervals(c["families"]))
        self.assertEqual(intervals(c["families"])["proved"]["delta"], -0.25)

    def test_incomplete_usage(self):
        g = example("alpha", 3, 1)
        d = g["modes"]["A"]
        d["logs"][1]["usage"] = None
        d["logs"].append(dict(d["logs"][1], sent=False, status="transport"))
        counts_a = counts(d)
        self.assertEqual(counts_a["attempts"], 4)
        self.assertEqual(counts_a["calls"], 3)
        self.assertEqual(counts_a["missing_usage"], 1)
        s = side([dict(n=3, A=counts_a)], cohort([g], "A"), "A")
        self.assertIsNone(s["costs"]["tokens"]["total"])
        self.assertEqual(s["costs"]["process_ms"]["total"], 4000)

    def test_csv_round_trip(self):
        # Same cardinalities as the plan, including repeated observations and technical losses.
        groups = []
        for i in range(31):
            g = example(f"F{i % 5}", 6, i + 1, missing=(i == 2))
            for m, d in g["modes"].items():
                for j, item in enumerate(d["answers"].values()):
                    key = (
                        "F"
                        + str(i % 5)
                        + "/"
                        + str(i % 21 if i < 21 else i - 10)
                        + "/"
                        + str(j)
                    )
                    item["score"].update(
                        truth=key, found=key if item["answer"] else None
                    )
            groups.append(g)
        for i in range(25):
            g = example(f"I{i % 12}", 3, i + 32, "I", missing=(i == 3))
            for d in g["modes"].values():
                for j, item in enumerate(d["answers"].values()):
                    k = "I" + str(i * 3 + j) if i * 3 + j < 56 else None
                    item["score"].update(truth=k, found=k if item["answer"] else None)
                    if k is None:
                        item["score"]["expected"] = "insufficient"
                        if item["answer"]:
                            item["score"]["prediction"] = "insufficient"
            groups.append(g)
        for i in range(36):
            g = example(f"I{6 + i % 10}", 1, i + 57, "S")
            v = g["modes"]["A"]["answers"]["0"]["score"]
            v.update(
                truth=f"single{i}" if i < 29 else None,
                found=f"single{i}" if i < 29 else None,
            )
            if i >= 29:
                v.update(expected="insufficient", prediction="insufficient")
            groups.append(g)
        r = receipt(groups, dict(revision="synthetic"), dict(missing=0))
        first = recalculate(r)
        again = load(dump(r))
        self.assertEqual(first["F_plan"]["C"]["facts"]["proved"]["unique"], 126)
        self.assertEqual(first["I_complete"]["A"]["groups"], 24)
        self.assertEqual(metrics_csv(first), metrics_csv(recalculate(again)))
        self.assertEqual(pairs_csv(r["groups"]), pairs_csv(again["groups"]))
        poisoned = deepcopy(r)
        poisoned["groups"][0]["C"]["tokens"] += 1
        self.assertRaises(ValueError, recalculate, poisoned)


if __name__ == "__main__":
    main()
