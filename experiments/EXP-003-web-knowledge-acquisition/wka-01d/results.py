"""Publish and verify a deterministic, aggregate-only WKA-01D decision package."""

from collections import Counter
import re
import sys
from time import perf_counter
import unittest

from guard import (
    HERE,
    EXP,
    VAULT,
    CANDIDATE,
    LABELS,
    check,
    dump,
    read,
    sha,
    secure,
    save,
    offline,
    live,
)
from assess import SCOPES, SIDES, scope_items, read_complete, evaluate, local_ledger
from panel import tests, availability, panel
from public import csv_bytes
from review_blind import FIELDS
from replay import AGG, REPORTS
import test_finish
import test_contract
import test_resume

RESULT = HERE / "observations.json"
STORE = VAULT / "paired-v4"
RULES = HERE / "analysis.sha256"
TABLE_NAMES = {"classes": "blind-classes"}
COLUMNS = {
    "agreement": "arm series n families outcome raw normalized invalid gained_norm lost_norm retained excluded",
    "fields": "arm series field n agree disagree review_required reviewed_pairs flagged_x flagged_y withheld_with_mismatch",
    "confusion": "arm series legacy x y n",
    "decisions": "arm series decision n",
    "rechecks": "arm series side reason n",
    "transitions": "arm series reference measure n both lost gained neither",
    "gates": "arm series side layer n missing single_class_forms affected status",
    "classes": "arm series scope pair selector side outcome tasks families need_tasks need_families",
    "support": "arm series subset outcome tasks families need_tasks need_families",
    "costs": "segment arm series side attempts calls no_send labels elapsed_ms submitted_ms input_bytes answer_bytes input_tokens cached output_tokens total warnings",
    "controls": "case expected retained",
    "variants": "arm series side n outcome_changed class_gain class_loss value_changed scope_changed time_changed",
    "applicability": "arm series scope pair selector tasks families compatible informative identical full_bytes selected_bytes saved20 v3_left v3_right x_left x_right x_both y_left y_right y_both",
    "blind-tests": "arm series side mode goal view method n hits abstain families gain lo95 hi95 p p_holm signal flags",
    "blind-frequencies": "arm series side mode field bucket supported refuted insufficient",
}


def locked():
    for line in RULES.read_text("ascii").splitlines():
        value, name = line.split("  ")
        path = secure(EXP / name)
        check(
            EXP in path.parents and sha(path.read_bytes()) == value,
            "analysis code changed",
        )


def support(data, labels, records):
    rows = []
    for arm, s in SCOPES:
        sample = scope_items(data, s)
        for label in LABELS:
            for subset in ("legacy", "x", "y", "both", "both_legacy", "retained"):
                selected = []
                for t, d, j in sample:
                    sides = labels[arm, t]
                    same = all(a["outcome"] == label for a in sides.values())
                    if (
                        subset == "legacy"
                        and j["outcome"] == label
                        or subset in SIDES
                        and sides[subset]["outcome"] == label
                        or subset == "both"
                        and same
                        or subset == "both_legacy"
                        and same
                        and j["outcome"] == label
                        or subset == "retained"
                        and records[arm, t]["retained"]
                        and same
                    ):
                        selected.append(d["family"])
                n = len(selected)
                f = len(set(selected))
                rows.append(
                    dict(
                        arm=arm,
                        series=s,
                        subset=subset,
                        outcome=label,
                        tasks=n,
                        families=f,
                        need_tasks=max(0, 20 - n),
                        need_families=max(0, 5 - f),
                    )
                )
    return rows


def changes(data, labels):
    rows = []
    for arm in ("which", "confirmed"):
        for side in SIDES:
            c = Counter()
            for t, d, j in scope_items(data, "I"):
                old = labels["original", t][side]
                new = labels[arm, t][side]
                c.update(
                    dict(
                        n=1,
                        outcome_changed=old["outcome"] != new["outcome"],
                        class_gain=old["outcome"] != j["outcome"] == new["outcome"],
                        class_loss=old["outcome"] == j["outcome"] != new["outcome"],
                        value_changed=old["value"] != new["value"],
                        scope_changed=old["scope"] != new["scope"],
                        time_changed=any(
                            old[k] != new[k]
                            for k in ("observed_at", "event_at", "event_end")
                        ),
                    )
                )
            rows.append(dict(arm=arm, series="I", side=side, **c))
    return rows


def gather():
    locked()
    started = perf_counter()
    data, labels, costs, state = read_complete()
    loaded = perf_counter()
    records, measures = evaluate(data, labels)
    paired = local_ledger(data, labels, records)
    reviewed = perf_counter()
    stats = panel(data, labels, records)
    material = dict(
        candidate=CANDIDATE,
        control_version="1.0.2",
        state=state,
        costs=costs,
        **measures,
        **stats,
        support=support(data, labels, records),
        variants=changes(data, labels),
        controls=test_finish.controls(),
    )
    elapsed = dict(
        integrity=round(loaded - started, 3),
        review=round(reviewed - loaded, 3),
        diagnostics=round(perf_counter() - reviewed, 3),
    )
    live()
    return material, paired, elapsed


def printable(rows, first):
    check(rows, "empty table")
    columns = first.split()
    available = set().union(*(r.keys() for r in rows))
    check(set(columns) <= available, "unexpected table schema")
    columns += sorted(available - set(columns))
    check(all(set(r) == available for r in rows), "inconsistent table columns")
    return csv_bytes(rows, " ".join(columns))


def outputs(o):
    stats = tests(o["hist"])
    matrix = availability(o["matrix"], o["classes"], o["agreement"], o["gates"], stats)
    source = dict(
        o,
        **{
            "blind-tests": stats,
            "blind-frequencies": o["frequencies"],
            "applicability": matrix,
        },
    )
    files = {}
    for name, columns in COLUMNS.items():
        file = (
            HERE / (name + ".csv")
            if name.startswith("blind-")
            else REPORTS / ("WKA-01D-" + TABLE_NAMES.get(name, name) + ".csv")
        )
        files[file] = printable(source[name], columns)
    return files


def verify(o):
    check(o["candidate"] == CANDIDATE and o["control_version"] == "1.0.2", "version")
    state = o["state"]
    check(
        state["status"] == "complete"
        and state["quota_stop"] == 90
        and state["dev_ok"] == state["dev_sent"] == 364
        and state["probe_ok"] == 2
        and state["pairs"] == 182
        and not state["pending"]
        and not state["missing_usage"],
        "completion",
    )
    check(
        o["controls"] == test_finish.controls()
        and len(o["controls"]) == 40
        and all(r["expected"] == r["retained"] for r in o["controls"]),
        "synthetic controls",
    )
    check(
        sum(r["n"] for r in o["agreement"]) == 640 and len(o["agreement"]) == 6, "views"
    )
    legacy = {r["series"]: r for r in read(AGG)["history"]}
    for arm, s in SCOPES:

        def rows(key):
            return [r for r in o[key] if r["arm"] == arm and r["series"] == s]

        (x,) = rows("agreement")
        n = x["n"]
        check(
            n == legacy[s]["n"] and x["old_complete"] == legacy[s]["v3_complete"],
            "same parent set",
        )
        check(
            x["normalized"] == x["raw"] + x["gained_norm"] - x["lost_norm"]
            and x["retained"] <= x["normalized"] <= x["outcome"] <= n
            and x["retained"] + x["excluded"] == n,
            "agreement stages",
        )
        check(
            x["need_raw"] == max(0, (90 * n + 99) // 100 - x["raw"])
            and x["need_outcome"] == max(0, (95 * n + 99) // 100 - x["outcome"]),
            "agreement threshold",
        )
        check(
            sum(r["n"] for r in rows("confusion")) == n
            and sum(r["n"] for r in rows("confusion") if r["x"] == r["y"])
            == x["outcome"],
            "joint outcomes",
        )
        check(
            sum(r["n"] for r in rows("decisions")) == n
            and sum(r["n"] for r in rows("decisions") if r["decision"] == "retain")
            == x["retained"],
            "retained",
        )
        check(
            {r["field"] for r in rows("fields")} == set(FIELDS)
            and all(
                r["agree"] + r["disagree"] == r["reviewed_pairs"] == n
                and bool(r["review_required"]) == (r["disagree"] >= 2)
                for r in rows("fields")
            ),
            "field re-audit",
        )
        check(
            all(
                r["n"] == n == r["both"] + r["lost"] + r["gained"] + r["neither"]
                and r["both"] + r["gained"] == x[r["measure"]]
                for r in rows("transitions")
            ),
            "paired effects",
        )
        for side in SIDES:
            check(
                sum(r["n"] for r in rows("rechecks") if r["side"] == side) == n,
                "reader counts",
            )
            check(
                sum(r["labels"] for r in rows("costs") if r["side"] == side) == n,
                "technical coverage",
            )
            check(
                sum(r["tasks"] for r in rows("support") if r["subset"] == side) == n,
                "class count",
            )
        check(
            sum(r["tasks"] for r in rows("support") if r["subset"] == "retained")
            == x["retained"],
            "kept subset",
        )
    for r in o["matrix"]:
        check(
            all(
                r[side + "_both"]
                <= min(r[side + "_left"], r[side + "_right"])
                <= r["tasks"]
                for side in SIDES
            ),
            "proof intersection",
        )
        check(0 <= r["selected_bytes"] <= r["full_bytes"], "byte budget")
        if r["pair"] in ("AB", "CD"):
            check(
                r["informative"] + r["identical"] == r["compatible"],
                "reduction denominator",
            )
        else:
            check(
                r["v3_left"] == r["v3_right"]
                and all(r[k + "_left"] == r[k + "_right"] for k in SIDES),
                "symmetric proof",
            )
        for side in SIDES:
            subset = [
                a
                for a in o["classes"]
                if a["side"] == side
                and all(
                    a[k] == r[k] for k in ("arm", "series", "scope", "pair", "selector")
                )
            ]
            check(
                len(subset) == 3 and sum(a["tasks"] for a in subset) == r["tasks"],
                "matrix totals",
            )
    cost = Counter()
    for r in o["costs"]:
        check(
            r["attempts"] == r["calls"] + r["no_send"]
            and 0 <= r["cached"] <= r["input_tokens"]
            and r["input_tokens"] + r["output_tokens"] == r["total"],
            "token accounting",
        )
        cost.update({k: r[k] for k in ("calls", "attempts", "total", "labels")})
    check(
        cost
        == dict(
            calls=366, attempts=state["attempts"], total=state["tokens"], labels=1282
        ),
        "costs",
    )
    check(
        all(
            r["part"] == "dev"
            and r["side"] in SIDES
            and r["arm"] in ("original", "which", "confirmed")
            and all(0 <= a <= n and 0 <= b <= n for n, a, b in r["clusters"])
            for r in o["hist"]
        ),
        "diagnostic aggregates",
    )
    # Do not serialize names, closed keys, text fragments, answers or evidence fingerprints.
    exposed = dump(o).decode().lower()
    check(
        not re.search(r"[0-9a-f]{24,}|https?://|\.local[\\/]|[a-z]:[\\/]", exposed),
        "unsafe literal",
    )
    forbidden = (
        "question",
        "requirement",
        "mention",
        "representation",
        "quote",
        "identifier",
        "subject",
        "raw_answer",
        "version_id",
        "session_sha",
    )
    check(all(f'"{k}":' not in exposed for k in forbidden), "private fields")


def run(mode):
    if mode == "--verify":
        locked()
        suite = unittest.TestSuite(
            unittest.defaultTestLoader.loadTestsFromModule(m)
            for m in (test_contract, test_resume, test_finish)
        )
        check(unittest.TextTestRunner().run(suite).wasSuccessful(), "synthetic test")
        o = read(RESULT)
        verify(o)
        for path, raw in outputs(o).items():
            check(path.read_bytes() == raw, "regenerated table differs")
    else:
        o, rows, duration = gather()
        verify(o)
        files = {RESULT: dump(o) + b"\n", **outputs(o)}
        ledger = dump(rows) + b"\n"
        if mode == "--issue":
            check(
                not STORE.exists() and not any(path.exists() for path in files),
                "already issued",
            )
            save(STORE / "records.json", ledger)
            save(STORE / "seal.sha256", (sha(ledger) + "\n").encode())
            save(STORE / "timing.json", duration)
            for path, raw in files.items():
                save(path, raw)
        check(
            secure(STORE / "records.json").read_bytes() == ledger
            and secure(STORE / "seal.sha256").read_text("ascii").strip() == sha(ledger),
            "paired ledger changed",
        )
        for path, raw in files.items():
            check(path.read_bytes() == raw, "mismatch: " + path.name)
        print(dump(duration).decode())
    print(
        "WKA-01D",
        mode,
        "OK",
        o["state"]["dev_ok"],
        "dev packets,",
        len(o["hist"]),
        "diagnostics",
    )


if __name__ == "__main__":
    sys.addaudithook(offline)
    check(
        sys.argv[1:] in (["--verify"], ["--issue"], ["--replay"]),
        "usage: results.py --verify|--issue|--replay",
    )
    run(sys.argv[1])
