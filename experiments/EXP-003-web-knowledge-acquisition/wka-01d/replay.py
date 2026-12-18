"""Offline replay of dev support, classification diagnostics and pre-v4 review. No model."""

from collections import Counter
from itertools import combinations
import re
import sys
from time import perf_counter

from guard import (
    HERE,
    EXP,
    VAULT,
    CUT,
    CANDIDATE,
    VERSION,
    check,
    dump,
    sha,
    read,
    member,
    source,
    load,
    offline,
    LABELS,
    save,
    secure,
    live,
)
from inputs import fetch, bind_queue, question, FORMS
from semantics import quantity, moment
from blind import frozen
from pairs import classify, sufficient, fact
from diagnostics import prepare_metrics, statistics
from review_rules import classification_gate
from agreement import difference, difference_v3
from dispatch import conflicts
from selector import select
from reader import validate
from review import refs
from public import csv_bytes

REPORTS = EXP / "reports"
ISSUE = VAULT / "migration"
AGG = HERE / "aggregate.json"


def table(d, j, blocks):
    """Check distinct gap, observed and offered fields against table dependencies."""
    proposal = j.get("proposed")
    columns = [b["text"] for b in blocks[3:5]]
    period = re.search(r"\d{4}-\d{2}-\d{2}", j["requirement"])[0]
    dates = [i for i, b in enumerate(columns) if b.startswith(period)]
    name = re.search("активов|обязательств|капитала", j["requirement"])[0]
    n = ("активов", "обязательств", "капитала").index(name)
    relation = ("balance_assets", "balance_liabilities", "balance_equity")[n]
    scale = {
        "млн российских рублей": "1000000",
        "млрд российских рублей": "1000000000",
    }[blocks[2]["text"]]

    def convert(x):
        return quantity(
            dict(value=x, qualifier="exact", upper="", scale=scale, unit="RUB")
        )

    tested = convert(proposal) if proposal is not None else None
    record = dict(
        mention=blocks[0]["text"],
        subject_kind="group",
        identity="unresolved",
        scope="consolidated",
        role="reporter",
        predicate=relation,
        predicate_version=1,
        proposed=tested,
        period=moment(period),
        source_unit=blocks[2]["text"],
        scale=scale,
        context=blocks[1]["text"],
    )
    if j["outcome"] == "insufficient":
        check(
            not dates
            and j["method"] == "period"
            and {0, 1, 2, 3, 4, 5 + 3 * n} <= set(refs(j)),
            "K gap",
        )
        return dict(
            **record,
            value=None,
            missing="period",
            reason="period",
            columns=columns,
            review="needs_explicit_scan",
        )
    check(len(dates) == 1, "ambiguous time")
    col = dates[0]
    cell = 6 + n * 3 + col
    check(
        cell == refs(j)[-1] and {0, 1, 2, 3 + col, 5 + n * 3, cell} == set(refs(j)),
        "fiscal dependencies",
    )
    f = d["doc"]["blocks"][cell]
    check(
        f["row"] == n + 1
        and f["column"] == col + 1
        and f["header"] == f"b{3+col}"
        and f["row_header"] == f"b{5+n*3}"
        and f["unit"] == "b2",
        "cell map",
    )
    a = j["assertion"]
    observed = convert(blocks[cell]["text"])
    check(
        observed == convert(j.get("actual") or a["value"])
        and a["time"] == period
        and a["unit"] == blocks[2]["text"]
        and a["relation"] == "итог " + name
        and "консолидированные" in a["scope"],
        "fiscal assertion",
    )
    if tested:
        check(
            (observed["lower"] == tested["lower"]) == (j["outcome"] == "supported"),
            "K incompatibility",
        )
    return dict(
        **record,
        value=observed,
        observed_at=moment(period),
        polarity="positive",
        modality="actual",
        qualifier=a["scope"],
        header=columns[col],
        review="typed_observation",
    )


def migrate(data):
    jobs = data["jobs"]
    ledger = []
    for k, (d, j) in jobs.items():
        s = j["series"]
        doc = d["doc"]
        base = dict(
            source=k,
            parent=j["parent"],
            version=doc["version_id"],
            representation=doc["representation"]["sha256"],
            published=doc["source"]["published_at"],
            as_of=CUT,
            series=s,
            original=j,
            rights=doc["source"]["rights"],
            attribution=doc["source"]["attribution"],
            family=d["family"],
        )
        if s in "FK":
            canonical = table(d, j, data["blocks"][d["id"]])
        else:
            canonical = dict(review="needs_semantic_annotation", predicate=None)
        ledger.append(
            dict(
                **base,
                action="preserve",
                reason=canonical["review"],
                projection=canonical,
            )
        )
        if s == "I":
            for arm in FORMS[1:]:
                ledger.append(
                    dict(
                        source=k,
                        parent=k,
                        version=base["version"],
                        series=s,
                        action=arm,
                        question=question(j["requirement"], arm),
                        reason="paired_surface_form",
                        family=d["family"],
                    )
                )
    return ledger


def history(data):
    index = source()
    reviews = load(member(index, "evaluator/review.json"))
    decisions = load(member(index, "evaluator/decisions.json"))
    check(reviews.keys() == decisions.keys() == data["jobs"].keys(), "review coverage")
    rows = []
    disagreements = []
    for s in "FILK":
        counts = Counter()
        kinds = Counter()
        values = [(k, d, j) for k, (d, j) in data["jobs"].items() if j["series"] == s]
        for t, d, j in values:
            review = reviews[t]
            doc = d["doc"]
            check(
                review["split"] == "dev"
                and not review["diagnostic"]
                and review["series"] == s
                and review["version"] == doc["version_id"]
                and review["representation"] == doc["representation"]["id"],
                "review binding",
            )
            a, b = review["first"], review["blind"]
            is_table = s in "FK"
            old = difference_v3(a, b, is_table)
            if b["value"] is not None:
                value = (
                    str(b["value"]).replace(".", ",") if is_table else str(b["value"])
                )
                if not any(
                    value.lower() in data["blocks"][d["id"]][i]["text"].lower()
                    for i in b["refs"]
                ):
                    old.append("unanchored")
            check(old == review["errors"], "historical replay")
            strict = set(difference(a, b, is_table))
            if "unanchored" in old:
                strict.add("unanchored")
            counts.update(
                dict(
                    outcome=a["outcome"] == b["outcome"],
                    v3_complete=not old,
                    strict_complete=not strict,
                    changed=set(old) != strict,
                    new_loss=bool(strict and not old),
                    new_gain=bool(old and not strict),
                    gaps=a["outcome"] == "insufficient",
                    prior_resolution=bool(old),
                )
            )
            for kind in ("alternative", "reason", "modality"):
                counts["prior_" + kind] += int(kind in decisions[t])
            for mode, fields in (("v3", old), ("strict", strict)):
                kinds.update((mode, k) for k in set(fields))
        n = len(values)
        rows.append(dict(series=s, n=n, **counts))
        for (mode, field), count in sorted(kinds.items()):
            disagreements.append(
                dict(
                    series=s,
                    rule=mode,
                    field=field,
                    errors=count,
                    n=n,
                    review_category=count >= 2,
                )
            )
    return rows, disagreements


def fit_groups(data, s, pair):
    seen = set()
    for g in data["schedule"]:
        if data["jobs"][g["tasks"][0]][1]["series"] != s:
            continue
        here = set()
        ids = []
        for t in g["tasks"]:
            key = fact(data["jobs"][t][1])
            if key not in seen and key not in here:
                ids.append(t)
                here.add(key)
        if len(ids) < (1 if pair in ("A", "AB") else 2):
            continue
        seen.update(here)
        yield g, ids


def pairs(data):
    rows = []
    labels = []
    for s in "FILK":
        for p in (("A",) if s == "K" else ("AC", "BD", "AB", "CD")):
            fit = list(fit_groups(data, s, p))
            if p in ("A", "AC"):
                methods = ["full"]
            else:
                methods = ["baseline", "current"]
            for method in methods:
                counts = Counter(compatible=len(fit))
                included = []
                for g, ids in fit:
                    blocks = data["blocks"][g["version"]]
                    full = set(range(len(blocks)))
                    sel = (
                        full
                        if method == "full"
                        else set(data["choices"][g["group"]][method])
                    )
                    size = sum(1 + len(blocks[i]["text"].encode()) for i in sel)
                    counts["full_bytes"] += g["full_bytes"]
                    counts["selected_bytes"] += size
                    counts["identical"] += int(full == sel)
                    counts["saved20"] += int(5 * size <= 4 * g["full_bytes"])
                    if p in ("AB", "CD") and full == sel:
                        continue
                    counts["informative_sets"] += 1
                    for t in ids:
                        d, j = data["jobs"][t]
                        included.append((d, j))
                        a, b = (
                            classify(j, full if k in "AC" else sel, full)
                            for k in (p[0], p[-1])
                        )
                        x, y = sufficient(a), sufficient(b)
                        counts.update(
                            dict(
                                left=x,
                                right=y,
                                both=x and y,
                                lost=x and not y,
                                gained=y and not x,
                            )
                        )
                        counts[b] += 1
                row = dict(
                    series=s,
                    pair=p,
                    method=method,
                    compatible=counts["compatible"],
                    identical=counts["identical"],
                    informative_sets=counts["informative_sets"],
                    tasks=len(included),
                    families=len({d["family"] for d, j in included}),
                    direct=len({fact(j) for d, j in included if j["kind"] == "direct"}),
                    **{
                        k: counts[k]
                        for k in "left right both lost gained value context boundary alternative full_bytes selected_bytes".split()
                    },
                    saved20=counts["saved20"] if p in ("AB", "CD") else None,
                )
                rows.append(row)
                for y in LABELS:
                    subset = [(d, j) for d, j in included if j["outcome"] == y]
                    labels.append(
                        dict(
                            series=s,
                            pair=p,
                            method=method,
                            outcome=y,
                            tasks=len(subset),
                            families=len({d["family"] for d, j in subset}),
                        )
                    )
    return rows, labels


def followup(data):
    """Blind request policy. Only the byte-delta and requested indices depend on selection."""
    counts = Counter()
    for g in data["schedule"]:
        if data["jobs"][g["tasks"][0]][1]["series"] != "L":
            continue
        full = data["blocks"][g["version"]]
        chosen = set(g["selected"])
        whole = set(range(len(full)))
        need = sorted(whole - chosen)
        extra = [full[i] for i in need]
        counts["sets"] += 1
        counts["requests"] += bool(need)
        counts["base"] += g["kept_bytes"]
        counts["supplement"] += sum(1 + len(b["text"].encode()) for b in extra)
        counts["full"] += g["full_bytes"]
        if need:
            old = data["packets"][g["group"]]["D"][0]
            raw = dump(dict(old, blocks=extra))
            counts["request_bytes"] += len(raw)
            additional = validate(raw)["blocks"]
            mapping = {b["id"]: i for i, b in enumerate(full)}
            restored = sorted(
                [*old["blocks"], *additional], key=lambda b: mapping[b["id"]]
            )
            check(restored == full, "context replay")
        for t in g["tasks"]:
            j = data["jobs"][t][1]
            counts["n"] += 1
            counts["before"] += sufficient(classify(j, chosen, whole))
            counts["after"] += sufficient(classify(j, chosen | set(need), whole))
    return dict(counts)


def rewrite(data, arm):
    packets = {}
    for g in data["schedule"]:
        if data["jobs"][g["tasks"][0]][1]["series"] != "I":
            continue
        group = data["packets"][g["group"]]
        whole = group["C"][0]
        tasks = [
            dict(t, requirement=question(t["requirement"], arm)) for t in whole["tasks"]
        ]
        revised = [
            dict(data["jobs"][t["id"]][1], requirement=t["requirement"]) for t in tasks
        ]
        check(
            not any(conflicts(a, b) for a, b in combinations(revised, 2)),
            "new conflict",
        )
        indices = select(whole["blocks"], tasks, whole["subject"])
        short = [whole["blocks"][i] for i in indices]
        packets[g["group"]] = {}
        for mode in "ABCD":
            units = [[t] for t in tasks] if mode in "AB" else [tasks]
            packets[g["group"]][mode] = [
                validate(
                    dump(
                        dict(
                            whole,
                            tasks=sub,
                            blocks=short if mode in "BD" else whole["blocks"],
                        )
                    )
                )
                for sub in units
            ]
    return packets


def diagnostics(data):
    all_hist = {}
    frequencies = []
    gates = []
    for arm in FORMS:
        packets = data["packets"] if arm == "original" else rewrite(data, arm)
        hist, freq = prepare_metrics(data["docs"], packets)
        if arm == "original":
            check(
                csv_bytes(statistics(hist))
                == (EXP / "wka-01c/diagnostics.csv").read_bytes(),
                "diagnostic drift",
            )
            check(
                csv_bytes(
                    freq, "series part mode field bucket supported refuted insufficient"
                )
                == (EXP / "wka-01c/frequencies.csv").read_bytes(),
                "frequency drift",
            )
        all_hist[arm] = hist
        frequencies.extend(dict(arm=arm, **r) for r in freq)
        for s in ("FILK" if arm == "original" else "I"):
            subset = [j for d, j in data["jobs"].values() if j["series"] == s]
            for layer in (
                ["visible"] if arm == "original" else ["visible", "embedded"]
            ):
                jobs = (
                    [
                        dict(j, requirement=question(j["requirement"], arm))
                        for j in subset
                    ]
                    if layer == "visible"
                    else subset
                )
                gate = classification_gate(jobs)
                gates.append(
                    dict(
                        arm=arm,
                        series=s,
                        layer=layer,
                        n=len(subset),
                        missing="|".join(gate["missing"]),
                        unambiguous=len(gate["hints"]),
                        affected=sum(sum(v.values()) for v in gate["hints"].values()),
                        status=gate["status"],
                    )
                )
    return all_hist, frequencies, gates


def calculate():
    sys.addaudithook(offline)
    frozen()
    data = fetch()
    bind_queue(data["docs"])
    aggregate = dict(
        candidate=CANDIDATE,
        version=VERSION,
        tasks=len(data["jobs"]),
        documents=len(data["docs"]),
        groups=len(data["schedule"]),
        calls=sum(len(v) for a in data["packets"].values() for v in a.values()),
    )
    aggregate["pairs"], aggregate["classes"] = pairs(data)
    aggregate["context"] = followup(data)
    aggregate["history"], aggregate["differences"] = history(data)
    ledger = migrate(data)
    counts = Counter((r["series"], r["action"], r["reason"]) for r in ledger)
    aggregate["changes"] = [
        dict(series=s, action=action, reason=why, n=n)
        for (s, action, why), n in sorted(counts.items())
    ]
    aggregate["diagnostics"], aggregate["frequencies"], aggregate["forms"] = (
        diagnostics(data)
    )
    live()
    return aggregate, ledger


def gate(rows):
    for r in rows:
        yield dict(
            **r,
            need_tasks=max(0, 20 - r["tasks"]),
            need_families=max(0, 5 - r["families"]),
        )


def tables(data):
    matrix = []
    for r in gate(data["pairs"]):
        n = r["tasks"]
        sufficient = n > 0 and 10 * min(r["left"], r["right"]) >= 9 * n
        reduction = (
            None if r["saved20"] is None else r["saved20"] * 5 >= 4 * r["compatible"]
        )
        matrix.append(
            dict(
                **r,
                proof90=sufficient if n else None,
                reduction80=reduction,
                numeric_gate=(
                    "PASS"
                    if sufficient
                    and reduction is not False
                    and not r["need_tasks"]
                    and not r["need_families"]
                    else "BLOCKED"
                ),
            )
        )
    metrics = [
        dict(arm=arm, **r)
        for arm in FORMS
        for r in statistics(data["diagnostics"][arm])
    ]
    return {
        REPORTS
        / "WKA-01D.csv": csv_bytes(
            matrix,
            "series pair method compatible identical informative_sets tasks families direct left right both lost gained value context boundary alternative full_bytes selected_bytes saved20 need_tasks need_families proof90 reduction80 numeric_gate",
        ),
        REPORTS
        / "WKA-01D-classes.csv": csv_bytes(
            list(gate(data["classes"])),
            "series pair method outcome tasks families need_tasks need_families",
        ),
        REPORTS
        / "WKA-01D-review.csv": csv_bytes(
            data["history"],
            "series n outcome v3_complete strict_complete changed new_loss new_gain gaps prior_resolution prior_alternative prior_reason prior_modality",
        ),
        REPORTS
        / "WKA-01D-differences.csv": csv_bytes(
            data["differences"], "series rule field errors n review_category"
        ),
        REPORTS
        / "WKA-01D-forms.csv": csv_bytes(
            data["forms"], "arm series layer n missing unambiguous affected status"
        ),
        REPORTS
        / "WKA-01D-context.csv": csv_bytes(
            [data["context"]],
            "sets requests base supplement full request_bytes n before after",
        ),
        HERE / "changes.csv": csv_bytes(data["changes"], "series action reason n"),
        HERE / "diagnostics.csv": csv_bytes(metrics),
        HERE
        / "frequencies.csv": csv_bytes(
            data["frequencies"],
            "arm series part mode field bucket supported refuted insufficient",
        ),
    }


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--issue"]), "usage: replay.py [--issue]")
    started = perf_counter()
    data, ledger = calculate()
    records = dict(
        source=read(VAULT / "source.json"), candidate=CANDIDATE, decisions=ledger
    )
    files = {AGG: dump(data) + b"\n", **tables(data)}
    if sys.argv[1:]:
        check(
            not ISSUE.exists() and not any(p.exists() for p in files), "already issued"
        )
        save(ISSUE / "records.json", records)
        save(ISSUE / "seal.sha256", (sha(dump(records) + b"\n") + "\n").encode())
        for path, raw in files.items():
            save(path, raw)
    check(
        read(secure(ISSUE / "records.json")) == records
        and secure(ISSUE / "seal.sha256").read_text("ascii").strip()
        == sha(dump(records) + b"\n"),
        "migration changed",
    )
    for path, raw in files.items():
        check(path.read_bytes() == raw, "aggregate changed")
    print(
        "Dev replay OK",
        data["tasks"],
        "originals,",
        len(ledger),
        "ledger rows,",
        data["calls"],
        "requests,",
        round(perf_counter() - started, 2),
        "s",
    )
