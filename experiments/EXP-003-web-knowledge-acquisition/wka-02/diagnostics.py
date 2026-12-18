"""Post-hoc views of the frozen public cases. Never change the registered labels."""

from collections import Counter
from fiction import suite
from summaries import COUNTS, REPORTS, VARIANTS, counters, metrics
from verify import csv_bytes
from contract import check, read


def rendered():
    rows = read(COUNTS)["cases"]
    controls = {r["id"]: r["family"] for r in suite()}
    views = []
    for label, dropped in [
        ("registered", set()),
        ("without_mill", {"mill"}),
        ("without_mill_intent", {"mill", "intent"}),
    ]:
        subset = [
            r
            for r in rows
            if r["case"] in controls and controls[r["case"]] not in dropped
        ]
        for v in VARIANTS:
            views.append(dict(view=label, variant=v, **metrics(counters(subset, v))))
    transitions = Counter(
        (
            row["series"],
            row["truth"],
            row["model_decision"],
            row["model_closure"],
            row["V2"][0],
            row["V2"][1],
            row["V2"][2],
        )
        for row in rows
        if not row["gate"]
    )
    model = [
        dict(
            series=s,
            reference=truth,
            raw_decision=a,
            raw_closure=b,
            decision=c,
            closure=d,
            reason=reason,
            count=count,
        )
        for (s, truth, a, b, c, d, reason), count in sorted(transitions.items())
    ]
    return {
        REPORTS / "WKA-02-control-sensitivity.csv": csv_bytes(views),
        REPORTS / "WKA-02-model.csv": csv_bytes(model),
    }


def audit():
    for p, buf in rendered().items():
        check(p.read_bytes() == buf, "diagnostic table")


if __name__ == "__main__":
    audit()
    print("Post-hoc WKA-02 views verified")
