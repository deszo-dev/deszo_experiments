"""Pre-collection bounds. Only published counts and the permitted queue enter here."""

import csv
from pathlib import Path
from io import StringIO

HERE = Path(__file__).resolve().parent
LABELS = ("supported", "refuted", "insufficient")
PAIRS = ("AC", "BD", "AB", "CD")


def forecast():
    with (HERE.parent / "reports/WKA-01B.csv").open(encoding="utf8") as file:
        v2 = {
            (r["series"], r["split"], r["metric"], r["method"]): tuple(
                int(r[f]) for f in ("numerator", "denominator", "families")
            )
            for r in csv.DictReader(file)
            if r["kind"] in ("all", "control")
        }
    out = StringIO()
    write = csv.writer(out, lineterminator="\n").writerow
    write(
        "series part test v2_docs v2_families v2_tasks v2_unique_direct v2_sets v2_supported v2_refuted v2_insufficient new_docs_max docs_max families_max tasks_max unique_max sets_max spare_families spare_tasks need_families need_tasks note".split()
    )
    for s in "FILK":
        for split in ("dev", "archive", "fresh"):

            def prior(m, k="all"):
                if split == "fresh":
                    return (0, 0, 0)
                return v2[s, "dev" if split == "dev" else "closed", m, k]

            d, n, f = prior("documents")
            add = {"L": 4 if split == "dev" else 8, "I": 10}.get(s, 0)
            if split == "archive" or s == "I" and split == "dev":
                add = 0
            for p in LABELS if s == "K" else PAIRS:
                classes = (
                    [prior("class_count", y)[0] for y in LABELS]
                    if s == "K"
                    else (
                        [n, 0, 0]
                        if s != "I"
                        else [
                            prior("unique_direct")[0],
                            3 if d else 0,
                            n - prior("unique_direct")[0] - (3 if d else 0),
                        ]
                    )
                )
                if s == "K":
                    nt, _, nf = prior("class_count", p)
                    nu, ns = 0, nt
                    # Across three classes the joint ceiling is 3 * d.
                    upper, uf, sets = 3 * d, f, 3 * d
                    note = "single_marginal_3_per_doc"
                else:
                    nt, _, nf = prior("pair_tasks", p)
                    nu, _, _ = prior("pair_unique", p)
                    ns = prior("pair_sets", p)[0]
                    upper = (prior("unique_direct")[0] if s == "F" else n) + add * (
                        5 if s == "I" else 4
                    )
                    uf = f + add
                    note = "conditional_on_rights_and_review"
                    if s == "F" and p in ("AB", "CD"):
                        upper = uf = 0
                        note = "identical_14_blocks"
                    if s == "F" and p == "BD":
                        note = "repeat_AC"
                    sets = upper if p == "AB" else upper // 2
                if split == "archive":
                    upper = uf = sets = 0
                    note = "audit_only"
                write(
                    [
                        s,
                        split,
                        p,
                        d,
                        nf,
                        nt,
                        nu,
                        ns,
                        *classes,
                        add,
                        0 if split == "archive" else d + add,
                        uf,
                        upper,
                        upper if s != "K" else "",
                        sets,
                        max(0, uf - 5),
                        max(0, upper - 20),
                        max(0, 5 - uf),
                        max(0, 20 - upper),
                        note,
                    ]
                )
    return out.getvalue().encode()


if __name__ == "__main__":
    print(forecast().decode(), end="")
