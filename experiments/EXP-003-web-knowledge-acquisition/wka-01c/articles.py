"""Convert private author sheets into the same versioned handoff as inherited texts."""

from common import ROOT, get, check, sealed, dump, sha
from candidates import ordered, inherited, identify
from prepare import authored


def new_docs():
    from sources import reconstruct

    docs, registry = reconstruct()
    check(
        registry == get(ROOT / "registry.json")["registry"]
        and docs == get(ROOT / "articles.json"),
        "lineage",
    )
    decisions = get(ROOT / "relations.json")
    check({k for k, _ in registry["hits"]} <= decisions.keys(), "unreviewed link")
    for k, d in docs.items():
        d["source_key"] = k
        d["diagnostic"] = k in decisions["diagnostic"]
    return docs


def candidates(series, docs, rows):
    """Only explicit dev rows. No inherited, archived or fresh material."""
    from review_rules import annotation, require

    require(series in ("I", "L"), "article series")
    annotations = []
    for row in rows:
        d = docs[row["document"]]
        require(d["series"] == series, "series mismatch")
        annotations.append(annotation(d, row))
    return annotations


def compare_dev(series, docs, first, second):
    """Align by document and question only, independently of labels or input order."""
    from agreement import difference
    from review_rules import classification_gate, require

    def index(rows):
        inputs = list(rows)
        records = candidates(series, docs, inputs)
        result = {(src["document"], row["requirement"]): row
                  for src, row in zip(inputs, records, strict=True)}
        require(len(result) == len(inputs) > 0, "duplicate or empty annotations")
        return result

    left, right = index(first), index(second)
    require(left.keys() == right.keys(), "annotation inventory drift")
    return dict(
        errors={key: difference(row, right[key]) for key, row in left.items()},
        first=classification_gate(left.values()),
        second=classification_gate(right.values()),
    )


def candidates_v3(series, docs):
    keys = sealed()
    extra = {k: d for k, d in docs.items() if k.startswith(series)}
    for line in (ROOT / (series + ".psv")).read_text("utf8").splitlines():
        name, indices, q, val, *tail = line.split("|")
        d = extra[name]
        unit, when, mood = (tail + ["", "", ""])[:3]
        ix = list(map(int, indices.split(",")))
        if val.startswith("!"):
            j = authored(d, ix, q, "insufficient", unit, "", val[1:])
        else:
            j = authored(
                d,
                ix,
                q,
                "supported",
                val,
                mood or "actual",
                "article",
                when or None,
                unit or None,
            )
        d["jobs"].append(j)
    for d in extra.values():
        n = len(d["jobs"])
        check((n == 4 if series == "L" else 1 <= n <= 5), "article questions")
        identify(d, keys)
    return ordered(inherited(series) + list(extra.values()))


def frozen(series, docs):
    record = get(ROOT / (series + "-frozen.json"))
    check(
        sha((ROOT / (series + "-first.json")).read_bytes())
        == record["first"]
        == sha(dump(docs) + b"\n"),
        "first changed",
    )
    return record
