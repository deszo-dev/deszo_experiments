"""Convert private author sheets into the same versioned handoff as inherited texts."""

from common import ROOT, get, check, sealed, dump, sha
from candidates import ordered, inherited, commit_first, identify
from prepare import authored
from sources import reconstruct


def new_docs():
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


def candidates(series, docs):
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


if __name__ == "__main__":
    import sys

    series = sys.argv[1]
    check(series in ("I", "L"), "series")
    commit_first(series, candidates(series, new_docs()))
