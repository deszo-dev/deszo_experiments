"""Lock two independent projections before matching. Preserve raw agreement."""

from collections import Counter
from copy import deepcopy
from decimal import Decimal
from prepare import BASE, HERE, get, sha, check, dump, proof


def norm(s):
    if s is None:
        return None
    return " ".join(str(s).casefold().replace("ё", "е").split()).strip(' .«»"')


def refs(j):
    return [int(p["block"][1:]) for p in j["evidence"]]


def compare(j, v):
    errors = []

    def same(field, condition):
        if not condition:
            errors.append(field)

    same("outcome", j["outcome"] == v["outcome"])
    a = j["assertion"]
    f = j["series"] in ("K", "F")
    if a and v["outcome"] != "insufficient":
        for t in ["subject", "role", "relation", "scope"]:
            same(t, v[t + "_ok"] is True)
        for t in ["unit", "modality", "polarity", "time"]:
            same(t, norm(a[t]) == norm(v[t]))
        val = j.get("actual") or a["value"]
        same(
            "value",
            Decimal(val) == Decimal(v["value"].replace(",", "."))
            if f
            else norm(val) == norm(v["value"]),
        )
    elif bool(a) != (v["outcome"] != "insufficient"):
        errors.append("presence")
    same("evidence", set(refs(j)) <= set(v["refs"]))
    return errors


def load_review(docs, series):
    folder = BASE / "blind" / series
    check(
        sha((folder / "second.json").read_bytes())
        == (folder / "second.sha256").read_text("utf-8-sig").strip().split()[0].lower(),
        "blind seal",
    )
    second = get(folder / "second.json")
    packets = get(folder / "read.json")
    result = {}
    for di, (d, packet, values) in enumerate(
        zip([d for d in docs if d["series"] == series], packets, second, strict=True)
    ):
        check(
            packet
            == dict(
                subject=d["subject"],
                as_of="2026-12-16",
                blocks=d["doc"]["representation"]["text"].split("\n")[:-1],
                questions=[j["requirement"] for j in d["jobs"]],
            ),
            "blind input changed",
        )
        for qi, (j, v) in enumerate(zip(d["jobs"], values, strict=True)):
            check(
                v["outcome"] in ("supported", "refuted", "insufficient")
                and all(0 <= i < len(packet["blocks"]) for i in v["refs"]),
                "blind format",
            )
            result[j["id"]] = dict(
                key=f"{series}{di}.{qi}", blind=v, errors=compare(j, v)
            )
    return result


def audit_initial(docs):
    meta = get(BASE / "selection.json")
    check(
        sha((HERE / "select_text.py").read_bytes()) == meta["selector"],
        "selector changed",
    )
    check(
        sha((BASE / "initial.json").read_bytes()) == meta["initial"]
        and dump(get(BASE / "initial.json")) == dump(docs),
        "first annotation changed",
    )
    return {k: v for series in "FIL" for k, v in load_review(docs, series).items()}


def resolve(docs, review):
    data = deepcopy(docs)
    rules = get(BASE / "decisions.json")
    seen = set()
    excluded = []
    for d in data:
        kept = []
        for j in d["jobs"]:
            c = review[j["id"]]
            key = c["key"]
            if c["errors"]:
                check(key in rules, "missing decision " + key)
            if key in rules:
                seen.add(key)
                dec = rules[key]
                check(len(dec["why"]) > 12, "decision rationale")
                c["decision"] = dec
                if dec.get("drop"):
                    excluded.append(j["id"])
                    continue
                for field, val in dec.get("edit", {}).items():
                    check(field in j["assertion"], "invalid edit")
                    j["assertion"][field] = val
                if "refs" in dec:
                    j["evidence"] = [proof(d["doc"], i) for i in dec["refs"]]
            kept.append(j)
        d["jobs"] = kept
    check(seen == set(rules), "unused decisions")
    return data, excluded


if __name__ == "__main__":
    initial = get(BASE / "initial.json")
    for k in "FIL":
        if (BASE / "blind" / k / "second.sha256").exists():
            checks = load_review(initial, k)
            print(
                k, len(checks), Counter(f for v in checks.values() for f in v["errors"])
            )
