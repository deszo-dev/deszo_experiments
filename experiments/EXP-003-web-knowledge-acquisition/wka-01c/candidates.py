"""Candidate generation and blinded material. No reader of second annotations here."""

import random
from copy import deepcopy
from decimal import Decimal
from common import (
    ROOT,
    CUT,
    archive,
    opaque,
    check,
    dump,
    sha,
    put,
    excerpt,
    proof,
    sealed,
    now,
)


def proposals(d, dates, rng):
    # Keep the wording, target entity, unit, date design and row order label-blind.
    cells = {int(j["evidence"][-1]["block"][1:]): j for j in d["jobs"]}
    obs = {i: Decimal(j["assertion"]["value"]) for i, j in cells.items()}
    check(len(set(obs.values())) == len(obs) == 6, "ambiguous table")
    times = [excerpt(d["doc"], i)[:10] for i in (3, 4)]
    absent = rng.choice(sorted(dates - set(times)))
    rows = [6, 9, 12]
    rng.shuffle(rows)
    slots = [
        (row, c, t, cells[row + c % 2])
        for c, (row, t) in enumerate(zip(rows, times + [absent], strict=True))
    ]
    exact = rng.randrange(2)
    for row, c, t, parent in slots:
        a = parent["assertion"].copy()
        value = obs[row + c % 2]
        check(c == 2 or a["time"] == t, "column")
        y = "insufficient" if c == 2 else "supported" if c == exact else "refuted"
        proposed = value
        if y != "supported":
            for _ in range(50):
                delta = Decimal(rng.choice((-1, 1)) * rng.randint(3, 710)).scaleb(
                    value.as_tuple().exponent
                )
                proposed = value + delta
                if proposed > 0 and proposed not in obs.values() and abs(delta) != 1:
                    break
            else:
                raise ValueError("ambiguous proposal")
        prop = format(proposed, "f")
        q = f"Верно ли, что {a['relation']} группы на {t} равен {prop.replace('.',',')} {a['unit']} в этой редакции?"
        a.update(
            value=prop,
            numeric=prop,
            polarity="negative" if y == "refuted" else "positive",
        )
        gap = c == 2
        yield dict(
            series="K",
            kind="control",
            method="period" if gap else "cell",
            requirement=q,
            outcome=y,
            assertion=None if gap else a,
            parent=parent["id"],
            actual=None if gap else format(value, "f"),
            proposed=prop,
            missing="period" if gap else None,
            evidence=(
                [proof(d["doc"], i) for i in (0, 1, 2, 3, 4, row - 1)]
                if gap
                else deepcopy(parent["evidence"])
            ),
        )


def identify(d, keys):
    token = d["doc"]["document_id"]
    d["id"] = opaque(keys["aliases"], "doc/" + token)
    for j in d["jobs"]:
        if "id" in j:
            j["prior"] = j.pop("id")
        j["id"] = opaque(keys["aliases"], "job/" + token + "/" + j["requirement"])
    d["jobs"].sort(key=lambda j: opaque(keys["order"], j["id"]))


def inherited(series):
    keys = sealed()
    docs = [d for d in archive() if d["series"] == series and d["split"] == "dev"]
    rng = random.Random(keys["generation"])
    for d in docs:
        d.pop("withdrawn")
        d["jobs"] = [j for j in d["jobs"] if j["series"] == series]
        identify(d, keys)
    if series == "F":
        dates = {j["assertion"]["time"] for d in docs for j in d["jobs"]}
        for d in docs:
            for j in list(proposals(d, dates, rng)):
                j["id"] = opaque(keys["aliases"], "check/" + j["parent"])
                d["jobs"].append(j)
            d["jobs"].sort(key=lambda j: opaque(keys["order"], j["id"]))
    return docs


def projection(docs):
    return [
        dict(
            subject=d["subject"],
            published=d["doc"]["source"]["published_at"],
            as_of=CUT,
            blocks=d["doc"]["representation"]["text"].splitlines(),
            questions=[j["requirement"] for j in d["jobs"]],
        )
        for d in docs
    ]


def ordered(docs):
    key = sealed()["order"]
    return sorted(docs, key=lambda d: opaque(key, d["id"]))


def commit_first(series, docs):
    folder = ROOT / "blind" / series
    check(not folder.exists(), "review already started")
    rows = projection(docs)
    check(
        all(
            len(r["blocks"]) == len(d["doc"]["blocks"])
            for r, d in zip(rows, docs, strict=True)
        ),
        "blind lines",
    )
    first = ROOT / (series + "-first.json")
    put(first, docs)
    put(
        ROOT / (series + "-frozen.json"),
        dict(utc=now(), first=sha(first.read_bytes()), input=sha(dump(rows) + b"\n")),
    )
    put(folder / "read.json", rows)
    print(series, len(docs), sum(len(d["jobs"]) for d in docs))


if __name__ == "__main__":
    commit_first("F", ordered(inherited("F")))
