"""Offline curator. Neither keys, drafts nor annotation files go into model inputs."""

from decimal import Decimal
import hmac
import random
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / ".local/wka-01b"
V1 = HERE.parent / ".local/wka-01a/releases/ru-facts-v1"
sys.path.insert(1, str(HERE.parent / "wka-01a"))
from records import CUT, excerpt, get, proof, put, sha  # noqa: E402
from records import dump as dump, make_doc as make_doc, group as group  # noqa: E402
from bundle import check  # noqa: E402


def opaque(key, token):
    return hmac.new(key, token.encode(), "sha256").hexdigest()[:32]


def control(d, parent, outcome, kind, rng):
    """One privately sampled cell. Never derive a label from an ID."""
    doc = d["doc"]
    ev = parent["evidence"]
    cell = int(ev[-1]["block"][1:])
    row = cell - (cell % 3)
    other = row + int(cell == row)
    a = parent["assertion"].copy()
    v = Decimal(a["value"])
    cells = {
        j: Decimal(excerpt(doc, j).replace(",", ".")) for j in (6, 7, 9, 10, 12, 13)
    }
    check(v == cells[cell] and len(set(cells.values())) == 6, "cell ambiguity")
    date = a["time"]
    scope = "группы"
    quoted = v
    ix = [int(x["block"][1:]) for x in ev]
    if outcome == "refuted":
        options = {
            "period": cells[other],
            "row": cells[(cell - 6 + 3) % 9 + 6],
            "scale": v * 1000,
            "lower": v - Decimal(rng.randrange(3, 710)).scaleb(v.as_tuple().exponent),
            "higher": v + Decimal(rng.randrange(3, 710)).scaleb(v.as_tuple().exponent),
        }
        quoted = options[kind]
        check(
            quoted > 0
            and quoted != v
            and abs(quoted - v) != 1
            and (kind in ("row", "period") or quoted not in cells.values()),
            "invalid foil",
        )
    elif outcome == "insufficient":
        ix = [0, 1, 3, 4, row - 1]
        if kind == "scope":
            scope = "головной организации без дочерних обществ"
        else:
            date = str(int(excerpt(doc, 4)[:4]) - rng.randint(1, 3)) + date[4:]
            check(all(date not in excerpt(doc, i) for i in (3, 4)), "date present")
    prop = format(quoted, "f")
    q = f"Верно ли, что {a['relation']} {scope} на {date} равен {prop.replace('.', ',')} {a['unit']} в этой редакции?"
    a.update(
        value=prop,
        numeric=prop,
        polarity="negative" if outcome == "refuted" else "positive",
    )
    return dict(
        requirement=q,
        series="K",
        kind="control",
        parent=parent["id"],
        method=kind,
        proposed=prop,
        actual=str(v) if outcome != "insufficient" else None,
        missing=kind if outcome == "insufficient" else None,
        outcome=outcome,
        assertion=a if outcome != "insufficient" else None,
        evidence=[proof(doc, i) for i in ix],
    )


def authored(d, refs, q, outcome, value, mood, topic, when=None, unit=None):
    ix = list(dict.fromkeys([0, *refs]))
    claim = None
    if outcome != "insufficient":
        claim = dict(
            subject=d["subject"],
            role="организация публикации",
            relation=q.rstrip("?"),
            value=value,
            unit=unit,
            numeric=None,
            polarity="negative" if outcome == "refuted" else "positive",
            modality=mood,
            time=when,
            scope="описанный в публикации случай",
        )
        check(
            value.casefold() in excerpt(d["doc"], ix[-1]).casefold(), "focus mismatch"
        )
    return dict(
        requirement=q,
        series=d["series"],
        kind="direct" if outcome == "supported" else "natural",
        method=topic,
        parent=None,
        missing=value if not claim else None,
        assertion=claim,
        outcome=outcome,
        evidence=[
            proof(d["doc"], i, value if claim and i == ix[-1] else None) for i in ix
        ],
    )


def source():
    frozen = get(BASE / "freeze.json")
    check(
        sha((V1 / "seal.sha256").read_bytes()) == frozen["seal"]
        and sha((HERE / "PROTOCOL.md").read_bytes()) == frozen["protocol"]
        and sha((HERE.parent / "reports/WKA-01A.sha256").read_bytes()) == frozen["v1"],
        "changed inputs",
    )
    docs = []
    for path in sorted((V1 / "evaluator").glob("*.json")):
        r = get(path)
        tasks = {
            t["id"]: t for t in get(V1 / "input" / r["split"] / path.name)["tasks"]
        }
        d = dict(
            doc=r["doc"],
            series="F" if r["format"] == "A" else "I",
            family=r["family"],
            split=r["split"],
            subject=next(iter(tasks.values()))["subject"],
            jobs=[],
            withdrawn=[],
        )
        for g in r["gold"]:
            if g["parent"]:
                d["withdrawn"].append(
                    dict(old=g["id"], parent=g["parent"], reason="retire v1 generator")
                )
                continue
            d["jobs"].append(
                dict(
                    old=g["id"],
                    requirement=tasks[g["id"]]["requirement"],
                    series=d["series"],
                    kind="natural" if g["reason"] else "direct",
                    method=g["reason"] or "original",
                    **{
                        k: g[k]
                        for k in (
                            "outcome",
                            "assertion",
                            "evidence",
                            "parent",
                            "missing",
                        )
                    },
                )
            )
        docs.append(d)
    articles = [d for d in docs if d["series"] == "I"]
    for line in (BASE / "extra.psv").read_text("utf8").splitlines():
        idx, ix, *fields = line.split("|")
        d = articles[int(idx)]
        d["jobs"].append(authored(d, [int(ix)], *fields))
    return docs


def assemble(docs):
    ids, order, seed = [
        (BASE / k).read_bytes() for k in ("aliases", "order", "generation")
    ]
    rng = random.Random(seed)
    for d in docs:
        token = d["doc"]["document_id"]
        d["id"] = opaque(ids, "document" + token)
        for j in d["jobs"]:
            j["id"] = opaque(ids, "task" + token + j["requirement"])
    for part in ("dev", "closed"):
        fs = [d for d in docs if d["series"] == "F" and d["split"] == part]
        labels = ["supported", "refuted", "insufficient"] * len(fs)
        rng.shuffle(labels)
        alternatives = ["period", "row", "scale", "lower", "higher"] * (
            len(fs) // 5 + 1
        )
        rng.shuffle(alternatives)
        gaps = ["scope", "date"] * (len(fs) // 2 + 1)
        rng.shuffle(gaps)
        for d in fs:
            cells = {j["evidence"][-1]["block"]: j for j in d["jobs"]}
            for offset in [6, 9, 12]:
                parent = cells["b" + str(offset + rng.randrange(2))]
                y = labels.pop()
                method = (
                    alternatives.pop()
                    if y == "refuted"
                    else gaps.pop()
                    if y == "insufficient"
                    else "exact"
                )
                j = control(d, parent, y, method, rng)
                j["id"] = opaque(ids, "check" + parent["id"])
                d["jobs"].append(j)
    for d in docs:
        d["jobs"].sort(key=lambda j: opaque(order, j["id"]))
    return sorted(docs, key=lambda d: opaque(order, d["id"]))


def blind(docs, folder):
    """Clean projection for a second annotator, unrelated to the A–D dry calls."""
    for series in ("F", "I", "L"):
        sub = [d for d in docs if d["series"] == series]
        if not sub:
            continue
        packets = []
        for d in sub:
            packets.append(
                dict(
                    subject=d["subject"],
                    as_of=CUT,
                    blocks=d["doc"]["representation"]["text"].split("\n")[:-1],
                    questions=[j["requirement"] for j in d["jobs"]],
                )
            )
        put(folder / series / "read.json", packets)


if __name__ == "__main__":
    items = assemble(source())
    blind(items, BASE / "blind")
    put(BASE / "first.json", items)
