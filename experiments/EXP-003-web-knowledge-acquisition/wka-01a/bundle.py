"""Deterministic public/private projections. Never pass the filesystem to an extractor."""

from collections import Counter
import itertools
import re
from records import VERSION, MATCH, CUT, sha, put, code, dump, group

FIELDS = {
    "envelope": "schema tasks document",
    "task": "id subject_id subject requirement as_of documents",
    "ref": "document_id version_id representation_id",
    "document": "document_id version_id representation blocks",
    "representation": "id format encoding producer text sha256 byte_length status losses",
    "block": "id kind range",
}
OUTCOMES = {"supported", "refuted", "insufficient"}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def keys(data, name):
    check(
        isinstance(data, dict) and set(data) == set(FIELDS[name].split()),
        "unexpected " + name,
    )


def project(doc, tasks):
    return dict(
        schema=VERSION,
        tasks=sorted(tasks, key=lambda t: t["id"]),
        document=dict(
            document_id=doc["document_id"],
            version_id=doc["version_id"],
            representation=doc["representation"],
            blocks=[{k: b[k] for k in ("id", "kind", "range")} for b in doc["blocks"]],
        ),
    )


def validate_input(envelope):
    keys(envelope, "envelope")
    check(envelope["schema"] == VERSION, "schema")
    doc = envelope["document"]
    keys(doc, "document")
    r = doc["representation"]
    keys(r, "representation")
    data = r["text"].encode()
    check(
        len(data) == r["byte_length"] and sha(data) == r["sha256"],
        "representation hash",
    )
    check(r["encoding"] == "utf-8" and r["format"] == "text/plain", "encoding")
    check(r["status"] == "partial" and r["losses"], "unreported losses")
    pos = 0
    for i, block in enumerate(doc["blocks"]):
        keys(block, "block")
        x, y = block["range"]
        check(
            block["id"] == f"b{i}"
            and type(x) is type(y) is int
            and x == pos < y < len(data)
            and data[y : y + 1] == b"\n"
            and data[x:y].decode().strip(),
            "range",
        )
        pos = y + 1
    check(pos == len(data) and envelope["tasks"], "missing blocks or tasks")
    for t in envelope["tasks"]:
        keys(t, "task")
        check(t["as_of"] == CUT and t["requirement"].endswith("?"), "task")
        check(len(t["documents"]) == 1, "input scope")
        ref = t["documents"][0]
        keys(ref, "ref")
        check(
            ref
            == dict(
                document_id=doc["document_id"],
                version_id=doc["version_id"],
                representation_id=r["id"],
            ),
            "version",
        )
        check(
            t["id"] == code("task/" + doc["document_id"] + t["requirement"][:-1]),
            "task id",
        )
    return data


def validate_one(envelope, record, marker):
    check(marker.encode() not in dump(envelope), "answer marker")
    data = validate_input(envelope)
    doc, gold = record["doc"], record["gold"]
    check(project(doc, envelope["tasks"]) == envelope, "wrong input")
    original, src, r = doc["original"], doc["source"], doc["representation"]
    check(
        doc["schema"] == "document-handoff/0.1.0"
        and src["attribution"]
        and src["rights"],
        "rights",
    )
    check(
        re.fullmatch("[0-9a-f]{64}", original["sha256"]) and original["ref"],
        "missing original",
    )
    check(
        doc["document_id"] == code("doc/" + src["origin"])
        and doc["version_id"] == code(doc["document_id"] + original["sha256"]),
        "wrong version",
    )
    check(
        r["id"] == code(r["producer"] + r["sha256"] + sha(dump(doc["blocks"]))),
        "locator hash",
    )
    blocks = {b["id"]: b for b in doc["blocks"]}
    for b in blocks.values():
        if record["format"] == "A":
            check(b.get("page", 0) > 0 and len(b["area"]) == 4, "page or area")
        else:
            check(b.get("path"), "HTML path")
        if b["kind"] == "cell":
            for name, kind in (
                ("header", "header"),
                ("unit", "unit"),
                ("row_header", "row"),
            ):
                check(blocks.get(b.get(name), {}).get("kind") == kind, "lost header")
            check(
                b["column"] == blocks[b["header"]]["column"]
                and b["row"] == blocks[b["row_header"]]["row"],
                "wrong table position",
            )
    tasks = {t["id"]: t for t in envelope["tasks"]}
    check(
        len(tasks) == len(envelope["tasks"]) == len(gold)
        and set(tasks) == {g["id"] for g in gold},
        "task loss",
    )
    for g in gold:
        task = tasks[g["id"]]
        check(
            task["subject_id"] == code(g["group"])
            and group(task["subject"].removeprefix("Группа ")) == g["group"],
            "identity",
        )
        check(g["group"] == record["family"] and g["split"] == record["split"], "split")
        check(
            g["outcome"] in OUTCOMES
            and g["rule"] == MATCH
            and g["checked"] == "whole_representation",
            "outcome",
        )
        check(g["origin"] == ("controlled" if g["parent"] else "new"), "origin")
        if g["parent"]:
            check(
                g["parent"] in tasks and g["parent"] != g["id"] and g["challenge"],
                "parent",
            )
        evidence = g["evidence"]
        cited = {e["block"] for e in evidence}
        check(evidence and "b0" in cited, "missing subject")
        for e in evidence:
            b = blocks[e["block"]]
            x, y = b["range"]
            i, j = e["range"]
            check([x, y] == e["context"] and x <= i < j <= y, "bounds")
            check(
                data[i:j].decode() == e["quote"] and sha(data[i:j]) == e["sha256"],
                "quote",
            )
            text = data[x:y].decode()
            check(text.find(e["quote"]) == text.rfind(e["quote"]), "ambiguous quote")
            if b["kind"] == "cell":
                check(
                    {b["header"], b["row_header"], b["unit"], "b1"} <= cited,
                    "missing context",
                )
        a = g["assertion"]
        if g["outcome"] == "insufficient":
            check(not a and g["reason"] and g["missing"], "unsupported negative")
        else:
            check(
                a
                and a["role"]
                and a["scope"]
                and a["subject"] == task["subject"]
                and a["polarity"]
                == ("negative" if g["outcome"] == "refuted" else "positive"),
                "semantics",
            )
            if record["format"] == "A":
                last = blocks[evidence[-1]["block"]]
                check(last["kind"] == "cell", "missing value")
                actual = evidence[-1]["quote"].replace(",", ".")
                check(
                    (actual == a["value"]) == (g["outcome"] == "supported"),
                    "wrong amount",
                )
                if g["challenge"]:
                    check(g["challenge"]["actual"] == actual, "control value")
                check(
                    a["time"] == excerpt_of(data, blocks[last["header"]])[:10]
                    and a["unit"] == excerpt_of(data, blocks[last["unit"]]),
                    "wrong date or unit",
                )
            else:
                check(
                    a["value"].casefold() in evidence[-1]["quote"].casefold(),
                    "unverified HTML value",
                )
    return r["sha256"]


def excerpt_of(data, block):
    x, y = block["range"]
    return data[x:y].decode()


def check_groups(records):
    groups, sources, versions, signatures = {}, set(), set(), []
    for rec in records:
        d, side, name = rec["doc"], rec["split"], rec["family"]
        check(
            side in {"dev", "closed"} and groups.setdefault(name, side) == side,
            "group overlap",
        )
        check(
            d["source"]["origin"] not in sources
            and d["original"]["sha256"] not in versions,
            "source duplicate",
        )
        sources.add(d["source"]["origin"])
        versions.add(d["original"]["sha256"])
        words = re.findall(r"\w+", d["representation"]["text"].casefold())
        signature = set(zip(*(words[i:] for i in range(5))))
        signatures.append((signature, name))
    best = 0
    for (a, first), (b, second) in itertools.combinations(signatures, 2):
        if first != second:
            score = len(a & b) / max(1, len(a | b))
            check(score < 0.75, "unresolved near duplicate")
            best = max(best, score)
    return round(best, 5)


def summary(records):
    best = check_groups(records)
    result = {"closest_cross_group": best}
    for side in ["dev", "closed"]:
        sel = [r for r in records if r["split"] == side]
        numbers = Counter()
        for fmt in "AB":
            docs = [r for r in sel if r["format"] == fmt]
            numbers[fmt + "_groups"] = len({d["family"] for d in docs})
            numbers[fmt + "_docs"] = len(docs)
        for rec in sel:
            for g in rec["gold"]:
                numbers["tasks"] += 1
                if g["category"] == "C":
                    numbers[g["outcome"] + "_" + g["origin"]] += 1
                else:
                    numbers[g["category"] + "_direct"] += 1
        for fmt in "AB":
            assertions = [
                g["assertion"]
                for rec in sel
                for g in rec["gold"]
                if g["category"] == fmt
            ]
            numbers[fmt + "_unique"] = len({dump(a) for a in assertions})
            numbers[fmt + "_numeric"] = sum(
                a["numeric"] is not None for a in assertions
            )
            numbers[fmt + "_text"] = len(assertions) - numbers[fmt + "_numeric"]
        result[side] = dict(sorted(numbers.items()))
    return result


def qualify(totals):
    tests = dict(A=True, B=True, C=True)
    for side in ["dev", "closed"]:
        s = Counter(totals[side])
        tests["A"] &= (
            s["A_groups"] >= 2 and s["A_numeric"] >= 12 and s["A_unique"] >= 12
        )
        tests["B"] &= s["B_groups"] >= 4 and s["B_unique"] >= 12 and s["B_text"] > 0
        tests["C"] &= (
            s["insufficient_new"] >= 2
            and s["insufficient_new"] + s["insufficient_controlled"] >= 8
            and s["refuted_controlled"] >= 2
        )
    fallback = "PILOT ONLY" if totals["dev"].get("tasks") else "BLOCKED"
    statuses = {p: "READY" if ok else fallback for p, ok in tests.items()}
    statuses["all"] = "READY" if all(tests.values()) else fallback
    return statuses


def write_pair(path, item, marker):
    did = item["doc"]["document_id"]
    tasks = [t for t, _ in item["jobs"]]
    envelope = project(item["doc"], tasks)
    record = {k: item[k] for k in ("doc", "review", "format", "family", "split")}
    record["gold"] = [g for _, g in item["jobs"]]
    validate_one(envelope, record, marker)
    put(path / "input" / item["split"] / (did + ".json"), envelope)
    put(path / "evaluator" / (did + ".json"), record)
    return record
