"""Sealed dev-only projection and blinded questionnaires. No access to mixed preparation."""

from collections import Counter
import re
import sys

from guard import (
    EXP,
    CUT,
    CANDIDATE,
    VERSION,
    VAULT,
    check,
    dump,
    load,
    member,
    read,
    source,
    sha,
    offline,
    save,
    STAMP,
    LABELS,
    secure,
    live,
)

sys.path.insert(0, str(EXP / "wka-01c"))
import common  # noqa: F401,E402  # v3 establishes its v2 reader path
from review_rules import context  # noqa: E402
from metrics import check_doc  # noqa: E402
from dispatch import partition  # noqa: E402
from reader import validate  # noqa: E402
from selector import baseline, select  # noqa: E402

BASE = VAULT / CANDIDATE
FORMS = ("original", "which", "confirmed")


def question(raw, form):
    if form == "original":
        return raw
    if form == "which":
        return (
            f"Какой ответ допускает документ на вопрос «{raw}» с учётом всех оговорок?"
        )
    if form == "confirmed":
        return f"Подтверждено ли основание для ответа на вопрос «{raw}» и каков сам ответ с учётом всех оговорок?"
    raise ValueError("unregistered form")


def bind_doc(d, attr, mapping):
    check(
        d["split"] == "dev"
        and not d.get("diagnostic")
        and d["series"] in ("F", "I", "L"),
        "dev only",
    )
    doc = d["doc"]
    src = doc["source"]
    check(attr and attr == src["attribution"], "attribution")
    lines = context(doc)
    real = src["rights"]
    if d["series"] == "F":
        check(real.startswith("facts-only") and len(lines) == 14, "table rights")
        check(
            [b["kind"] for b in doc["blocks"]]
            == ["heading", "heading", "unit", "header", "header"]
            + ["row", "cell", "cell"] * 3,
            "layout",
        )
    else:
        license_id = "CC BY 4.0" if d["series"] == "I" else "CC BY-SA 4.0"
        license_url = "https://creativecommons.org/licenses/" + (
            "by/4.0/" if d["series"] == "I" else "by-sa/4.0/"
        )
        check(
            real == license_id
            and license_url in attr
            and src["url"] in attr
            and src["publisher"]
            and src["title"]
            and src["url"],
            "rights",
        )
    check_doc(d)
    check(
        len(mapping) == len(lines)
        and sorted(mapping.values()) == list(range(len(lines))),
        "block map",
    )
    for j in d["jobs"]:
        check(
            j["outcome"] in LABELS
            and (
                j["series"] == d["series"]
                or (j["series"] == "K" and d["series"] == "F")
            ),
            "wrong series",
        )
        if j.get("absence"):
            a = j["absence"]
            check(
                a["version"] == doc["version_id"]
                and a["representation"] == doc["representation"]["sha256"]
                and a["scope"] == "whole"
                and a["checked"] == len(lines),
                "gap binding",
            )
        for path in j.get("alternatives", []):
            check(
                [f"b{i}" for i in path["refs"]]
                == [link["block"] for link in path["links"]],
                "path map",
            )
            for link in path["links"]:
                a, b = link["range"]
                left, right = link["context"]
                block = doc["blocks"][int(link["block"][1:])]
                quote = doc["representation"]["text"].encode()[a:b]
                check(
                    left <= a < b <= right
                    and [left, right] == block["range"]
                    and quote.decode() == link["quote"]
                    and sha(quote) == link["sha256"],
                    "alternative bytes",
                )
    ids = {index: key for key, index in mapping.items()}
    return [
        dict(id=ids[i], kind=b["kind"], text=lines[i])
        for i, b in enumerate(doc["blocks"])
    ]


def inspect_group(g, d, display, jobs, members, choices):
    check(g["access"] == "pilot-dev" and d["id"] == g["version"], "dispatch access")
    tasks = [dict(id=t, requirement=jobs[t][1]["requirement"]) for t in g["tasks"]]
    single = jobs[g["tasks"][0]][1]["series"] == "K"
    modes = set("A" if single else "ABCD")
    check(
        set(g["calls"]) == modes
        and g["single"] is single
        and (not single or len(tasks) == 1),
        "K isolation",
    )
    all_ix = list(range(len(display)))
    selected = all_ix
    if not single:
        current = select(display, tasks, d["subject"])
        old = baseline(display, tasks)
        check(
            len(current) == len(old)
            and current == choices["current"]
            and old == choices["baseline"],
            "selector drift",
        )
        selected = current
    check(g["whole"] == len(display) and g["selected"] == selected, "schedule")
    packets = {}
    for mode, names in g["calls"].items():
        packets[mode] = []
        blocks = display if mode in "AC" else [display[i] for i in selected]
        check(
            sum(1 + len(b["text"].encode()) for b in blocks)
            == g["full_bytes" if mode in "AC" else "kept_bytes"],
            "bytes",
        )
        for name, sub in zip(
            names, ([[t] for t in tasks] if mode in "AB" else [tasks]), strict=True
        ):
            raw = member(members, f"input/{name}.json")
            packet = validate(raw)
            check(
                packet
                == dict(
                    subject=d["subject"],
                    version=d["id"],
                    as_of=CUT,
                    blocks=blocks,
                    tasks=sub,
                ),
                "projection drift",
            )
            packets[mode].append(packet)
    return packets


def fetch():
    members = source()

    def get(name):
        return load(member(members, name + ".json"))

    docs = get("evaluator/records")
    schedule = get("dispatcher/schedule")
    attrs = get("dispatcher/attribution")
    maps = get("evaluator/blocks")
    choices = get("evaluator/selection")
    groups = []
    clashes = []
    bydoc = {}
    blocks = {}
    for d in docs:
        k = d["id"]
        bydoc[k] = d
        blocks[k] = bind_doc(d, attrs[k], maps[k])
        sets, edges = partition(d["jobs"])
        clashes.extend(edges)
        groups.extend((k, [j["id"] for j in group]) for group in sets)
    check(
        groups == [(g["version"], g["tasks"]) for g in schedule]
        and clashes == get("evaluator/conflicts"),
        "order or conflict",
    )
    check(
        len(docs) == len(bydoc) == 55
        and len({d["family"] for d in docs}) == 28
        and bydoc.keys() == maps.keys() == attrs.keys()
        and len({d["doc"]["representation"]["sha256"] for d in docs}) == 55,
        "document inventory",
    )
    jobs = {j["id"]: (d, j) for d in docs for j in d["jobs"]}
    check(
        len(jobs) == 418
        and Counter(j["series"] for d, j in jobs.values())
        == dict(F=186, I=111, L=28, K=93),
        "dev inventory",
    )
    names = [n for g in schedule for calls in g["calls"].values() for n in calls]
    check(
        len(names) == len(set(names)) == 941 and len(schedule) == 192, "call inventory"
    )
    packets = {}
    for g in schedule:
        k = g["version"]
        packets[g["group"]] = inspect_group(
            g, bydoc[k], blocks[k], jobs, members, choices.get(g["group"])
        )
    check(
        len(packets) == 192
        and set(choices) == {g["group"] for g in schedule if not g["single"]},
        "groups",
    )
    live()
    return dict(
        docs=docs,
        blocks=blocks,
        jobs=jobs,
        schedule=schedule,
        packets=packets,
        choices=choices,
    )


def blind_queue(docs):
    """Order of tasks is defined by sealed document order, never by old scores."""
    for arm, series in [("original", k) for k in "ILFK"] + [
        ("which", "I"),
        ("confirmed", "I"),
    ]:
        for d in docs:
            items = [j for j in d["jobs"] if j["series"] == series]
            if not items:
                continue
            doc = d["doc"]
            src = doc["source"]
            # No links to original financial reports. Public text keeps attribution.
            credit = "" if series in "FK" else src["attribution"]
            lines = context(doc)
            for subset in ([[j] for j in items] if series == "K" else [items]):
                for side in ("x", "y"):
                    seq = subset if side == "x" else subset[::-1]
                    data = dict(
                        subject=d["subject"],
                        as_of=CUT,
                        published=src["published_at"],
                        blocks=[
                            dict(n=i, kind=b["kind"], text=lines[i])
                            for i, b in enumerate(doc["blocks"])
                        ],
                        questions=[question(j["requirement"], arm) for j in seq],
                    )
                    payload = dump(data)
                    check(
                        len(payload) < 131072
                        and not re.search(
                            rb"(?:\.local|evaluator|\"(?:outcome|actual|value|id|parent|split|family)\")",
                            payload,
                        ),
                        "not blinded",
                    )
                    yield dict(
                        arm=arm,
                        series=series,
                        side=side,
                        keys=[j["id"] for j in seq],
                        raw=sha(payload),
                        credit=sha(credit.encode()),
                        n=len(seq),
                    ), payload, credit


def queue_files(docs):
    orders = []
    files = {}
    for i, (row, raw, credit) in enumerate(blind_queue(docs)):
        orders.append(row)
        files[f"packets/{i:03}.json"] = raw
        files[f"credit/{i:03}.txt"] = credit.encode()
    check(len(orders) == 364 and sum(o["n"] for o in orders) == 1280, "annotation plan")
    files["order.json"] = dump(orders) + b"\n"
    return orders, files


def bind_queue(docs, write=False):
    orders, files = queue_files(docs)
    data = dict(
        candidate=CANDIDATE,
        version=VERSION,
        source=read(STAMP),
        status="PILOT ONLY",
        files={name: sha(raw) for name, raw in files.items()},
    )
    if write:
        check(not BASE.exists(), "candidate exists")
        for name, raw in files.items():
            save(BASE / name, raw)
        save(BASE / "manifest.json", data)
        save(
            BASE / "seal.sha256",
            (sha((BASE / "manifest.json").read_bytes()) + "\n").encode(),
        )
    check(
        read(secure(BASE / "manifest.json")) == data
        and secure(BASE / "seal.sha256").read_text("ascii").strip()
        == sha(dump(data) + b"\n"),
        "queue seal",
    )
    for name, raw in files.items():
        check(secure(BASE / name).read_bytes() == raw, "packet drift")
    return orders


if __name__ == "__main__":
    sys.addaudithook(offline)
    check(sys.argv[1:] in ([], ["--issue"]), "usage: inputs.py [--issue]")
    data = fetch()
    plan = bind_queue(data["docs"], bool(sys.argv[1:]))
    print("Dev only:", len(data["jobs"]), "tasks,", len(plan), "blind packets verified")
