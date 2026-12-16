"""Build A–D from compatible sets and a single frozen, label-blind selector."""

from itertools import combinations
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from prepare import BASE, HERE, CUT, check, dump, opaque, sha, excerpt
from reader import validate
from review import refs
from select_text import select


def conflicts(a, b):
    if (
        "K" in (a["series"], b["series"])
        or a.get("parent") == b["id"]
        or b.get("parent") == a["id"]
    ):
        return "isolated hypothesis"
    for left, right in ((a, b), (b, a)):
        v = left["assertion"]
        if not v:
            continue
        value = re.findall(r"\w+", v["value"].lower().replace("ё", "е"))
        question = re.findall(r"\w+", right["requirement"].lower().replace("ё", "е"))
        if value and " " + " ".join(value) + " " in " " + " ".join(question) + " ":
            return "answer in requirement"
        if left["series"] != "F" and any(
            x[:6] == y[:6] for x in value if len(x) >= 6 for y in question
        ):
            return "possible inflection"
        t = right["assertion"]
        if t and (v["relation"], v["time"]) == (t["relation"], t["time"]):
            return "same fact"
    if a["series"] != "F" and (set(refs(a)) & set(refs(b))) - {0}:
        return "shared passage"
    return None


def partition(jobs):
    edges = {
        (a["id"], b["id"]): reason
        for a, b in combinations(jobs, 2)
        if (reason := conflicts(a, b))
    }
    sets = []
    for job in jobs:
        for g in sets:
            if not any((x["id"], job["id"]) in edges for x in g):
                g.append(job)
                break
        else:
            sets.append([job])
    return sets, [dict(first=a, second=b, reason=r) for (a, b), r in edges.items()]


def display(d, key):
    return [
        dict(
            id=opaque(key, d["id"] + "#" + str(i)),
            kind=b["kind"],
            text=excerpt(d["doc"], i),
        )
        for i, b in enumerate(d["doc"]["blocks"])
    ]


def verify(raw, expected, marker):
    check(marker not in raw and validate(raw) == expected, "contaminated request")


def material(d, g, blocks, order, marker):
    tasks = [dict(id=j["id"], requirement=j["requirement"]) for j in g]
    check(not any(conflicts(a, b) for a, b in combinations(g, 2)), "incompatible tasks")
    selected = select(blocks, tasks)
    whole = list(range(len(blocks)))
    check(
        sorted(set(selected)) == selected and set(selected) <= set(whole),
        "block selection",
    )
    group = opaque(order, "/".join(t["id"] for t in tasks))
    calls = {}
    blobs = {}
    for mode in "ABCD":
        ix = selected if mode in "BD" else whole
        prompts = [tasks] if mode in "CD" else [[t] for t in tasks]
        calls[mode] = []
        for sub in prompts:
            name = opaque(order, group + mode + sub[0]["id"])
            packet = dict(
                version=d["id"],
                subject=d["subject"],
                as_of=CUT,
                blocks=[blocks[i] for i in ix],
                tasks=sub,
            )
            raw = dump(packet)
            verify(raw, packet, marker)
            blobs[name] = raw
            calls[mode].append(name)

    def count(ix):
        return sum(len(blocks[i]["text"].encode()) + 1 for i in ix)

    return dict(
        group=group,
        version=d["id"],
        tasks=[t["id"] for t in tasks],
        calls=calls,
        selected=selected,
        whole=len(blocks),
        full_bytes=count(whole),
        kept_bytes=count(selected),
    ), blobs


def verify_calls(schedule, blobs):
    loaded = {
        m: [validate(blobs[k]) for k in names] for m, names in schedule["calls"].items()
    }
    for m in "ABCD":
        requests = loaded[m]
        check(
            [t["id"] for r in requests for t in r["tasks"]] == schedule["tasks"],
            "unequal work",
        )
        check(
            [t for r in requests for t in r["tasks"]] == loaded["C"][0]["tasks"],
            "question drift",
        )
        check(
            len(requests) == (len(schedule["tasks"]) if m in "AB" else 1), "call count"
        )
        for r in requests:
            check(
                r["version"] == schedule["version"]
                and r["subject"] == loaded["C"][0]["subject"]
                and r["blocks"] == loaded["C" if m in "AC" else "D"][0]["blocks"],
                "unequal material",
            )
    check(
        [loaded["C"][0]["blocks"][i] for i in schedule["selected"]]
        == loaded["D"][0]["blocks"],
        "fragment change",
    )


def build(docs, keys):
    schedule = []
    conflicts_log = []
    requests = {}
    for d in docs:
        groups, edges = partition(d["jobs"])
        conflicts_log.extend(edges)
        blocks = display(d, keys["aliases"])
        for g in groups:
            row, blobs = material(
                d, g, blocks, keys["order"], keys["canary"].hex().encode()
            )
            verify_calls(row, blobs)
            schedule.append(row)
            requests.update(blobs)
    ids = [j["id"] for d in docs for j in d["jobs"]]
    check(
        len(set(ids)) == len(ids) <= 900
        and len(requests) == 2 * (len(ids) + len(schedule)),
        "unexpected keys",
    )
    return schedule, conflicts_log, requests


def probes(requests):
    """A fresh worker sees a single stdin payload and an empty working directory."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() in ("SYSTEMROOT", "WINDIR", "LANG")
    }
    cmd = [sys.executable, "-I", "-S", "-B", str(HERE / "reader.py")]
    with tempfile.TemporaryDirectory(dir=BASE) as empty:

        def one(data):
            r = subprocess.run(
                cmd,
                input=data,
                stdout=subprocess.PIPE,
                check=True,
                timeout=15,
                cwd=empty,
                env=env,
            )
            check(r.stdout.decode().strip() == sha(data), "probe mismatch")

        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(one, requests.values()))
