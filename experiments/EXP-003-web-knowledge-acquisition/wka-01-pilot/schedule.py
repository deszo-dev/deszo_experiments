"""Trusted dispatcher. Derive a minimal allowlist from the already replayed v2 release."""

from collections import Counter, defaultdict
import hmac
from itertools import combinations, zip_longest
import re

from common import (
    ROOT,
    RELEASE,
    VAULT,
    SEED,
    check,
    dump,
    load,
    read,
    packet,
    save,
    sha,
    utc,
)

ACCESS = VAULT / "permission.json"
PLAN = VAULT / "schedule.json"
V2 = ROOT / "wka-01b"
GATE = [
    ROOT / "wka-01a/RIGHTS.md",
    V2 / "manifest.json",
    V2 / "schema.json",
    V2 / "reader.py",
]


def input_file(name):
    check(re.fullmatch("[a-f0-9]{32}", name), "unknown id")
    return RELEASE / "input" / (name + ".json")


def rights():
    return [sha(p.read_bytes()) for p in GATE]


def live():
    check(not any((p / "STOP").exists() for p in (VAULT, VAULT.parent)), "revoked")
    permit = read(ACCESS)
    check(
        permit["enabled"] is True
        and permit["access"] == "pilot-dev"
        and permit["series"] == ["F", "I"]
        and permit["modes"] == ["A", "C"]
        and permit["rights"] == rights(),
        "permission",
    )
    check(
        (RELEASE / "seal.sha256").read_text("ascii").strip()
        == permit["seal"]
        == sha((RELEASE / "manifest.json").read_bytes()),
        "release changed",
    )
    for name, digest in permit["dispatcher"].items():
        check(
            sha((RELEASE / "dispatcher" / name).read_bytes()) == digest,
            "dispatcher changed",
        )
    return permit


def authorize(row, jobs, document):
    check(row["access"] == "pilot-dev" and document["split"] == "dev", "access")
    series = {jobs[t]["series"] for t in row["tasks"]}
    check(series == {document["series"]} and series <= {"F", "I"}, "mixed or excluded")
    check(row["version"] == document["id"], "version")


def request_for(job, allowed):
    check(
        job["mode"] in ("A", "C")
        and job["name"] in allowed
        and allowed[job["name"]] == job,
        "not allowed",
    )
    raw = input_file(job["name"]).read_bytes()
    check(sha(raw) == job["sha"], "request drift")
    req = packet(raw)
    check(
        [t["id"] for t in req["tasks"]] == job["tasks"]
        and req["version"] == job["version"],
        "task drift",
    )
    return raw


def distribute(rows):
    # Equal opportunity for families before a second publication of the same family.
    def key(v):
        return sha(dump([SEED, v]))

    buckets = defaultdict(list)
    for row in sorted(rows, key=lambda v: key(v["group"])):
        buckets[row["family"]].append(row)
    families = sorted(buckets, key=key)
    return [
        v for layer in zip_longest(*(buckets[f] for f in families)) for v in layer if v
    ]


def build():
    manifest = read(RELEASE / "manifest.json")
    check(
        sha((RELEASE / "manifest.json").read_bytes())
        == (RELEASE / "seal.sha256").read_text("ascii").strip(),
        "bad seal",
    )
    check(
        manifest["meta"]["release"] == "ru-facts-v2"
        and manifest["meta"]["access"] == "development only"
        and manifest["meta"]["status"] == "PILOT ONLY",
        "release",
    )

    def verified(name):
        data = (RELEASE / name).read_bytes()
        check(sha(data) == manifest["files"][name], "unverified release member")
        return load(data)

    docs = {d["id"]: d for d in verified("evaluator/records.json")}
    # Deliberately omit labels, assertions, evidence and all keys from the output.
    credit = verified("dispatcher/attribution.json")
    sched = verified("dispatcher/schedule.json")
    keys = verified("evaluator/keys.json")
    forbidden = {
        frozenset((x["first"], x["second"]))
        for x in verified("evaluator/incompatible.json")
    }

    def opaque(k, text):
        return hmac.new(bytes.fromhex(keys[k]), text.encode(), "sha256").hexdigest()[
            :32
        ]

    groups = defaultdict(list)
    seen = set()
    for g in sched:
        d = docs[g["version"]]
        if d["split"] != "dev" or d["series"] not in ("F", "I"):
            continue
        jobs = {j["id"]: j for j in d["jobs"]}
        ids = g["tasks"]
        if all(jobs[t]["series"] == "K" for t in ids):
            continue
        authorize(g, jobs, d)
        check(
            len(set(ids)) == len(ids) > 0 and not seen.intersection(ids),
            "repeated requirement",
        )
        seen.update(ids)
        check(
            not any(frozenset(pair) in forbidden for pair in combinations(ids, 2)),
            "conflict",
        )
        check(g["group"] == opaque("order", "/".join(ids)), "group id")
        doc = d["doc"]
        source = doc["source"]
        attr = credit[d["id"]]
        check(
            attr == source["attribution"]
            and source["url"] in attr
            and source["publisher"] in attr,
            "attribution",
        )
        s = d["series"]
        if s == "I":
            check(
                source["rights"] == "CC BY 4.0"
                and "https://creativecommons.org/licenses/by/4.0/" in attr
                and source["title"] in attr
                and "нормализованы" in attr,
                "license",
            )
        else:
            check(
                source["rights"]
                == "facts-only; no PDF, Markdown or upstream QA in model inputs"
                and g["whole"] == 14,
                "projection",
            )
        rep = doc["representation"]
        data = rep["text"].encode()
        check(
            len(data) == rep["byte_length"] and sha(data) == rep["sha256"],
            "representation",
        )
        blocks = []
        for i, block in enumerate(doc["blocks"]):
            x, y = block["range"]
            blocks.append(
                dict(
                    id=opaque("aliases", d["id"] + "#" + str(i)),
                    kind=block["kind"],
                    text=data[x:y].decode(),
                )
            )
        check(
            len(blocks) == g["whole"]
            and len(data) == g["full_bytes"]
            and b"".join(b["text"].encode() + b"\n" for b in blocks) == data,
            "full blocks",
        )
        calls = {}
        for mode in "AC" if len(ids) > 1 else "A":
            calls[mode] = []
            for name, sub in zip(
                g["calls"][mode],
                ([ids] if mode == "C" else [[t] for t in ids]),
                strict=True,
            ):
                check(name == opaque("order", g["group"] + mode + sub[0]), "mode")
                path = input_file(name)
                raw = path.read_bytes()
                digest = sha(raw)
                check(
                    digest == manifest["files"]["input/" + name + ".json"]
                    and keys["canary"].encode() not in raw,
                    "input seal",
                )
                req = dict(
                    subject=d["subject"],
                    version=d["id"],
                    as_of="2026-12-16",
                    blocks=blocks,
                    tasks=[dict(id=t, requirement=jobs[t]["requirement"]) for t in sub],
                )
                check(
                    packet(raw) == req and raw == dump(req) and len(raw) <= 10240,
                    "bad payload",
                )
                calls[mode].append(
                    dict(name=name, version=d["id"], mode=mode, tasks=sub, sha=digest)
                )
        kind = s if len(ids) > 1 else "S"
        groups[kind].append(
            dict(
                series=kind,
                group=g["group"],
                family=d["family"],
                tasks=ids,
                credit=attr,
                source_version=doc["version_id"],
                representation=rep["id"],
                sha=rep["sha256"],
                calls=calls,
            )
        )
    expected = {
        j["id"]
        for d in docs.values()
        if d["split"] == "dev"
        for j in d["jobs"]
        if j["series"] in ("F", "I")
    }
    check(seen == expected, "missing eligible tasks")
    pools = {}
    for kind in "FIS":
        pools[kind] = distribute(groups[kind])
        for i, row in enumerate(pools[kind]):
            row["order"] = "A" if kind == "S" else ("AC" if i % 2 == 0 else "CA")
    plan = []
    for fs, articles in [
        (pools["F"][:5], pools["I"][:12]),
        (pools["F"][5:], pools["I"][12:]),
    ]:
        plan.extend(g for layer in zip_longest(fs, articles) for g in layer if g)
    plan += pools["S"]
    check(
        len({g["family"] for g in plan if g["series"] != "S"}) == 17, "paired families"
    )
    check(
        summary(plan)
        == {"F": [31, 5, 186, 31], "I": [25, 12, 75, 25], "S": [36, 10, 36, 0]},
        "unexpected sample",
    )
    return plan


def summary(plan):
    result = {}
    for s in "FIS":
        groups = [r for r in plan if r["series"] == s]
        totals = Counter(m for r in groups for m in r["calls"] for _ in r["calls"][m])
        result[s] = [
            len(groups),
            len({r["family"] for r in groups}),
            totals["A"],
            totals["C"],
        ]
    return result


def freeze():
    plan = build()
    save(PLAN, plan)
    save(
        ACCESS,
        dict(
            enabled=True,
            access="pilot-dev",
            series=["F", "I"],
            modes=["A", "C"],
            created=utc(),
            seal=sha((RELEASE / "manifest.json").read_bytes()),
            rights=rights(),
            schedule=sha(PLAN.read_bytes()),
            dispatcher={
                p.name: sha(p.read_bytes())
                for p in (RELEASE / "dispatcher").glob("*.json")
            },
        ),
    )
    return plan


def approved():
    permit = live()
    raw = PLAN.read_bytes()
    check(sha(raw) == permit["schedule"], "plan drift")
    plan = load(raw)
    allowed = {
        j["name"]: j for g in plan for mode in g["order"] for j in g["calls"][mode]
    }
    check(len(allowed) == 353, "call coverage")
    for job in allowed.values():
        request_for(job, allowed)
    return plan, allowed


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--freeze"]:
        freeze()
    plan = build()
    if PLAN.exists():
        check(plan == approved()[0], "schedule")
    print(
        "groups, families, A, C",
        summary(plan),
        "first two",
        [(g["series"], g["order"], len(g["tasks"])) for g in plan[:2]],
    )
