"""Dev-v2 allowlist, budget constants and versioned dependencies. No labels."""

from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LOCAL = Path(os.environ.get("WKA_LOCAL", ROOT / ".local")).resolve()
VAULT = LOCAL / "wka-01-pilot-r"
PILOT = LOCAL / "wka-01-pilot"
V2 = LOCAL / "wka-01b/releases/ru-facts-v2"
PLAN = VAULT / "schedule.json"
FREEZE = VAULT / "registration.json"
SEAL = VAULT / "seal.json"
CLI = "codex-cli 0.178.0-alpha.5"
THRESHOLD = 73
TOKEN_LIMIT = 3_000_000
H_LIMIT = 60
TOTAL_LIMIT = 317 + H_LIMIT
DIAGNOSTIC = (1, 4, 3, 13, 5, 7, 9)

# Only the new process gets the new output schema and client settings.
sys.path[1:1] = [str(ROOT / "wka-01-pilot"), str(ROOT / "wka-01c")]
import common  # noqa: E402
from common import (  # noqa: E402
    check,
    dump as dump,
    packet,
    parse as parse,
    read,
    save,
    sha,
    utc,
)
from evaluate import representation  # noqa: E402

SCHEMA = common.SCHEMA = read(HERE / "result.schema.json")
PROTECTED = [
    PILOT / "dev/registration.json",
    PILOT / "dev/seal.json",
    PILOT / "permission.json",
    PILOT / "schedule.json",
    V2 / "manifest.json",
    V2 / "seal.sha256",
    V2 / "dispatcher/schedule.json",
    V2 / "dispatcher/attribution.json",
]
RIGHTS = [
    "wka-01a/RIGHTS.md",
    "wka-01b/manifest.json",
    "wka-01b/schema.json",
    "wka-01b/reader.py",
]
DEPENDENCIES = [
    *RIGHTS,
    "wka-00/client.py",
    "wka-01c/review_rules.py",
    *(
        "wka-01-pilot/" + f
        for f in "common.py evaluate.py transport.py synthetic.py controls.py result.schema.json".split()
    ),
]


def digest(p):
    return sha(p.read_bytes())


def access():
    for stage in (LOCAL, VAULT, PILOT, LOCAL / "wka-01a", LOCAL / "wka-01b", V2):
        check(
            not any((stage / token).exists() for token in ("STOP", "REVOKED")),
            "access stopped",
        )
    check(VAULT.is_dir() and VAULT.resolve() == VAULT, "missing secure run directory")
    permit = read(PILOT / "permission.json")
    registration = read(PILOT / "dev/registration.json")
    check(
        digest(PILOT / "dev/registration.json")
        == read(PILOT / "dev/seal.json")["inventory"]["registration"]
        and registration["revision"] == "5250c1c2bb06e80a6868d2ae2156f9f032c150cd"
        and registration["plan"]
        == digest(PILOT / "schedule.json")
        == permit["schedule"]
        and registration["permission"] == digest(PILOT / "permission.json"),
        "historical seal",
    )
    check(
        permit["enabled"] is True
        and permit["access"] == "pilot-dev"
        and permit["series"] == ["F", "I"]
        and permit["modes"] == ["A", "C"]
        and permit["rights"] == [digest(ROOT / f) for f in RIGHTS],
        "permissions",
    )
    check(
        digest(V2 / "manifest.json")
        == permit["seal"]
        == (V2 / "seal.sha256").read_text().strip(),
        "release seal",
    )
    for name in ("schedule.json", "attribution.json"):
        check(
            permit["dispatcher"][name] == digest(V2 / "dispatcher" / name), "dispatcher"
        )
    return {str(i): digest(p) for i, p in enumerate(PROTECTED)}


def request(job):
    name = job["name"]
    check(
        re.fullmatch(r"[a-f0-9]{32}", name) and job["mode"] in ("A", "C"), "request id"
    )
    raw = (V2 / "input" / (name + ".json")).read_bytes()
    check(sha(raw) == job["sha"] and len(raw) <= 10240, "request changed")
    q = packet(raw)
    check(
        q["version"] == job["version"]
        and [v["id"] for v in q["tasks"]] == job["tasks"],
        "request tasks",
    )
    return raw


def order(groups):
    """Alternation within families. Odd families alternate the extra side."""
    sizes = Counter(g["family"] for g in groups)
    turns = Counter()
    first = {}
    seen = Counter()
    by_number = {g["pair"]: g for g in groups}
    ordered = [by_number[i] for i in DIAGNOSTIC] + [
        g for g in groups if g["pair"] not in DIAGNOSTIC
    ]
    for g in ordered:
        f = g["family"]
        if f not in first:
            s = (g["series"], sizes[f] % 2)
            first[f] = turns[s] % 2
            turns[s] += 1
        g["order"] = ("AC", "CA")[(first[f] + seen[f]) % 2]
        seen[f] += 1
    return ordered


def build():
    access()
    manifest = read(V2 / "manifest.json")
    meta = manifest["meta"]
    check(
        (meta["release"], meta["status"], meta["access"])
        == ("ru-facts-v2", "PILOT ONLY", "development only"),
        "ineligible release",
    )
    schedule = {
        g["group"]: g
        for g in read(V2 / "dispatcher/schedule.json")
        if g["access"] == "pilot-dev"
    }
    credits = read(V2 / "dispatcher/attribution.json")
    groups = []
    calls, tasks = set(), set()
    # Eligibility and conflicts independently checked by the historical dispatcher.
    # Its exact signed-off list excludes K even for shared F/K versions.
    for i, g in enumerate(read(PILOT / "schedule.json"), 1):
        if g["series"] == "S":
            continue
        row = schedule[g["group"]]
        ids = row["tasks"]
        version = row["version"]
        check(
            g["series"] in ("F", "I")
            and g["tasks"] == ids
            and len(ids) > 1
            and not tasks.intersection(ids)
            and len(set(ids)) == len(ids),
            "group drift",
        )
        tasks.update(ids)
        check(g["credit"] == credits[version], "attribution")
        if g["series"] == "F":
            check(row["whole"] == 14 and len(ids) == 6, "financial scope")
        else:
            check(
                "https://creativecommons.org/licenses/by/4.0/" in g["credit"]
                and "нормализованы" in g["credit"],
                "article scope",
            )
        grouped = None
        check(set(g["calls"]) == {"A", "C"}, "modes")
        for m in "CA":
            expected = [ids] if m == "C" else [[t] for t in ids]
            for j, name, sub in zip(
                g["calls"][m], row["calls"][m], expected, strict=True
            ):
                check(
                    j["name"] == name
                    and j["mode"] == m
                    and j["tasks"] == sub
                    and j["version"] == version
                    and name not in calls
                    and j["sha"] == manifest["files"]["input/" + name + ".json"],
                    "allowlist",
                )
                calls.add(name)
                q = packet(request(j))
                data = representation(q)
                check(
                    len(q["blocks"]) == row["whole"]
                    and len(data) == row["full_bytes"]
                    and sha(data) == g["sha"],
                    "incomplete blocks",
                )
                if m == "C":
                    grouped = q
                else:
                    check(
                        q == dict(grouped, tasks=[grouped["tasks"][ids.index(sub[0])]]),
                        "unpaired",
                    )
        groups.append(dict(g, pair=i))
    check(
        [g["pair"] for g in groups] == list(range(1, 57))
        and len(calls) == 317
        and len(tasks) == 261,
        "paired coverage",
    )
    plan = order(groups)
    for s, counts in [("F", (31, 5, 186, 35)), ("I", (25, 12, 75, 6))]:
        rows = [g for g in plan if g["series"] == s]
        diag = [g for g in plan[:7] if g["series"] == s]
        check(
            (
                len(rows),
                len({g["family"] for g in rows}),
                sum(len(g["tasks"]) for g in rows),
                sum(1 + len(g["tasks"]) for g in diag),
            )
            == counts,
            "wrong strata",
        )
        check(len(diag) == len({g["family"] for g in diag}), "diagnostic overlap")
    return plan


def files():
    local = (
        "source.py run.py routing.py prompt.txt result.schema.json PROTOCOL.md".split()
    )
    paths = [ROOT / f for f in DEPENDENCIES] + [HERE / f for f in local]
    return {p.relative_to(ROOT).as_posix(): digest(p) for p in paths}


def register(version):
    check(not FREEZE.exists() and not PLAN.exists(), "existing run")
    plan = build()
    rev = (
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
    )
    hashes = files()
    for name, h in hashes.items():
        check(
            sha(subprocess.check_output(["git", "show", rev + ":./" + name], cwd=ROOT))
            == h,
            "uncommitted dependency " + name,
        )
    save(PLAN, plan)
    save(
        FREEZE,
        dict(
            version=version,
            revision=rev,
            time=utc(),
            files=hashes,
            permissions=access(),
            plan=digest(PLAN),
        ),
    )


def frozen():
    record = read(FREEZE)
    check(
        record["version"] == CLI
        and record["files"] == files()
        and record["plan"] == digest(PLAN)
        and record["permissions"] == access(),
        "registration drift",
    )
    return record


if __name__ == "__main__":
    plan = build()
    print(
        "Dev v2 paired groups",
        len(plan),
        "diagnostic",
        len(plan[:7]),
        "base calls",
        sum(len(g["tasks"]) + 1 for g in plan),
    )
    for s in "FI":
        print(s, dict(Counter(g["order"] for g in plan if g["series"] == s)))
