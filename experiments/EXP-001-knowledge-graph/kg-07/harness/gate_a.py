"""Validate original and independent archive reads without contacting the service."""

import sys
from archive import (
    audit,
    read,
    sha,
    digest,
    require,
    verify_execution,
    search,
    TRUST,
    PRIVATE,
    KG,
    compare,
)
from record import publish, validate


def verify(first, repeat):
    path = PRIVATE / first
    primary = audit(path)
    c = validate(read(path / "candidate.json"))
    goals = [validate(q) for q in read(path / "requirements.json")]
    other = PRIVATE / repeat
    s = read(other / "repeat.json")
    require(
        s["first"] == first and primary["environment"]["profile"] == "search-v1",
        "first binding",
    )
    observed = []
    successful = []
    for r in s["receipts"]:
        key = r["key"]
        out = (other / (key + ".out")).read_bytes()
        body = (other / (key + ".in")).read_bytes()
        source = other / ("controls.rs" if r["op"] == "pins" else "companies.rs")
        require(
            sha(body) == r["input_sha256"]
            and sha(out) == r["stdout_sha256"]
            and sha((other / (key + ".err")).read_bytes()) == r["stderr_sha256"]
            and read(other / (key + ".json")) == r
            and sha(source.read_bytes()) == r["program_sha256"]
            and sha(source.read_bytes().replace(b"\r\n", b"\n")) == TRUST[source.name],
            "repeat receipt",
        )
        if r["rc"]:
            continue
        output = verify_execution(out, r, primary["environment"])
        successful.append(r["op"])
        if r["op"] == "pins":
            require(body == b"pins - -" and not output, "pin check")
        else:
            require(
                body.decode()
                == f"- 25 2025 100000 {r['lo'] or '-'} {r['hi'] or '-'} {r['size']}",
                "repeat input",
            )
            observed.extend(search.candidates(output, r["size"] - 1)["companies"])
    require(
        successful[0] == successful[-1] == "pins"
        and observed == c["rows"]
        and s["output_sha256"] == digest(observed)
        and len(goals) == 220
        and len({q["id"] for q in goals}) == 220,
        "repeated read",
    )
    require(
        compare() == primary["checks"] and all(x["accepted"] for x in compare()),
        "unresolved analyst disagreement",
    )
    return primary, s


def report(first, repeat):
    a, b = verify(first, repeat)
    paths = [
        "kg-07/harness/archive.py",
        "kg-07/harness/intent.py",
        "kg-07/harness/common.py",
        "kg-07/controls.rs",
        "kg-07/tasks.json",
        "kg-07/reference.json",
        "agent-search-exec-program",
        "kg-07/plan-v1.json",
    ]
    again = dict(
        run=repeat,
        started=b["started"],
        ended=b["ended"],
        receipts_sha256=digest(b["receipts"]),
        errors=b["errors"],
        calls=len(b["receipts"]),
        same_population=True,
    )
    publish(
        "A",
        first,
        "PASS_TECHNICAL",
        a["started"],
        {
            f: sha((KG / f).read_bytes())
            for f in ("tasks.json", "reference.json", "plan-v1.json")
        },
        {"population.json": a, "repeat.json": again},
        paths=paths,
        commit=a["commit"],
        candidate=a["candidate_sha256"],
        requirements=a["requirements_sha256"],
        receipts={"first": a["receipts_sha256"], "repeat": again["receipts_sha256"]},
        decisions=dict(tasks=a["checks"], separate_human_confirmation=False),
        errors=a["errors"] + b["errors"],
        cleanup="private receipts kept in ignored local area, all streams closed",
    )


if __name__ == "__main__":
    if sys.argv[1] == "publish":
        report(*sys.argv[2:])
    else:
        verify(*sys.argv[1:])
        print("KG-07A PASS")
