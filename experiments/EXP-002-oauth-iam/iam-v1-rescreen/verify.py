"""Offline integrity check for the 2026-12-16 documentary rescreen. No IAM calls."""

import csv
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPORTS = ROOT / "reports"
INPUT_COMMIT = "b05e0d7fbf947bc467d4075709159f2ca20de182"


def check(ok, context):
    if not ok:
        raise ValueError(context)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def table(name):
    with (HERE / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(*args, data=None):
    return subprocess.run(
        ["git", *args], cwd=ROOT, input=data, stdout=subprocess.PIPE, check=True
    ).stdout


def verify_inputs(sources):
    check(sources["planning_commit"] == INPUT_COMMIT, "planning commit")
    tree = {}
    for row in git("ls-tree", "-r", INPUT_COMMIT, "--", ".").decode().splitlines():
        head, path = row.split("\t", 1)
        tree[path] = head.split()[2]
    refs = sources["inputs"]
    check(len(refs) == 172, "input inventory")
    ids = []
    for path, entry in refs.items():
        check(tree.get(path) == entry["git_blob"], path)
        check(entry["commit"] == INPUT_COMMIT, path)
        check(entry["url"].endswith("/" + INPUT_COMMIT + "/experiments/" + ROOT.name + "/" + path), path)
        ids.append(entry["git_blob"])
    raw = git("cat-file", "--batch", data=("\n".join(ids) + "\n").encode())
    pos = 0
    for path, entry in refs.items():
        eol = raw.index(b"\n", pos)
        oid, kind, size = raw[pos:eol].decode().split()
        payload = raw[eol + 1:eol + 1 + int(size)]
        pos = eol + 2 + int(size)
        check(oid == entry["git_blob"] and kind == "blob", path)
        check(digest(payload) == entry["sha256"], path)
        current = (ROOT / path).read_bytes()
        check(current.replace(b"\r\n", b"\n") == payload.replace(b"\r\n", b"\n"), path)
    check(pos == len(raw), "Git batch")
    for key, item in sources["code"].items():
        check(item["commit"] in item["url"] and item["lines"], key)
        check(all(0 < start <= end for start, end in item["lines"]), key)
    for key, item in sources["oci"].items():
        check(item["tag_digest"] == (item.get("index") or item["single_manifest"]), key)
        check(bool(item.get("linux_amd64")) == bool(item.get("index")), key)
    check(sources["documents"]["standard-mcp"]["sha256"] ==
          sources["documents"]["standard-mcp-latest"]["sha256"], "MCP edition")


def verify_history(sources, rows):
    actual = {}
    check(len({row["history_id"] for row in rows}) == len(rows), "history IDs")
    for row in rows:
        path = row["evidence"].partition("#")[0]
        ref = sources["inputs"][path]
        check(row["commit"] == ref["commit"] and row["git_blob"] == ref["git_blob"], path)
        check(row["reason"] and row["applicability"] and row["raw_verdict"], row["history_id"])
        if row["record"] == "attempt":
            check(row["manifest"] in sources["inputs"], row["history_id"])
            check(row["evidence"] not in actual, row["evidence"])
            actual[row["evidence"]] = row["case_id"], row["raw_verdict"]
    wanted = {}
    for path in sources["inputs"]:
        if path.startswith("runs/") and path.endswith("/cases.json"):
            data = read(ROOT / path)
            if isinstance(data, list):
                for index, observation in enumerate(data):
                    wanted[f"{path}#/{index}"] = observation["id"], observation["verdict"]
    check(actual == wanted and len(actual) == 1010, "raw historical observations")
    check(sum(x[1] == "FAIL" for x in actual.values()) == 43, "raw historical FAIL")
    with (REPORTS / "IAM-V1-QUALIFICATION.csv").open(encoding="utf-8", newline="") as stream:
        old = [(r["arm"], r["case"], r["assessment"]) for r in csv.DictReader(stream)]
    check(old == [(r["historical_arm"], r["case_id"], r["raw_verdict"]) for r in rows
                  if r["record"] == "qualification"], "prior V1 decisions")
    return {r["history_id"]: r["candidate"] for r in rows}


def unique(rows, key):
    result = {row[key]: row for row in rows}
    check(len(result) == len(rows), "duplicate " + key)
    return result


def main():
    report = read(REPORTS / "IAM-V1-RESCREEN.json")
    for name, expected in report["evidence"].items():
        check(digest((HERE / name).read_bytes().replace(b"\r\n", b"\n")) == expected, name)
    sources = read(HERE / "SOURCES.json")
    verify_inputs(sources)
    history = table("HISTORICAL-MAP.csv")
    ids = verify_history(sources, history)
    registry = read(HERE / "CANDIDATES.json")
    criteria = unique(registry["criteria"], "id")
    arms = unique(read(HERE / "ARMS.json")["arms"], "id")
    results = unique(report["results"], "id")
    check(arms.keys() == results.keys() and len(arms) == 16, "arms")
    candidates = {a["candidate"] for a in arms.values()}
    check(candidates == {c["id"] for c in registry["candidates"]} and len(candidates) == 11, "A1–A11")
    check(set(ids.values()) == candidates, "history coverage")
    oracle = read(ROOT / "iam-v1" / "CASES.json")
    cases = unique(oracle["cases"], "id")
    legacy = unique(oracle["legacy_mapping"], "legacy_id")
    check((len(criteria), len(cases), len(legacy)) == (9, 20, 63), "frozen cardinalities")
    links = {v: set(item["legacy_cases"]) | {k for k, old in legacy.items() if v in old["v1_cases"]}
             for v, item in cases.items()}
    check("M04a" in links["V07"], "V07 union")
    screening = table("SCREENING.csv")
    coverage = table("V1-COVERAGE.csv")
    historical = table("LEGACY-COVERAGE.csv")
    for row in screening + coverage + historical:
        a = arms[row["arm"]]
        check(all(a[k] == row[k] for k in ("candidate", "version", "edition")), row["arm"])
        check(row.get("execution", row.get("runtime")) == "NOT RUN", row["arm"])
    for name, arm in arms.items():
        sc = unique([r for r in screening if r["arm"] == name], "criterion")
        vc = unique([r for r in coverage if r["arm"] == name], "case")
        lc = unique([r for r in historical if r["arm"] == name], "legacy_id")
        check(sc.keys() == criteria.keys() and vc.keys() == cases.keys() and lc.keys() == legacy.keys(), name)
        check({k for r in sc.values() for k in r["requirements"].split()} ==
              {f"IAM-{i:02}" for i in range(1, 13)}, name)
        check(arm["decision"] == results[name]["decision"] and arm["runtime"] == "NOT RUN", name)
        for key, row in sc.items():
            check(row["requirements"].split() == criteria[key]["requirements"], (name, key))
            check(row["v1"].split() == criteria[key]["v1"], (name, key))
            check(row["documentary"] in {"SUPPORTED CANDIDATE", "UNKNOWN", "INCOMPATIBLE"}, name)
            check(row["documentary"] == arm["screening"][key], (name, key))
            check(row["history_ids"] and all(ids[x] == arm["candidate"]
                  for x in row["history_ids"].split()), (name, key))
            check(row["setting_or_contract"] and row["evidence_limit"] and row["next_control"], (name, key))
            for cite in row["source_ids"].split():
                ref = cite.split("@")[0]
                if ref in sources["code"]:
                    src = sources["code"][ref]
                else:
                    src = sources["documents"][ref.removeprefix("d.")]
                    check(src["status"] == 200 and "@" in cite, cite)
                check(src["url"] in row["citation"] and src["retrieved"][:10] in row["citation"], cite)
        for key, row in vc.items():
            check(set(row["legacy"].split()) == links[key] and row["oracle"] == cases[key]["oracle"], key)
            check(row["requirements"].split() == cases[key]["requirements"], key)
            check(row["documentary"] in {"INCOMPATIBLE", "UNKNOWN", "BLOCKED"}, key)
            if key in ("V01", "V20"):
                check(row["documentary"] == "BLOCKED" and row["stage"] == "EXTERNAL", key)
        for key, row in lc.items():
            check(set(row["v1"].split()) == {v for v in cases if key in links[v]}, key)
            check(row["status"] in {"BLOCKED", "DEFERRED", "UNKNOWN"}, key)
            check(row["reason"] and row["disposition"] == legacy[key]["disposition"], key)
    counts = report["coverage"]
    for field, data in [("history", history), ("screening", screening),
                        ("v1", coverage), ("legacy", historical)]:
        check(len(data) == counts[field], field)
    check(Counter(a["decision"] for a in arms.values()) == counts["decisions"], "decisions")
    check(Counter(x["documentary"] for x in screening) == counts["screening_results"], "S totals")
    for field, label in (("shortlist", "SHORTLIST CANDIDATE"), ("targeted", "TARGETED CHECK CANDIDATE")):
        check(report[field] == [k for k, a in arms.items() if a["decision"] == label], field)
    check(report["runtime_pass"] == 0 and report["independent_review"] == "REVIEW PENDING", "limits")
    for name in ("IAM-V1-RESCREEN.md", "IAM-V1-QUALIFICATION-R-draft.md"):
        content = (REPORTS / name).read_text(encoding="utf-8")
        for url in re.findall(r"\]\(([^)]+)\)", content):
            if not url.startswith("https://"):
                check((REPORTS / url.split("#")[0]).is_file(), url)
    print("Verified 172 inputs, 1010 raw observations (43 FAIL), 11 candidates, 16 configurations,")
    print("144 S, 320 V and 1008 legacy mappings. No runtime results or independent review.")


if __name__ == "__main__":
    main()
