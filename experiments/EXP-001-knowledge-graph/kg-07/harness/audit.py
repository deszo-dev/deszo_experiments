"""Read-only audit of the published KG-07 evidence. Never accesses a provider."""

import re
import argparse
from common import KG, ROOT, PRIVATE, read, require, sha, digest
from record import verify, protocol
from economics import ratio
from live import approve, stamp, COHORT
from episodes import verify_aggregate
from review import check_public
from quality import verify_supplement

RUNS = ROOT / "runs"


def checksums(folder):
    count = 0
    for line in (folder / "SHA256SUMS").read_text(encoding="utf8").splitlines():
        expected, path = line.split("  ", 1)
        p = folder / path
        require(
            p.resolve().is_relative_to(folder.resolve())
            and sha(p.read_bytes()) == expected,
            "invalid evidence " + folder.name,
        )
        count += 1
    require(count > 0, "no files")
    return count


def compare(folder, real):
    checks = read(folder / "checks.json")
    stable = read(folder / "causal.json")
    repeat = read(folder / "repeat.json")
    require(checks["live"] == real and checks["independent_units"] == 20, "sample")
    require(
        checks["normalized_match"]
        == checks["pairs"]
        == len(stable)
        == (12 if real else 36)
        and {k: digest(row) for k, row in stable.items()} == repeat,
        "mismatched repeats",
    )
    require(checks["totals"]["missing_responses"] == 0, "missing responses")
    metrics = read(folder / "metrics.json")
    ledger = read(folder / "ledger.json")
    primary = metrics["observed"]
    for arm, info in primary["branches"].items():
        require(
            info["requirements"] == 220
            and info["episodes"] == 140
            and all(s["episodes"] == 20 for s in info["groups"].values())
            and len(info["groups"]) == 7,
            "groups",
        )
        bill = ledger[arm]
        require(
            bill["event_id"]
            == digest({k: v for k, v in bill.items() if k != "event_id"})
            and bill["category"] == "counterfactual"
            and bill["usage"]["search_calls"] == info["sent"],
            "cost binding",
        )
        if real:
            require(
                info["sent"] == 220
                and not info["sufficient"]
                and not info["new_edges"],
                "live admission",
            )
    for profile in metrics.values():
        for pair, entry in profile["paired"].items():
            a, b = pair.rsplit("-", 1)
            require(
                entry["baseline"] == profile["branches"][a]["sent"]
                and entry["candidate"] == profile["branches"][b]["sent"]
                and entry["net"] == entry["avoided"] - entry["extra"]
                and entry["saving"] == ratio(entry["net"], entry["baseline"]),
                "paired arithmetic",
            )
    if real:
        shadow = read(folder / "shadow.json")
        require(
            not any(shadow["proposed"].values())
            and not shadow["actual_calls"]
            and shadow["verification_fraction"] is None,
            "shadow",
        )
    return primary["paired"]["A1-A4"]["saving"]


def audit(status):
    require(protocol() == status["protocol_sha256"], "protocol revision")
    approve()
    require(
        sha((KG / "plan-v1.json").read_bytes()) == status["approval_sha256"]
        and status["live"]["closed"] is True
        and status["live"]["reopen_permitted"] is False
        and status["production"] is False
        and status["decision"] == "PARTIAL_GO_RESEARCH_ONLY",
        "scope of the approved pilot",
    )
    results = {}
    for key, run in status["runs"].items():
        folder = RUNS / run
        require(
            folder.parent == RUNS and re.fullmatch("exp001-kg[0-9a-z-]+", run),
            "unexpected run",
        )
        results[key] = checksums(folder)
        if run.startswith("exp001-kg07-"):
            manifest = verify(folder)
            require(manifest["phase"] == "KG-07" + key[0], "phase")

    def row(key, f="run"):
        return read(RUNS / status["runs"][key] / (f + ".json"))

    a = row("A", "population")
    require(a["count"] == 6001 and all(x["accepted"] for x in a["checks"]), "archive")
    require(
        row("A")["candidate_set"]
        == row("B_live")["candidate_set"]
        == row("D_live")["candidate_set"]
        and row("A")["requirements"]
        == row("B_live")["requirements"]
        == row("D_live")["requirements"],
        "cohort mismatch",
    )
    require(
        row("B_live", "collection") == row("D_live", "collection"), "corpus mismatch"
    )
    live = row("B_live", "collection")
    counters = status["live"]
    require(
        row("B_live")["inputs"]["approval"] == status["approval_sha256"]
        and stamp(counters["retention_limit"]) == stamp(live["retention"])
        and counters["company_count"] == live["companies"] == 20
        and counters["paid_api_RUB"] == live["paid_incremental_RUB"]
        and counters["external_llm"] == live["external_llm"]
        and counters["search_calls"] == live["source_status"]["search_calls"]
        and counters["fetch_calls"] == live["source_status"]["fetch_calls"]
        and counters["deferred_opens"] == live["source_status"]["fetch_deferred"]
        and counters["admitted_assertions"] == live["admitted"]
        and counters["proposed_cancellations"]
        == counters["shadow_checks"]
        == live["shadow_spent"]
        == 0
        and counters["shadow_fraction"] is None,
        "status or budget mismatch",
    )
    quality = row("B_live", "quality")
    require(
        live["human_reviews"] == quality["independent_human"] == 0
        and quality["labels"] == {"PENDING": 1}
        and quality["human_receipt"] is None,
        "original assessment",
    )
    if "B_review" in status["runs"]:
        check_public(
            RUNS / status["runs"]["B_live"], row("B_review"), row("B_review", "review")
        )
        require(
            counters["review_status"] == row("B_review", "review")["human_disposition"],
            "review status mismatch",
        )
    else:
        require(counters["review_status"] == "PENDING", "missing human review")
    require(
        live["paid_incremental_RUB"] == live["external_llm"] == live["admitted"] == 0
        and live["source_status"]["search_calls"] == 240
        and live["source_status"]["fetch_calls"] == 4
        and live["source_status"]["fetch_deferred"] == 8
        and live["source_status"]["targeted"] == 220,
        "live reconciliation",
    )
    require(
        row("B_control", "checks")["checks"]["missing"]["missing_responses"] == 1,
        "negative control",
    )
    c = row("C", "measurements")["registry"]
    require(
        c["checked_views"] == 240 and c["rejected_dangerous"] == c["dangerous"] == 30,
        "registry",
    )
    d1 = KG / "d1/results/2940e1a70c75"
    results["D1"] = checksums(d1)
    d = read(d1 / "summary.json")["scopes"]["strict"]
    require(
        not d["failures"]
        and all(d["technical_checks"].values())
        and d["paired"]["n01"] == 84,
        "D1",
    )
    for scope in ("control", "live"):
        corrected = "D_quality_" + scope
        verify_supplement(
            RUNS / status["runs"]["D_" + scope],
            row(corrected),
            row(corrected, "quality"),
        )
        key = "D_episodes_" + scope
        verify_aggregate(
            row(key, "episodes"),
            RUNS / status["runs"]["D_" + scope],
            row(key),
            scope == "live",
        )
    require(compare(RUNS / status["runs"]["D_control"], False) == 0.224299, "control")
    require(compare(RUNS / status["runs"]["D_live"], True) == 0, "live")
    require(
        {k for k, v in row("E_initial")["checks"].items() if v == "FAIL"}
        == {"sealed_k1", "foreign_id_via_observation"}
        and set(row("E_fix")["checks"].values()) == {"PASS"},
        "historical failure",
    )
    curated = row("E_curated", "summary")
    integrity = row("E_curated", "integrity")
    workload = row("E_100k")
    answers = row("E_100k", "answers")
    require(
        all(
            not row(k)["dirty"] and row(k)["run"] == status["runs"][k]
            for k in ("E_curated", "E_100k", "E_initial", "E_fix")
        )
        and row("E_curated")["commit"]
        == workload["commit"]
        == row("E_initial")["commit"]
        and row("E_initial")["status"] == "FAIL"
        and row("E_curated")["status"]
        == workload["status"]
        == row("E_fix")["status"]
        == "PASS",
        "independent runs",
    )
    require(
        curated["mandatory_cases"] == 60
        and curated["additional_cases"] == 64
        and curated["assessment_steps_per_arm"] == 118
        and not curated["failures"]
        and len(integrity["writes"]) == 59
        and integrity["private_write_denied"]
        and integrity["before"] == integrity["after"]
        and not integrity["after"]["private_returned"],
        "curated or ACL mismatch",
    )
    require(
        workload["fixture"]["assertions"] == 100000
        and workload["fixture"]["companies"] == len(answers) == 4000
        and set(workload["arms"]) == {"B1-C-TB", "B1-TB"}
        and all(k == v["requirement"] for k, v in answers.items()),
        "shared workload",
    )
    expected = {
        name: sha((RUNS / status["runs"]["E_curated"] / name).read_bytes())
        for name in (
            "adversarial.jsonl",
            "cases.jsonl",
            "examples.json",
            "summary.json",
        )
    }
    for key in ("E_regression", "E_final"):
        require(
            key in status["runs"]
            and row(key, "regression")["rejected"] == 59
            and row(key, "regression")["identical"] == expected
            and row(key, "regression")["response"]
            == row("E_regression", "regression")["response"]
            and row(key)["status"] == "PASS_REGRESSION",
            "integrity",
        )
    return results


def private_scan(status):
    from archive import sample

    selected = sample(read(PRIVATE / COHORT / "candidate.json")["rows"])[0]
    needles = {x["inn"].encode() for x in selected} | {
        x["name"].encode() for x in selected
    }
    path = PRIVATE / read(RUNS / status["runs"]["B_live"] / "run.json")["run"]
    if path.is_dir():
        needles.update(
            r["host"].encode()
            for r in read(path / "domain-review.json")["decisions"]
            if r["accepted"]
        )
        needles.update(f.read_bytes() for f in path.glob("excerpt-*.txt"))
    files = [
        f
        for r in status["runs"].values()
        if r.startswith("exp001-kg07-")
        for f in (RUNS / r).iterdir()
        if f.is_file()
    ]
    files += list((ROOT / "reports").glob("KG-07*.md")) + [
        ROOT / "REPORT.md",
        KG / "README.md",
        KG / "status.json",
    ]
    for f in files:
        body = f.read_bytes()
        require(
            all(token not in body for token in needles) and b"ru:inn:" not in body,
            "potential disclosure " + f.name,
        )
    return len(files)


def links():
    for path in [
        *list((ROOT / "reports").glob("KG-07*.md")),
        ROOT / "REPORT.md",
        KG / "README.md",
    ]:
        for item in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf8")):
            if item.startswith(("https://", "http://", "#")):
                continue
            require(
                (path.parent / item.split("#")[0]).exists(),
                "broken link " + str(path.name) + " " + item,
            )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--private-scan", action="store_true")
    options = p.parse_args()
    status = read(KG / "status.json")
    print("Audited files", audit(status))
    links()
    if options.private_scan:
        print("Private data checks", private_scan(status))
    print("Evidence verified. This does not upgrade any hypothesis.")
