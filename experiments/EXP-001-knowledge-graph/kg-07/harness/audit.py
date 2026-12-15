"""Read-only audit of the published KG-07 evidence. Never accesses a provider."""

import re
import argparse
from common import KG, ROOT, PRIVATE, read, require, sha, digest
from record import verify, protocol
from economics import ratio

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
    require(compare(RUNS / status["runs"]["D_control"], False) == 0.224299, "control")
    require(compare(RUNS / status["runs"]["D_live"], True) == 0, "live")
    require(
        {k for k, v in row("E_initial")["checks"].items() if v == "FAIL"}
        == {"sealed_k1", "foreign_id_via_observation"}
        and set(row("E_fix")["checks"].values()) == {"PASS"},
        "historical failure",
    )
    for key in ("E_regression", "E_final"):
        if key in status["runs"]:
            require(
                row(key, "regression")["rejected"] == 59
                and row(key)["status"] == "PASS_REGRESSION",
                "integrity",
            )
    return results


def private_scan(status):
    from live import COHORT
    from archive import sample

    selected = sample(read(PRIVATE / COHORT / "candidate.json")["rows"])[0]
    needles = {x["inn"].encode() for x in selected} | {
        x["name"].encode() for x in selected
    }
    path = PRIVATE / "live-ad4267a30ef0"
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
