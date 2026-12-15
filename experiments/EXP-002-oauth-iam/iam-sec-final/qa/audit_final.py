"""Rebuild the admission review without pooling results between installations."""

# ruff: noqa: E402
from collections import Counter
from datetime import datetime
from pathlib import Path
import argparse
import csv
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from run_final import SPEC, ROOT, BASE, dependencies, git, digest, sources

sys.path.insert(0, str(ROOT / "iam-02s/qa"))
import audit_s
from audit_s import read, secure, clean, dump, table, REDACT, ARCHIVE, OUTPUT

RUN = "iamfinal-a5-4ed9937f3f"
LIMIT = SPEC["policy"]
REASONS = {
    "O11": "strict_historical_failure_and_unverified_family",
    "O12": "no_complete_server_concurrency_or_recovery_result",
    "M04b": "no_server_evidence_for_unknown_resource",
    "M05a": "no_server_evidence_for_exchange_boundary",
    "M05b": "no_server_evidence_for_renewal_boundary",
    "M14": "no_complete_mcp_family_outcome",
    "O14": "invalid_redirect_not_covered",
    "O16": "absolute_rt_and_session_limits_not_established",
    "O13a": "new_issuance_and_residual_window_not_requalified",
    "O13b": "suspension_lookup_does_not_prove_issuance_policy",
    "I05": "incomplete_session_and_reset_lifecycle",
}


def expect(row, **checks):
    for k, v in checks.items():
        secure(
            k in row and type(row[k]) is type(v) and v == row[k],
            "unexpected field " + k,
        )


def verify_observations(rows):
    secure([r["id"] for r in rows] == SPEC["methods"], "method list")
    by_id = {r["id"]: r for r in rows}
    for k, r in by_id.items():
        secure(r["verdict"] in ("PASS", "FAIL", "BLOCKED"), "status")
        if r["verdict"] == "BLOCKED":
            secure(r.get("reason"), "unexplained observation")
        if r["verdict"] != "PASS":
            continue
        if k == "grant_claim":
            expect(
                r,
                signed=True,
                readback=True,
                api_match=True,
                explicit_local_approval=True,
                same_instance=True,
                read=200,
                refresh_rs=200,
                rotated=True,
                rotations=2,
            )
            secure(
                r["config_http"] in (200, 201) and r["grant_lifetime_s"] > 0,
                "provider configuration",
            )
        if k == "lifetime":
            expect(
                r,
                observed_only=True,
                rt_rows=3,
                active_rows=1,
                dated_rows=3,
                grant_count=1,
            )
            secure(
                all(
                    type(r[field]) is int and r[field] > 0
                    for field in ("first_ttl_s", "span_s", "session_s")
                )
                and abs(r["span_s"] - r["first_ttl_s"] - r["expiry_shift_s"]) <= 1,
                "time intervals",
            )
        if k == "independence":
            expect(
                r, same_user_client=True, different_instances=True, both_current=True
            )
        if k in ("reconcile", "suspension"):
            expect(r, old_bearer_sent=False, still_unexpired=True)
            secure(
                type(r["first_check_ms"]) is int
                and 0 <= r["first_check_ms"] < 1000 * LIMIT["read_residual_max_s"],
                "latency",
            )
        if k == "reconcile":
            expect(
                r,
                source="management_pull",
                missing_in_directory=True,
                old_denied=True,
                sibling_read=True,
            )
            secure(r["delete"] in (200, 204) and r["change_ms"] >= 0, "ack")
        if k == "reauthorize":
            expect(
                r,
                initial_and_successor_denied=True,
                distinct_new=True,
                deny_without_query=True,
                store_reopened=True,
                sibling_and_new_read=True,
                clocks_before_expiry=True,
                old_bearer_sent=False,
            )
            expect(
                r["other_process"],
                decisions=[False, False, True, True],
                only_live_lookups=True,
            )
        if k == "suspension":
            expect(
                r,
                status=200,
                confirmed=True,
                initiator_denied=True,
                sibling_denied_locally=True,
            )
    return by_id


def audit(run):
    secure(re.fullmatch(r"iamfinal-a5-[a-f0-9]{10}", run), "run")
    path = ARCHIVE / run
    secure({x.name for x in path.iterdir()} == {"cases.json", "manifest.json"}, "files")
    for f in path.iterdir():
        clean(f)
    if run == RUN:
        secure(
            digest(path / "manifest.json")
            == "ded8f205b1cdda8563d172aed55609ebeb4dcfaf2857ab2118993fafc38c8d56",
            "published manifest",
        )
    m = read(path / "manifest.json")
    expect(
        m,
        run_id=run,
        arm=SPEC["arm"],
        stage=SPEC["stage"],
        profile=SPEC["version"],
        baseline=SPEC["reviewed_commit"],
        inputs=sources(),
        budget=BASE["bounds"],
        tools=dependencies(),
        status="EXECUTED",
        cleanup="verified",
        evidence={"path": "cases.json", "sha256": digest(path / "cases.json")},
    )
    secure(re.fullmatch("[0-9a-f]{40}", m["harness_commit"]), "revision")
    secure(not git("status", "--porcelain", "--", *m["inputs"]), "uncommitted source")
    # A path-only publication may have an equivalent commit with a different parent.
    available = git("log", "-1", "--format=%H", "--", *m["inputs"])
    if m["harness_commit"] != available:
        # Verify against the exact LF file digests even if the original parent is private.
        secure(
            run == RUN and sources() == m["inputs"], "unrecognized measurement source"
        )
        print("Using equivalent Git inputs", available)
    secure(
        available and not git("diff", "--name-only", available, "--", *m["inputs"]),
        "source revision",
    )
    expect(
        m["observations"],
        provisioned=True,
        local_upstream=False,
        experimental=False,
        network_exceptions_supplied=False,
    )
    expect(m["host"], context="desktop-linux", platform="linux/amd64")
    lock = read(ROOT / "iam-01/images.json")
    expected = {
        k: lock[v]["image"]
        for k, v in (("app", "A5"), ("db", "db"), ("gateway", "proxy"))
    }
    services = m["containers"]
    secure(m["images"] == expected and set(services) == set(expected), "images")
    secure(
        all(
            s["image_id"] == expected[k].split("@")[1] and s["cpu"] > 0 and s["ram"] > 0
            for k, s in services.items()
        ),
        "runtime",
    )
    secure(
        set(m["owned"]["container"]) == {s["id"] for s in services.values()}
        and sum(s["cpu"] for s in services.values()) <= 4
        and sum(s["ram"] for s in services.values()) <= 4096 * 2**20,
        "resources",
    )
    rows = read(path / "cases.json")
    times = [
        datetime.fromisoformat(v)
        for v in (
            m["started_utc"],
            *[r["utc"] for r in rows if "utc" in r],
            m["ended_utc"],
            m["finished_utc"],
        )
    ]
    secure(
        sorted(times) == times
        and all("utc" in r for r in rows if r["verdict"] == "PASS"),
        "times",
    )
    return m, verify_observations(rows)


def baseline():
    old = SPEC["historical"]
    base = SPEC["baseline_selection"]
    kept = [
        "reports/IAM-02S.csv",
        "reports/IAM-02S-runs.json",
        "reports/IAM-01R-review.json",
        "iam-02s",
        "runs/" + base,
        "runs/" + old,
    ]
    secure(
        not git("diff", "--name-only", SPEC["reviewed_commit"], "--", *kept),
        "reviewed inputs changed",
    )
    audit_s.render()
    secure(read(OUTPUT / "IAM-02S-runs.json")["selected"] == base, "baseline selection")
    history = read(ARCHIVE / old / "manifest.json")
    expect(
        history,
        run_id=old,
        arm="A5",
        evidence=dict(path="cases.json", sha256=digest(ARCHIVE / old / "cases.json")),
    )
    secure(
        history["images"]["app"] == read(ROOT / "iam-01/images.json")["A5"]["image"],
        "other version",
    )
    initial = {r["id"]: r for r in read(ARCHIVE / old / "cases.json")}
    expect(initial["O11"], verdict="FAIL", changed=True, predecessor="200")
    expect(initial["O12"], verdict="BLOCKED")
    selected = {r["id"]: r for r in read(ARCHIVE / base / "cases.json")}
    for k in ("M04b", "M05a", "M05b"):
        expect(selected[k], verdict="NOT RUN", requests_to_as=0)
    expect(selected["O11"], verdict="BLOCKED", predecessor_submissions=0)
    for k in ("O12", "M14"):
        expect(selected[k], verdict="BLOCKED")
    with (OUTPUT / "IAM-02S.csv").open(encoding="utf-8-sig", newline="") as src:
        return derive([r for r in csv.DictReader(src) if r["profile"] != "S"])


def derive(records):
    secure(len(records) == len({r["case"] for r in records}) == 52, "coverage")
    result = []
    for row in records:
        key = row["case"]
        previous = row["assessment"]
        if key in REASONS and key != "O16":
            secure(previous != "PASS", "unexpected promotion " + key)
        if key == "O16":
            secure(previous == "PASS", "O16 source changed")
        result.append(
            dict(
                profile=row["profile"],
                case=key,
                severity=row["severity"],
                instrument=row["verdict"],
                assessment_014=previous,
                assessment_015="BLOCKED" if key == "O16" else previous,
                historical_conflict="FAIL IAM-01" if key == "O11" else "",
                reason=REASONS.get(key, row["reason"]),
                owner=row["owner"],
                baseline=row["run_id"],
                evidence=row["evidence"],
            )
        )
    return result


def render(write=False):
    m, obs = audit(RUN)
    secure(
        all(row["verdict"] == "PASS" for row in obs.values()),
        "formal observations drift",
    )
    records = baseline()
    counts = {
        group: dict(
            Counter(r["assessment_015"] for r in records if r["profile"] == group)
        )
        for group in ("P0", "P1", "P2")
    }
    secure(
        Counter(r["assessment_015"] for r in records)
        == {"PASS": 17, "BLOCKED": 13, "NOT RUN": 22},
        "decision counts",
    )
    span = obs["lifetime"]
    paths = [
        OUTPUT / "IAM-02S.csv",
        OUTPUT / "IAM-02S-runs.json",
        ARCHIVE / SPEC["historical"] / "cases.json",
        ARCHIVE / SPEC["baseline_selection"] / "cases.json",
        ARCHIVE / RUN / "manifest.json",
        ARCHIVE / RUN / "cases.json",
    ]
    decision = dict(
        version=SPEC["version"],
        run=RUN,
        baseline=SPEC["baseline_selection"],
        revision=m["harness_commit"],
        reviewed_commit=SPEC["reviewed_commit"],
        assessment=counts,
        history={"O11": "FAIL"},
        gate={
            "G1": "OPEN",
            "G2-IAM": "OPEN",
            "G2-MCP": "OPEN",
            "external": "NO GO",
            "production": "NO GO",
        },
        scope="Reassessment of IAM-02S. No new AS gate evidence credited.",
        review={
            "R16": "PASS local module",
            "R17": "PARTIAL",
            "R18": "NO GO, incomplete AS evidence",
        },
        measurements={k: r["verdict"] for k, r in obs.items()},
        storage=dict(
            rt_over_target_s=span["span_s"] - LIMIT["rt_absolute_s"],
            session_over_target_s=span["session_s"] - LIMIT["session_absolute_s"],
            enforcement="UNVERIFIED",
        ),
        samples_ms={k: obs[k]["first_check_ms"] for k in ("reconcile", "suspension")},
        hashes={p.relative_to(ROOT).as_posix(): digest(p) for p in paths},
    )
    for name, content in [
        ("IAM-SEC-FINAL.csv", table(records)),
        ("IAM-SEC-FINAL.json", dump(decision)),
    ]:
        secure(not REDACT.search(content), "sensitive content")
        path = OUTPUT / name
        if write:
            path.write_text(content, encoding="utf8", newline="\n")
        secure(path.read_text(encoding="utf8") == content, "drift " + name)
        print(name, digest(path))
    print(RUN, counts, decision["gate"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--run")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.run:
        print({k: r["verdict"] for k, r in audit(args.run)[1].items()})
    else:
        render(args.write)
