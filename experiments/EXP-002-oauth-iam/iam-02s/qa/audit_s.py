"""Reconstruct the IAM-02S matrix offline and check the safety of reported conclusions."""

# ruff: noqa: E402
from collections import Counter
from datetime import datetime
from pathlib import Path
import argparse
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from security import PROFILE, ROOT, BASE, sha, digest, git, plan, sources, D0

sys.path.insert(0, str(ROOT / "iam-02/qa"))
from evidence import (
    read,
    secure,
    clean,
    dump,
    table,
    REDACT,
    STATUSES,
    label,
    ARCHIVE,
    OUTPUT,
)

DOMAINS = {
    "IMAGE": "OSS image and source map",
    "PAIR": "AS registration",
    "BASE": "browser + AS + RS",
    "CHAIN": "AS + read-only DB aggregates + RS",
    "DENIAL": "browser + AS + read-only DB aggregates",
    "DUAL": "AS + read-only DB aggregates + RS",
    "READERS": "AS + policy + RS",
    "OLD-SDK": "legacy lab RS + SDK",
    "SDK": "lab RS + SDK",
    "WITHDRAW": "AS + policy + RS",
    "EVENTS": "AS + read-only DB aggregates",
    "CLOCK": "in-memory policy",
    "LIMITS": "external clients",
    "O13a": "AS + local revocation signal",
    "O13b": "AS store",
    "I05": "AS store",
    "M03a": "AS + SDK + RS",
    "M05a": "AS untested",
    "M05b": "AS untested",
    "M04b": "AS untested",
}
LIMITS = {
    "IMAGE": "Four source files and build map, no reproducible build claim",
    "CHAIN": "Ordinary renewals and explicit revocation only",
    "DENIAL": "User declined B. No unapproved target sent",
    "DUAL": "Both A and B explicitly approved before exchange",
    "SDK": "SDK consumes a preauthorized token. OAuth login is separate",
    "OLD-SDK": "Diagnostic of legacy response schema. Not an AS result",
    "WITHDRAW": "Manual signal to the gateway",
    "READERS": "Synthetic registrations. No network sender proof",
    "EVENTS": "Stored records only. Existence does not prove usability",
    "CLOCK": "Proposed limits. Synthetic monotonic clock",
    "O14": "Issuer on success and error. Invalid redirect excluded",
    "O15a": "Draft-18 compatibility observation",
    "O16": "Readback of client TTL. Does not bound total grant lifetime",
    "M04a": "Verified resource A with signed token",
    "M06a": "Opposite RS refused. Both resources are approved",
    "M12": "Isolated JWKS cache checks with virtual time",
    "LIMITS": "No public endpoint or production client authorized",
}
REVIEW = {
    "R01/R02/R12": "IMAGE CHAIN O11 O12 M14",
    "R08/R13": "DENIAL DUAL M04a M04b M05a M05b M06a",
    "R14": "M03b M13a M13b I01 LIMITS",
    "R15": "PAIR BASE READERS WITHDRAW CLOCK EVENTS I05 O13a O13b",
}


def confirm(row, **facts):
    for key, val in facts.items():
        secure(
            key in row and type(row[key]) is type(val) and row[key] == val,
            "inconsistent field " + key,
        )


def single(r, n):
    confirm(
        r,
        grants=1,
        a=1,
        b=0,
        both=0,
        other=0,
        unused_rows=1,
        consumed_rows=n,
        rt_with_grant=n + 1,
        distinct_rt_grants=1,
        unconsumed_a=1,
        unconsumed_b=0,
    )


def withdrawn(r):
    confirm(r, http=200)
    confirm(r["after"], grants=0, unused_rows=0, consumed_rows=0, rt_with_grant=0)


# Minimal recorded facts underlying each remaining positive verdict.
POSITIVE = {
    "BASE": dict(read=200, consent=False),
    "CLOCK": dict(
        synthetic_clock=True,
        initial=True,
        before_limit=True,
        absolute_limit=True,
        unknown_or_other_resource_denied=True,
        write_denied=True,
        user_event_denied=True,
    ),
    "O01": dict(exchange=200, rs=200, read=True, oidc=True, refresh=True, ttl_s=300),
    "O07a": dict(actor="client", reject=[403, 403, 403], control=303),
    "O07b": dict(actor="client", reject=[403], control=303),
    "O09a": dict(
        exchange=200, distinct=True, own=200, user_object=403, subject_present=True
    ),
    "O14": dict(success_issuer=True, error_issuer=True),
    "O15a": dict(response="200"),
    "O16": dict(days={"native": 1, "web": 1}, query=401, storage_clean=True),
    "I04": dict(
        valid=True, rejected=["signature", "issuer", "audience", "nonce", "expiry"]
    ),
    "I06": dict(
        authenticated_session=True,
        transaction_cookie=True,
        clean_callback=True,
        clean_app_storage=True,
    ),
    "M01": dict(
        hosts=2, challenge_http=401, well_known=200, exact=True, untrusted_origin=403
    ),
    "M02": dict(
        oidc=200,
        issuer=True,
        exact_endpoints=True,
        keys=True,
        s256=True,
        dcr=False,
        cimd=False,
    ),
    "M04a": dict(
        authorization_resource="rs-a",
        token_resource="rs-a",
        only_a=True,
        audiences=1,
        signed=True,
    ),
    "M09a": dict(
        other_owner=[403, 403],
        other_tenant=[403, 403],
        no_disclosure=True,
        executions=0,
    ),
    "M12": dict(
        simulated_source=True,
        real_at=True,
        refused=["unknown", "expired_offline", "retired"],
        cached=True,
        recovered=True,
    ),
}


def evaluate(data):
    rows = {x["id"]: x for x in data}
    for k in ("M04b", "M05a", "M05b"):
        confirm(rows[k], verdict="NOT RUN", requests_to_as=0)
    confirm(rows["O11"], verdict="BLOCKED", predecessor_submissions=0)
    confirm(rows["LIMITS"], verdict="NOT RUN", reason="external_approval_missing")
    for k in ("M14", "I05", "O13a", "O13b", "M06b", "I07", "O02", "O15b", "O12"):
        secure(rows[k]["verdict"] != "PASS", "partial upgraded " + k)
    for key, r in rows.items():
        if (
            key == "OLD-SDK"
            and r["verdict"] == "FAIL"
            and r.get("reason") == "sdk_schema"
        ):
            confirm(
                r,
                sdk=PROFILE["sdk"],
                oauth="pre_authorized",
                tls=True,
                missing=["cacheScope", "resultType", "ttlMs"],
            )
            secure(
                [(x["method"], x["http"]) for x in r["wire"]]
                == [("server/discover", 200), ("tools/list", 200)],
                "diagnostic trace",
            )
        if r["verdict"] != "PASS":
            continue
        if key in POSITIVE:
            confirm(r, **POSITIVE[key])
        elif key == "IMAGE":
            lock = read(HERE.parent / "upstream.json")
            confirm(
                r,
                revision=lock["revision"],
                version=PROFILE["release"][1:],
                map_referenced=True,
            )
            secure(
                set(r["rows"]) == set(lock["git_blobs"]) and len(r["rows"]) == 4,
                "pin set",
            )
            for path, row in r["rows"].items():
                confirm(
                    row, git_blob=lock["git_blobs"][path], release=True, source_map=True
                )
                secure(re.fullmatch("[a-f0-9]{64}", row["sha256"]), "sha256")
        elif key == "PAIR":
            confirm(
                r,
                independent_registrations=4,
                external_callbacks_distinct=True,
                network_exceptions=False,
            )
            for mode in ("chat", "cli"):
                confirm(
                    r[mode],
                    native=True,
                    external=True,
                    callback=True,
                    read_only=True,
                    rotates=True,
                    rt_days=1,
                )
        elif key == "CHAIN":
            confirm(
                r,
                consent=True,
                ttl_s=300,
                first_read=200,
                automatic_family_action="not_measured",
            )
            confirm(r["before_exchange"], grants=1, a=1, b=0, unused_rows=0)
            single(r["before_renew"], 0)
            secure(len(r["steps"]) == 2 and len(r["snapshots"]) == 3, "chain length")
            for n, s in enumerate(r["snapshots"]):
                single(s, n)
            for step in r["steps"]:
                confirm(
                    step,
                    http="200",
                    rotated=True,
                    rs=200,
                    only_target=True,
                    same_actor_client=True,
                )
            confirm(
                r,
                remaining_increased=r["snapshots"][1]["remaining_rt_s"]
                > r["before_renew"]["remaining_rt_s"],
            )
            withdrawn(r["termination"])
        elif key == "DENIAL":
            confirm(r, consent=True, denied=True, still_a=200)
            withdrawn(r["termination"])
            single(r["before"], 0)
            single(r["after_decline"], 0)
        elif key == "DUAL":
            confirm(r, consent=True, code_target="A", refresh_target="B")
            confirm(r["before_exchange"], grants=1, both=1, other=0, unused_rows=0)
            confirm(
                r["first"], grants=1, both=1, unconsumed_a=1, unconsumed_b=1, other=0
            )
            confirm(
                r["renewal"],
                same_actor_client=True,
                only_target=True,
                http="200",
                issued=True,
                rs=200,
            )
            confirm(
                r["after"],
                grants=1,
                both=1,
                unconsumed_a=1,
                unconsumed_b=1,
                distinct_rt_grants=1,
                rt_with_grant=2,
                other=0,
            )
            withdrawn(r["termination"])
        elif key == "READERS":
            confirm(r, same_actor=True, different_clients=True, sender_proven=False)
            for name in ("chat", "cli"):
                confirm(
                    r[name],
                    consent=True,
                    read=200,
                    write=403,
                    correct=True,
                    only_a=True,
                )
        elif key in ("SDK", "OLD-SDK"):
            confirm(
                r,
                own_read=True,
                read_only_catalog=True,
                protocol=True,
                sdk=PROFILE["sdk"],
                tls=True,
                oauth="pre_authorized",
            )
            secure(
                [x["method"] for x in r["wire"]]
                == ["server/discover", "tools/list", "tools/call"],
                "SDK traffic",
            )
            for x in r["wire"]:
                confirm(x, http=200, version=True)
        elif key == "WITHDRAW":
            withdrawn(r["revoked"])
            single(r["other"], 0)
            confirm(
                r, at_after_local_event=401, other_read=200, event="manual_lab_signal"
            )
        elif key == "EVENTS":
            confirm(r, observation_only=True)
            for mode in ("logout", "reset", "suspend"):
                e = r["events"][mode]
                single(e["before"], 0)
                secure(
                    e["change_http"] in (200, 204)
                    and "after" in e
                    and e["provider_new_grant_attempts"] == 0,
                    "events",
                )
        elif key == "M03a":
            secure(
                all(rows[n]["verdict"] == "PASS" for n in ("SDK", "READERS", "PAIR")),
                "pre-registration",
            )
        elif key == "M06a":
            confirm(
                r,
                own_a=200,
                own_b=200,
                a_to_b=401,
                b_to_a=401,
                same_approved_grant=True,
            )
        elif key == "M07":
            confirm(
                r,
                read=200,
                initial_execute=403,
                decline=True,
                quiet_until_approval=True,
                explicit_acceptance=True,
                execution=200,
                count=1,
            )
        elif key == "M08":
            secure(r["after_exp_s"] >= 0, "not expired")
            confirm(
                r,
                missing=401,
                invalid=401,
                expired=401,
                insufficient=403,
                no_execution=True,
                challenges=True,
            )
        elif key == "O10a":
            confirm(
                r,
                http="200",
                rs=200,
                issued=True,
                rotated=True,
                same_actor_client=True,
                only_target=True,
                read_only=True,
                execute_after=403,
            )
        else:
            secure(False, "unexpected pass " + key)


def audit(run):
    secure(re.fullmatch(r"iam02s-a5-[0-9a-f]{10}", run), "unsafe identifier")
    folder = ARCHIVE / run
    secure(
        {p.name for p in folder.iterdir()} == {"manifest.json", "cases.json"},
        "unexpected files",
    )
    for f in folder.iterdir():
        clean(f)
    m = read(folder / "manifest.json")
    rows = read(folder / "cases.json")
    confirm(
        m,
        run_id=run,
        arm="A5",
        stage="IAM-02S",
        profile=PROFILE["revision"],
        baseline=PROFILE["base"],
        mcp=PROFILE["mcp"],
        cleanup="verified",
        budget=BASE["bounds"],
        inputs=sources(),
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        evidence=dict(path="cases.json", sha256=digest(folder / "cases.json")),
    )
    ref = m["harness_commit"]
    secure(
        git("log", "-1", "--format=%H", "--", *m["inputs"]) == ref, "harness reference"
    )
    secure(
        re.fullmatch("[a-f0-9]{40}", ref)
        and not git("diff", "--name-only", ref, "--", *m["inputs"]),
        "input revision",
    )
    secure(
        m["tools"]
        == dict(
            line.split("==")
            for line in (HERE.parent / "requirements.txt").read_text().splitlines()
        ),
        "tools",
    )
    start, end, finish = (
        datetime.fromisoformat(m[x])
        for x in ("started_utc", "ended_utc", "finished_utc")
    )
    secure(start <= end <= finish and m["elapsed_s"] > 0, "clocks")
    secure(
        [(r["id"], r["profile"]) for r in rows] == list(plan().items()), "plan drift"
    )
    counts = {
        p: dict(Counter(r["verdict"] for r in rows if r["profile"] == p))
        for p in set(plan().values())
    }
    secure(m["counts"] == counts and len(rows) == 65, "count drift")
    if m["status"] == "BLOCKED":
        secure(m.get("blocker"), "blocker")
        return m, rows
    confirm(m, status="EXECUTED")
    confirm(
        m["observations"],
        provisioned=True,
        local_upstream=False,
        network_exceptions_supplied=False,
    )
    images = read(ROOT / "iam-01/images.json")
    refs = {
        svc: images[n]["image"]
        for svc, n in (("app", "A5"), ("db", "db"), ("gateway", "proxy"))
    }
    services = m["containers"]
    secure(m["images"] == refs and set(services) == set(refs), "composition")
    secure(
        set(m["owned"]["container"]) == {d["id"] for d in services.values()},
        "ownership",
    )
    secure(
        sum(x["cpu"] for x in services.values()) <= 4
        and sum(x["ram"] for x in services.values()) <= 4096 * 2**20
        and all(x["cpu"] > 0 and x["ram"] > 0 for x in services.values()),
        "budget",
    )
    secure(services["app"]["image_id"] == refs["app"].split("@")[1], "runtime image")
    for row in rows:
        secure(row["verdict"] in STATUSES - {"N/A"}, "unknown status")
        if row["verdict"] in ("PASS", "FAIL"):
            secure(
                start <= datetime.fromisoformat(row["utc"]) <= end and len(row) > 4,
                "evidence",
            )
        else:
            secure(row.get("reason"), "reason")
    image = next(r for r in rows if r["id"] == "IMAGE")
    if image["verdict"] == "PASS":
        confirm(image, digest=services["app"]["image_id"])
        secure(re.fullmatch("[a-f0-9]{64}", image["main_sha256"]), "bundle hash")
    evaluate(rows)
    return m, rows


def assessment(row):
    """Keep instrument verdicts separate from the mandatory evidence decision."""
    if row["profile"] == "S":
        return "SUPPLEMENT"
    if row["id"] == "O14" and row["verdict"] == "PASS":
        return "BLOCKED"
    return row["verdict"]


def timeout_count(rows):
    """Count cases affected by an HTTP, UI or process timeout once each."""

    def affected(value):
        if isinstance(value, dict):
            reason = str(value.get("reason", "")).lower()
            return "timeout" in reason or any(affected(v) for v in value.values())
        if isinstance(value, list):
            return any(affected(v) for v in value)
        return False

    return sum(affected(row) for row in rows)


def render(write=False):
    choices = []
    attempts = []
    timing = []
    for run in read(HERE / "selection.json")["runs"]:
        m, rows = audit(run)
        n = timeout_count(rows)
        timing.append((m["started_utc"], m["finished_utc"]))
        attempts.append(
            dict(
                run=run,
                status=m["status"],
                timeouts=n,
                counts=m["counts"],
                manifest_sha256=digest(ARCHIVE / run / "manifest.json"),
            )
        )
        if m["status"] == "EXECUTED":
            choices.append((n, m["started_utc"], run, m, rows))
    timing.sort()
    secure(
        choices and all(x[1] <= y[0] for x, y in zip(timing, timing[1:])),
        "execution or overlap",
    )
    _, _, run, m, rows = min(choices)
    definitions = {c["id"]: c for c in read(ROOT / "iam-00/CASES.json")["cases"]}
    matrix = []
    for r in rows:
        k = r["id"]
        matrix.append(
            dict(
                profile=r["profile"],
                case=k,
                verdict=r["verdict"],
                assessment=assessment(r),
                owner=DOMAINS.get(k, label(k)),
                review=next(
                    (group for group, s in REVIEW.items() if k in s.split()), ""
                ),
                severity=definitions.get(k, {}).get("severity", "supplement"),
                reason=r.get("reason", ""),
                limit=LIMITS.get(k, ""),
                run_id=run,
                evidence="../runs/" + run + "/cases.json",
            )
        )
    index = dict(
        baseline=PROFILE["base"],
        harness=m["harness_commit"],
        profile=PROFILE["revision"],
        selected=run,
        attempts=attempts,
        selection=PROFILE["selection"],
        assessment={
            p: dict(Counter(assessment(r) for r in rows if r["profile"] == p))
            for p in ("P0", "P1", "P2")
        },
        gates={"G1": "OPEN", "G2-IAM": "OPEN", "G2-MCP": "OPEN", "P3": "NOT RUN"},
    )
    for name, content in [
        ("IAM-02S.csv", table(matrix)),
        ("IAM-02S-runs.json", dump(index)),
    ]:
        path = OUTPUT / name
        secure(not REDACT.search(content), "redaction")
        if write:
            path.write_text(content, encoding="utf8", newline="\n")
        secure(path.read_text(encoding="utf8") == content, "artifact mismatch " + name)
        print(path.name, digest(path))
    print("Verified", run, m["counts"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--write", action="store_true")
    cli.add_argument("--run")
    args = cli.parse_args()
    if args.run:
        print(audit(args.run)[0]["counts"])
    else:
        render(args.write)
