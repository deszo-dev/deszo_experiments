"""Independent derivation of CSVs from frozen inputs. No access to a live deployment."""

# ruff: noqa: E402
import argparse
from collections import Counter
import csv
import datetime as dt
import io
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from experiment import ROOT, PROFILE, plan, sources, git, digest, D0, sha
from controls import lost_reply, single_flight, metadata_mock
from test_policy import collision, confidential
from verify import verify as historic, secure, read, STATUSES

OUTPUT = ROOT / "reports"
ARCHIVE = ROOT / "runs"
CLIENT = {"I04", "I06", "O07a", "O07b"}
CATEGORIES = {
    "SECURITY FAIL": {"O02", "O15b", "I02", "O11"},
    "INTEROPERABILITY FAIL": {"O14", "O15a"},
    "POLICY FAIL": {"O13a", "O13b", "O10a"},
    "CONFIGURATION LIMITATION": {"O06b"},
}
LIMITS = {
    "O02": "HTTP status only in negative controls",
    "O15b": "HTTP status only in negative control",
    "I02": "identity mapping only, no cross-account RS evidence",
    "O11": "active family and grant outcome unobserved",
    "O12": "lost response recovery not established by original replay",
    "O06b": "applies to this callback registration",
}
REDACT = re.compile(
    r"BEGIN [\w ]*PRIVATE KEY|(?:Bearer|Basic|API-Key) [a-z0-9_-]{8,}|eyJ[\w-]{6,}\.[\w-]+\.|@example\.test|[?&](?:code|state|nonce|token)=|://[^\s/]+:[^\s/]+@|\"(?:access_token|refresh_token|id_token|client_secret|password|authorization|cookie|code_verifier|sub|email|nonce|session_state)\"\s*:",
    re.I,
)


def label(k):
    if k in CLIENT:
        return "client"
    if k == "M10a":
        return "client mock"
    if k in ("M01", "M06a", "M06b", "M08", "M09a", "M09b", "M11", "M12"):
        return "lab RS + client"
    if k in ("M04b", "M05a", "M05b", "M13a"):
        return "client only, AS unconfirmed"
    if k in (
        "M03a",
        "M03b",
        "M03c",
        "M07",
        "M14",
        "O01",
        "O02",
        "O09a",
        "O13a",
        "O13b",
        "O16",
    ):
        return "AS + client + RS"
    return "AS + client"


def table(rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def dump(data):
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def category(k, v):
    if v == "BLOCKED":
        return "HARNESS BLOCKED"
    if v == "FAIL":
        return next(c for c, ids in CATEGORIES.items() if k in ids)
    return v


def baseline():
    src = OUTPUT / "IAM-01-reserve.csv"
    with src.open(encoding="utf-8-sig", newline="") as f:
        data = list(csv.DictReader(f))
    secure(
        len(data) == len({(r["arm"], r["case"]) for r in data}) == 150,
        "baseline sample",
    )
    secure(
        Counter(x["verdict"] for x in data)
        == {"PASS": 107, "FAIL": 17, "BLOCKED": 16, "NOT RUN": 10},
        "baseline drift",
    )

    def lookup(run):
        return {row["id"]: row for row in historic(run)[1]}

    history = {
        run: lookup(run)
        for r in data
        for run in (r["primary_id"], r["supplement_id"])
        if run
    }
    output = []
    for r in data:
        k, v = r["case"], r["verdict"]
        for part in ("primary", "supplement"):
            run = r[part + "_id"]
            if run:
                secure(
                    history[run][k]["verdict"] == r[part],
                    "historic value mismatch " + run,
                )
        output.append(
            dict(**r, owner=label(k), category=category(k, v), limit=LIMITS.get(k, ""))
        )
    clients = [r for r in output if r["owner"] == "client"]
    secure(
        len(clients) == 20 and all(r["verdict"] == "PASS" for r in clients),
        "client split",
    )
    return output, history


def archived_observations(history):
    a5 = "iam01-a5-f1f7177a8b"
    delayed = "iam01-a5-934692aa41"
    references = []
    for arm, run, case, field in [
        ("A7", "iam01-a7-4c6a347aac", "O02", "missing_secret"),
        ("A7", "iam01-a7-0a4fb35438", "O02", "missing_secret"),
        ("A10", "iam01-a10-749d624c02", "O02", "missing_secret"),
        ("A7", "iam01-a7-4c6a347aac", "O15b", "mismatch"),
    ]:
        obs = history[run][case]
        secure(obs[field] == "200", "original HTTP status")
        references.append(
            dict(
                arm=arm,
                case=case,
                run=run,
                variant=field,
                negative_http=obs[field],
                positive_only_rs=obs.get("rs"),
                registration_source="bootstrap configuration",
                negative_token_present=None,
                signature=None,
                subject=None,
                scope=None,
                negative_rs=None,
            )
        )
    return dict(
        previous_profile=PROFILE["base_commit"],
        unknown="null = not recorded",
        r01_original=[
            dict(run=run, arm=run.split("-")[1].upper(), case=k, observation=cases[k])
            for run, cases in sorted(history.items())
            for k in ("O11", "O12")
            if k in cases
        ],
        r02=dict(
            original=a5,
            immediate=history[a5]["O11"],
            parallel=history[a5]["O12"],
            different_grant=delayed,
            later=read(ARCHIVE / delayed / "manifest.json")["observations"][
                "independent_rotation"
            ],
        ),
        r04=dict(
            run="iam01-a7-0a4fb35438",
            observed=history["iam01-a7-0a4fb35438"]["I02"],
            other_user_rs=None,
        ),
        r05=references,
        offline_only=dict(
            network_calls=0,
            client_concurrency=single_flight(),
            client_lost_response=lost_reply(),
            d0_identity=collision(),
            exchange_admission=confidential(),
            metadata=metadata_mock(),
        ),
    )


def clean(path):
    source = path.read_text(encoding="utf-8")
    secure(not REDACT.search(source), "unexpected sensitive field in " + path.name)


def audit(arm, run):
    secure(
        arm in PROFILE["arms"]
        and re.fullmatch("iamr-" + arm.lower() + "-[a-f0-9]{10}", run),
        "run_id",
    )
    folder = ARCHIVE / run
    secure(
        {p.name for p in folder.iterdir()} == {"manifest.json", "cases.json"}, "files"
    )
    for path in folder.iterdir():
        clean(path)
    m = read(folder / "manifest.json")
    data = read(folder / "cases.json")
    secure(
        m["run_id"] == run
        and m["arm"] == arm
        and m["profile"] == PROFILE["revision"]
        and m["baseline"] == PROFILE["base_commit"]
        and m["mcp"] == PROFILE["protocol"],
        "metadata",
    )
    secure(
        m["cleanup"] == "verified"
        and m["status"] == "EXECUTED"
        and m["observations"]["provisioned"],
        "incomplete",
    )
    secure(
        m["evidence"] == dict(path="cases.json", sha256=digest(folder / "cases.json")),
        "evidence",
    )
    secure(
        m["fixture_sha256"] == sha(json.dumps(D0, sort_keys=True).encode()), "fixture"
    )
    secure(m["inputs"] == sources(), "source drift")
    secure(
        set(m["containers"])
        == set(m["images"])
        == (
            {"app", "up", "gateway"} if arm == "A6" else {"app", "up", "gateway", "db"}
        ),
        "stack",
    )
    secure(
        m["observations"]["experimental"] == (arm == "A1x"), "experimental separation"
    )
    lock = read(ROOT / "iam-01/images.json")
    for name, ref in m["images"].items():
        key = {
            "gateway": "proxy",
            "app": "A1" if arm == "A1x" else arm,
            "up": "A1",
            "db": "db",
        }[name]
        secure(ref == lock[key]["image"] and "@sha256:" in ref, "wrong image")
    secure(
        {x["id"] for x in m["containers"].values()} == set(m["owned"]["container"]),
        "ownership",
    )
    bill = [v for k, v in m["containers"].items() if k != "up"]
    secure(
        sum(v["cpu"] for v in bill) <= 4
        and sum(v["ram"] for v in bill) <= 4096 * 2**20
        and all(x["cpu"] > 0 and x["ram"] > 0 for x in m["containers"].values()),
        "resource limits",
    )
    start, end, closed = (
        dt.datetime.fromisoformat(m[k])
        for k in ("started_utc", "ended_utc", "finished_utc")
    )
    secure(start <= end <= closed and 0 < m["ready_s"] < m["elapsed_s"], "clock")
    keys = plan(arm)
    secure(
        len(data) == len(keys) and {r["id"]: r["profile"] for r in data} == keys,
        "case set",
    )
    secure(
        m["counts"]
        == {
            p: dict(Counter(r["verdict"] for r in data if r["profile"] == p))
            for p in set(keys.values())
        },
        "counts",
    )
    for r in data:
        k, v = r["id"], r["verdict"]
        secure(v in STATUSES - {"N/A"}, "status")
        if v in ("PASS", "FAIL"):
            secure(
                len(r) > 4 and start <= dt.datetime.fromisoformat(r["utc"]) <= end,
                "unverified outcome",
            )
        else:
            secure(r.get("reason") or len(r) > 4, "missing reason")
        if v != "PASS":
            continue
        secure(
            k
            not in {
                "M04b",
                "M05a",
                "M05b",
                "M10b",
                "M13a",
                "M13b",
                "M14",
                "O11",
                "O12",
                "O02",
                "O15b",
                "I07",
            },
            "unsupported positive",
        )
        if k.startswith("M03"):
            secure(
                r["s256"]
                and r["subject_match"]
                and r["read_only"]
                and r["discover"] == r["list_http"] == r["read_http"] == 200,
                "client mode",
            )
        if k == "M06a":
            secure(
                r["own_b"] == r["list_a"] == 200
                and r["a_to_b"] == r["b_to_a"] == 401
                and r["same_actor_client_scope"]
                and r["distinct"],
                "audiences",
            )
        if k == "M06b":
            secure(
                r["verified_fixture"]
                and r["local_id"] == r["upstream_access"] == r["upstream_id"] == 401,
                "token types",
            )
        if k == "M07":
            secure(
                r["decline_confirmed"]
                and r["affirmative_consent"]
                and r["no_call_after_decline"]
                and r["execution_after"] == 200
                and r["initial_execute"] == 403,
                "step-up",
            )
        if k == "M08":
            secure(
                r["no_execution"]
                and r["challenges"]
                and r["missing"] == r["expired"] == r["invalid"] == 401
                and r["after_exp_s"] >= 0
                and r["insufficient"] == 403,
                "challenges",
            )
        if k == "M09a":
            secure(
                r["no_disclosure"]
                and r["executions"] == 0
                and r["other_owner"] == r["other_tenant"] == [403, 403],
                "object",
            )
        if k in ("O13a", "O13b"):
            secure(
                r["final_probe"][1] == 401
                and 0 < r["remaining_to_exp_s"] <= 300
                and r["prior_probe"][0] <= r["final_probe"][0]
                and all(
                    r[key].split("/")[0] in ("400", "401", "403")
                    for key in ("renew", "renew_after")
                ),
                "revocation",
            )
    return m, data


def enroll(attempts):
    chosen = {}
    info = []
    for arm, runs in attempts.items():
        secure(len(runs) == len(set(runs)) and runs, "unique attempts")
        by_timeout = []
        for run in runs:
            m, rows = audit(arm, run)
            # Count affected cases, even when a timeout is nested under an observation.
            affected = [row["id"] for row in rows if "TimeoutError" in dump(row)]
            by_timeout.append((len(affected), m["started_utc"], run))
            info.append(
                dict(
                    arm=arm,
                    run=run,
                    started=m["started_utc"],
                    finished=m["finished_utc"],
                    timeouts=affected,
                    manifest_sha256=digest(ARCHIVE / run / "manifest.json"),
                )
            )
        chosen[arm] = min(by_timeout)[2]
    info.sort(key=lambda x: x["started"])
    secure(
        all(
            first["finished"] <= second["started"]
            for first, second in zip(info, info[1:])
        ),
        "overlapping attempts",
    )
    return chosen, info


def matrices(attempts):
    selection, info = enroll(attempts)
    secure(set(selection) == set(PROFILE["arms"]), "missing deployment")
    manifests = []
    included = []
    for arm in PROFILE["arms"]:
        run = selection[arm]
        m, rows = audit(arm, run)
        manifests.append(m)
        for row in rows:
            k = row["id"]
            included.append(
                dict(
                    arm=arm,
                    profile=row["profile"],
                    case=k,
                    owner=label(k),
                    verdict=row["verdict"],
                    reason=row.get("reason", ""),
                    run_id=run,
                    observation="../runs/" + run + "/cases.json",
                )
            )
    stamps = sorted((m["started_utc"], m["finished_utc"]) for m in manifests)
    secure(all(a[1] <= b[0] for a, b in zip(stamps, stamps[1:])), "overlap")
    for field in (
        "inputs",
        "harness_commit",
        "tools",
        "profile",
        "python",
        "fixture_sha256",
    ):
        secure(
            all(m[field] == manifests[0][field] for m in manifests), field + " drift"
        )
    commit = manifests[0]["harness_commit"]
    secure(
        re.fullmatch(r"[0-9a-f]{40}", commit)
        and not git("diff", "--name-only", commit, "--", *sources()),
        "commit drift",
    )
    p01 = [r for r in included if r["profile"] != "P2"]
    p2 = [r for r in included if r["profile"] == "P2"]
    secure(len(p01) == 90 and len(p2) == 88, "sample")
    index = {
        m["arm"]: dict(
            run=m["run_id"],
            digest=digest(ARCHIVE / m["run_id"] / "manifest.json"),
            counts=m["counts"],
            tag=read(ROOT / "iam-01/images.json")[
                "A1" if m["arm"] == "A1x" else m["arm"]
            ]["tag"],
        )
        for m in manifests
    }
    return {
        "IAM-01R.csv": table(p01),
        "IAM-02.csv": table(p2),
        "IAM-02-runs.json": dump(
            dict(
                harness=commit,
                profile=PROFILE["revision"],
                arms=index,
                attempts=info,
                selection="Single complete deployment per arm. Minimize cases containing TimeoutError, earliest start breaks ties. No verdict selection.",
            )
        ),
    }


def diagnostic():
    # Kept to make the exclusion auditable. It may not contribute a selected observation.
    folder = ARCHIVE / "iamr-a1-2473247e71"
    m = read(folder / "manifest.json")
    secure(
        m["harness_commit"] == "a6c2ee6d82356034ca7742be23431db8bcf91ebd"
        and m["run_id"] == folder.name
        and m["cleanup"] == "verified"
        and m["status"] == "BLOCKED"
        and m["blocker"] == "checks_source_drift",
        "diagnostic run",
    )
    secure(
        {p.name for p in folder.iterdir()} == {"manifest.json", "cases.json"}
        and m["evidence"]["sha256"] == digest(folder / "cases.json"),
        "diagnostic files",
    )
    for p in folder.iterdir():
        clean(p)
    return folder.name


def render(only_baseline, write):
    rows, archive = baseline()
    targets = {
        "IAM-01R-baseline.csv": table(rows),
        "IAM-01R-review.json": dump(archived_observations(archive)),
    }
    if not only_baseline:
        selected = read(HERE / "selection.json")
        secure(
            diagnostic() not in {x for runs in selected.values() for x in runs},
            "diagnostic mixed with results",
        )
        targets.update(matrices(selected))
    for name, source in targets.items():
        file = OUTPUT / name
        secure(not REDACT.search(source), "redaction " + name)
        if write:
            file.write_text(source, encoding="utf-8", newline="\n")
        secure(
            source == file.read_text(encoding="utf-8"), "regeneration mismatch " + name
        )
        print(name, digest(file)[:12])
    print("Baseline", dict(Counter(r["category"] for r in rows)))
    print("OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    render(args.baseline, args.write)
