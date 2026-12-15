"""Verify the evidence envelope without contacting an IAM, browser or daemon."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
from collections import Counter

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
REPORT = ROOT / "reports"
STAGE = "IAM-V1-QUALIFICATION"


def check(condition, where):
    if not condition:
        raise ValueError(f"verification failed: {where}")


def read(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def get(path):
    return json.loads(read(path))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(path):
    with path.open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def source_checks(repo):
    s = get(BASE / "sources.json")
    cfg = get(BASE / "profile.json")
    for name, pr in s["inputs"].items():
        b = read(ROOT / name)
        check(pr["sha256"] == sha(b) and pr["git_blob"] == blob(b), name)
    check(
        s["inputs"]["reports/IAM-V1-QUALIFICATION-plan.md"]["git_blob"]
        == "4ef044e26f1557171c67f22d96db1620ea52cbd6",
        "plan",
    )
    frozen = get(ROOT / "iam-v1/profile.json")
    check(
        frozen["version"] == "0.2.0"
        and cfg["realm"]["ssoSessionIdleTimeout"]
        == cfg["realm"]["clientSessionIdleTimeout"]
        == 604800
        and all(
            cfg["clients"][n]["idle_s"] == 604800
            and cfg["clients"][n]["mode"] == "online"
            for n in ("chat", "codex")
        ),
        "profile",
    )
    check(
        cfg["realm"]["accessTokenLifespan"] == 300
        and cfg["realm"]["refreshTokenMaxReuse"] == 0,
        "timing",
    )
    lock = get(ROOT / "iam-01/images.json")
    for n, item in get(BASE / "images.json")["images"].items():
        check(
            item["index"]
            == lock[n]["index"]
            == item["index_digest"]
            == item["tag_digest"],
            n,
        )
        digest = lock[n]["image"].split("@")[1]
        check(
            item["platform_digest"] == item["local_id"] == digest
            and item["index_amd64"] == [digest],
            n,
        )
    if repo:
        k = s["upstream"]

        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args])

        check(
            git("rev-parse", "26.8.2^{commit}").decode().strip() == k["commit"], "tag"
        )
        for group in (k, get(BASE / "supporting-code.json")):
            for f in group["files"].values():
                data = git("show", k["commit"] + ":" + f["path"])
                check(
                    sha(data) == f["sha256"] and blob(data) == f["git_blob"], f["path"]
                )
                check(
                    all(1 <= a <= b <= len(data.splitlines()) for a, b in f["lines"]),
                    f["path"],
                )
        print("Upstream tag, code ranges and hashes OK")
    print("Inputs and OCI comparisons OK", len(s["inputs"]))


def history_checks():
    frozen = get(ROOT / "iam-v1/CASES.json")
    legacy = {v["legacy_id"]: v for v in frozen["legacy_mapping"]}
    check(
        len(legacy) == 63
        and set(legacy) == {c["id"] for c in get(ROOT / "iam-00/CASES.json")["cases"]},
        "legacy",
    )
    arms = get(BASE / "profile.json")["arms"]
    rows = table(BASE / "historical-map.csv")
    expected = set()
    for v in get(BASE / "sources.json")["inputs"]:
        if v.startswith("runs/") and v.endswith("/cases.json"):
            expected.update(v + "#/" + str(i) for i, _ in enumerate(get(ROOT / v)))
    seen = set()
    for row in rows:
        key = row["legacy_id"]
        check(row["disposition"] == legacy[key]["disposition"], key)
        if row["config_evidence"]:
            path, idx = row["evidence"].split("#/")
            item = get(ROOT / path)[int(idx)]
            manifest = get(ROOT / row["config_evidence"])
            check(
                item["verdict"] == row["historical_verdict"]
                and item["id"] == row["source_case"],
                key,
            )
            check(
                row["historical_arm"] == manifest["arm"] == arms[row["arm"]]["lineage"],
                key,
            )
            check(
                row["platform_digest"] == manifest["images"]["app"].split("@")[1], key
            )
            seen.add(row["evidence"])
    check(seen == expected, "full historical inventory")
    check(
        {(r["arm"], r["legacy_id"]) for r in rows}
        == {(a, i) for a in arms for i in legacy},
        "mapped coverage",
    )
    print("History OK", len(rows), "rows,", len(seen), "unique observations")


def run_checks(report):
    local = get(BASE / "local-checks.json")
    for filename, h in local["files"].items():
        check(sha(read(BASE / filename)) == h, filename)
    check(len(set(local["passed"])) == 11, "local tests")
    records = report["attempts"]
    check(
        len(records) == len(set(row["run_id"] for row in records)), "duplicate attempt"
    )
    for attempt in records:
        folder = ROOT / "runs" / attempt["run_id"]
        m = get(folder / "manifest.json")
        check(
            m["profile"] == attempt["profile"] and m["start"] == attempt["start"],
            folder.name,
        )
        check(m["run_id"] == folder.name and m["arm"] == "K-RESOURCE-V1", folder.name)
        check(
            sha(read(folder / "cases.json"))
            == m["cases_sha256"]
            == attempt["cases_sha256"],
            folder.name,
        )
        check(
            sha(read(folder / "manifest.json")) == attempt["manifest_sha256"],
            folder.name,
        )
        check(
            m["cleanup"].startswith("own project") and m["state"] == attempt["state"],
            folder.name,
        )
        check(m["actual_caps"] == m["budget"]["container_caps"], folder.name)
        check(m["elapsed_s"] <= m["budget"]["max_runtime_s"], folder.name)
        for name, digest in m["freeze"].items():
            if m["run_id"] == report["selected"]:
                check(sha(read(BASE / name)) == digest, "active freeze " + name)
            if sha(read(BASE / name)) != digest:
                data = subprocess.check_output(
                    ["git", "show", attempt["code_commit"] + ":./" + name], cwd=BASE
                )
                check(sha(data) == digest, "frozen " + name)
        for path in folder.iterdir():
            check(path.name in ("manifest.json", "cases.json"), "unexpected file")
            check(
                not re.search(
                    rb"-----BEGIN |eyJ[A-Za-z0-9_-]{14,}\.|https?://[^ \r\n\"]+\?|(?:access_token|refresh_token|id_token|client_secret|password|cookie)\"\s*:\s*\"",
                    read(path),
                ),
                path.name,
            )
    chosen = report["selected"]
    cfg = get(BASE / "profile.json")
    eligible = [
        r["run_id"]
        for r in records
        if r["state"] == "EXECUTED" and r["profile"] == cfg["revision"]
    ]
    check(eligible and chosen == eligible[-1], "selection")
    off = ROOT / "runs" / report["offline"]["diagnostic"]
    check(
        get(off / "manifest.json")["freeze"]["profile.json"]
        == sha(read(BASE / "profile-offline.json")),
        "offline",
    )
    rejected = get(off / "cases.json")["rotate_chat"]
    check(
        rejected["sent_original_resource"]
        and rejected["signed"]
        and not rejected["target_exact"]
        and rejected["audience_labels"] == ["rs-a_id"],
        "offline diagnostic",
    )
    print("Run hashes, attempts and cleanup OK", len(records))


def matrix_checks(report):
    cfg = get(BASE / "profile.json")
    src = get(ROOT / "iam-v1/CASES.json")
    lookup = {x["id"]: x for x in src["cases"]}
    subs = {x["legacy_id"]: x for x in src["legacy_mapping"]}
    summary = table(REPORT / (STAGE + ".csv"))
    coverage = table(BASE / "legacy-coverage.csv")
    check(len(summary) == 40 and len(coverage) == 126, "matrix size")
    allowed = {"PASS", "FAIL", "NOT RUN", "BLOCKED", "N/A"}
    for arm in cfg["arms"]:
        v = [r for r in summary if r["arm"] == arm]
        cases = [r for r in coverage if r["arm"] == arm]
        check(
            {r["case"] for r in v} == set(lookup)
            and {r["legacy_id"] for r in cases} == set(subs),
            arm,
        )
        check(
            dict(Counter(r["assessment"] for r in v)) == report["arms"][arm]["counts"],
            arm,
        )
        for row in v + cases:
            key = row.get("case") or row["legacy_id"]
            check(row["assessment"] in allowed - {"N/A"} and row["reason"], key)
            if arm == "K-STABLE-V1" or key in ("V01", "V20"):
                check(
                    row["execution"] == "NOT RUN"
                    and not row["run_id"]
                    and row["assessment"] != "PASS",
                    key,
                )
            if row["run_id"]:
                check(row["run_id"] == report["selected"], key)
            if row["execution"] == "OBSERVED":
                check(row["run_id"] and row["run_id"] in row["evidence"], key)
            for evidence in row["evidence"].split("|"):
                path, _, part = evidence.partition("#")
                check((ROOT / path).is_file(), path)
                if path.endswith("/cases.json") and part:
                    check(part in get(ROOT / path) and row["run_id"] in path, part)
            if key in lookup:
                ids = set(lookup[key]["legacy_cases"]) | {
                    k for k, m in subs.items() if key in m["v1_cases"]
                }
                check(set(row["legacy_ids"].split()) == ids, key)
            if row["assessment"] == "PASS":
                check(
                    row["execution"] == "OBSERVED"
                    and row["run_id"] == report["selected"],
                    key,
                )
    print("V and legacy matrices OK, including external exclusions")


def selected_checks(report):
    data = get(ROOT / "runs" / report["selected"] / "cases.json")
    settings = data["settings"]
    check(
        settings["realm_match"] and settings["distinct_fixture_subjects"] == 4,
        "readback",
    )
    check(
        data["discovery"]["agree"]
        and data["discovery"]["oauth_public"]
        and data["discovery"]["oauth_s256"]
        and data["discovery"]["canonical"],
        "metadata",
    )
    renew = [k for k, v in data.items() if isinstance(v, dict) and "replaced" in v]
    check(
        renew == report["actual"]["refresh_events"] and len(renew) == 16,
        "renewal count",
    )
    for k in renew:
        v = data[k]
        check(v["http"] == "200" and v["at_s"] == 300 and not v["offline_scope"], k)
        check(
            all(
                v[name]
                for name in (
                    "target_exact",
                    "sent_original_resource",
                    "same_subject",
                    "same_client",
                    "sent_same_client",
                    "replaced",
                    "read_only_scopes",
                    "granted_scopes_equal",
                )
            ),
            k,
        )
        if k != "rotate_web":
            check(v["own_read"] == 200, k)
    for name in ("chat", "codex"):
        check(
            data["decline_" + name]["denied"] and data["initial_reads"][name] == 200,
            name,
        )
        check(
            all(
                data[name][p]
                for p in (
                    "consent",
                    "canonical_both",
                    "s256",
                    "auth_consistent",
                    "fixture_subject",
                    "exact_redirect",
                    "id_nonce",
                    "issuer",
                    "state",
                )
            ),
            name,
        )
        check(data[name]["auth"] == "none" and settings["clients"][name]["exact"], name)
        k = "disconnect_" + name
        d = data[k]
        check(d == report["actual"]["group_controls"][k] and d["app_status"] == 200, k)
        check(
            d["before"] == dict(online=2, offline=0, consent=True)
            and d["after"] == dict(online=0, offline=0, consent=False)
            and d["response"] == 204
            and d["administrative_ack"]
            and not d["old_rt_retested"],
            k,
        )
        check(
            d["before_reads"] == [200, 200]
            and d["new_read"] == 200
            and d["pending_reads"]
            == d["post_ack_reads"]
            == d["original_at_still_denied"]
            == [403, 403],
            k,
        )
    check(data["app_logout"] == dict(before=200, after=403), "BFF logout")
    check(data["withdraw"] == dict(before=200, after=403, other=200), "withdrawal")
    block = data["local_block"]
    check(
        block["agents"] == [403, 403]
        and block["web_session"] == 403
        and block["disabled"]
        and block["audit_event"]
        and block["other_group"] == 200
        and block["provider_cleanup_pending"],
        "account block",
    )
    r = data["read_only"]
    check(
        r["other_owner"]
        == r["other_tenant"]
        == r["write_tool"]
        == r["unknown_tool"]
        == 403
        and r["other_operation"] == 404
        and r["unchanged"]
        and r["rejected_read_delta"] == 0,
        "read only",
    )
    sdk = data["sdk_authorization"]
    check(
        data["sdk"]["transport_ok"]
        and all(
            sdk[k]
            for k in (
                "exchange_target",
                "authorization_target",
                "verified_code_callback",
                "public_exchange",
                "read",
                "protocol",
                "schema_match",
                "read_hint",
                "catalog",
                "missing_denied",
                "read_scope_only",
            )
        )
        and sdk["wire"][-1] == ["mcp", 403],
        "stock SDK",
    )
    print("Selected observations consistent, no AS replay or long-duration claim")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path)
    args = parser.parse_args()
    source_checks(args.upstream)
    history_checks()
    result = get(REPORT / (STAGE + ".json"))
    run_checks(result)
    matrix_checks(result)
    selected_checks(result)
    print("Consistency checks only. Not independent review.")
