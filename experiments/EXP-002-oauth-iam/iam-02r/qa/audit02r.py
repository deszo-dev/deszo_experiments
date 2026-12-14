"""Offline verification and deterministic rendering of the IAM-02R evidence."""

# ruff: noqa: E402
import argparse
from collections import Counter
import datetime as dt
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from study import PROFILE, PREV, ROOT, plan, sources, git, digest, sha, D0, BASE

sys.path.insert(0, str(ROOT / "iam-02/qa"))
from evidence import (
    clean,
    secure,
    read,
    REDACT,
    STATUSES,
    ARCHIVE,
    OUTPUT,
    table,
    dump,
    label,
)

NEVER = {"M04b", "M05a", "M05b"}
OWNER = {
    "PAIR": "Logto Management API",
    "FIRST": "Logto + browser + RS",
    "THIRD": "Logto + browser + RS",
    "CHOICE": "Logto + browser + RS",
    "TENANT": "Logto Management API + OIDC discovery",
    "DOCUMENT": "local client only",
    "DYNAMIC": "AS + public metadata origin",
    "SINGLETON": "AS + lab audience rule",
    "SEMANTIC": "AS + client + RS",
    "SETTINGS": "Keycloak Admin API",
    "PURPOSE": "lab RS + signed controls",
    "ISOLATION": "AS + lab RS",
    "RENEW-A": "AS + lab RS",
    "RENEW-B": "AS + lab RS",
    "FAMILY": "AS unconfirmed",
    **dict.fromkeys(NEVER, "AS untested"),
}


LIMITS = {
    "SETTINGS": "Configuration readback only",
    "ISOLATION": "Two authorized grants. Cross-check at lab RS",
    "RENEW-A": "Authorized same-resource renewal only",
    "RENEW-B": "Authorized same-resource renewal only",
    "FAMILY": "No predecessor reuse or grant-family observation",
    "SINGLETON": "Strict M04a set equality. No finding of cross-access",
    "SEMANTIC": "Two resources with one known client and no default audience",
    "TENANT": "Tenant setting, permission readback and discovery only",
    "DOCUMENT": "Lab client checked the local document",
    "PURPOSE": "Independent rule plus real tokens with their own audiences",
    "O06b": "Applies to this exact loopback registration",
    "O14": "Successful and error issuer fields only. No invalid redirect control",
    "O15a": "Draft-18 compatibility observation",
    "I05": "Administrative password reset is observed separately from session termination",
    "I03": "User-mediated linking and retained final method",
}


def limit(row):
    k = row["id"]
    if k in {"O13a", "O13b"} and "prior_probe" in row:
        if row["prior_probe"][0] >= row["remaining_to_exp_s"]:
            return "Both final observations after expiry. Maximum residual window not measured"
        return "Sampled offline JWT acceptance before and after expiry"
    return LIMITS.get(k, "")


def issue(case, arm):
    if case in ("PAIR", "FIRST", "THIRD", "CHOICE", "DOCUMENT", "TENANT", "DYNAMIC"):
        return "R07"
    if case in ("M04b", "M05a", "M05b", "ISOLATION", "RENEW-A", "RENEW-B"):
        return "R08"
    if case == "FAMILY":
        return "R01/R02" if arm == "A5" else "R01"
    if case == "PURPOSE":
        return "R11"
    if case in ("SINGLETON", "SEMANTIC"):
        return "R10"
    return "R09"


def match(x, expected, label):
    secure(
        all(
            k in x and x[k] == v and type(x[k]) is type(v) for k, v in expected.items()
        ),
        "mismatch " + label,
    )


def aud(a, arm):
    dual = arm == "A6"
    match(
        a,
        dict(
            target=True,
            other_api=False,
            unexpected=False,
            contains_client=dual,
            only_target=not dual,
            entries=2 if dual else 1,
            exact_target_and_client=dual,
        ),
        "audience",
    )


def assess(arm, r):
    k = r["id"]
    v = r["verdict"]
    if k in NEVER:
        match(
            r,
            dict(verdict="NOT RUN", as_requests=0, reason="as_negative_not_sampled"),
            k,
        )
    elif k == "DYNAMIC":
        match(
            r,
            dict(verdict="BLOCKED", authorization_requests=0, as_fetch_observed=False),
            k,
        )
    elif k == "FAMILY":
        match(r, dict(verdict="BLOCKED", predecessor_retries=0), k)
    elif k == "SINGLETON" and v in ("FAIL", "PASS"):
        secure((v == "PASS") == r["a"]["only_target"], "retain strict rule")
    elif v == "PASS":
        secure(
            k not in {"O02", "O11", "O12", "O15b", "O06b", "I07"},
            "partial recorded as PASS",
        )
        if k in ("PAIR", "TENANT"):
            match(
                r["permissions"],
                dict(requested=3, assigned=3, exact=True, readback=200),
                k,
            )
        if k == "PAIR":
            match(
                r,
                dict(
                    first_is_third=False,
                    third_is_third=True,
                    both_native=True,
                    exact_callback=True,
                    same_refresh_settings=True,
                    different_registrations=True,
                ),
                k,
            )
        elif k == "TENANT":
            match(
                r,
                dict(
                    initial=False,
                    advertised_before=False,
                    enabled=True,
                    advertised_after=True,
                    same_endpoints=True,
                    reset_enabled=False,
                    advertised_reset=False,
                ),
                k,
            )
        elif k == "DOCUMENT":
            match(r, dict(http=200, local_only=True, as_fetch=False), k)
        elif k in ("FIRST", "THIRD"):
            match(
                r,
                dict(
                    consent=k == "THIRD",
                    read_http=200,
                    read_result=True,
                    s256=True,
                    exact_identity=True,
                ),
                k,
            )
        elif k == "CHOICE":
            match(
                r,
                dict(
                    read_only_execute=403,
                    decline_screen=True,
                    declined_without_code=True,
                    no_execution_on_decline=True,
                    approval_screen=True,
                    execute_granted=True,
                    same_user=True,
                    after_approval=200,
                    executions=1,
                ),
                k,
            )
        elif k == "PURPOSE":
            match(
                r,
                dict(
                    access_http=200,
                    identity_http=401,
                    verified_separately=True,
                    purpose_uses_aud=False,
                    purpose_uses_scope=False,
                ),
                k,
            )
            expected = "access_media_type" if arm == "A5" else "signed_bearer"
            secure(
                r["access"]["rule"] == expected and r["identity"]["rule"] == "reject",
                "access separation",
            )
            secure(
                r["access"]["typed_access" if arm == "A5" else "signed_bearer"],
                "type evidence",
            )
        elif k == "ISOLATION":
            match(
                r,
                dict(
                    same_actor_client_read=True,
                    list_a=200,
                    own_b=200,
                    distinct=True,
                    a_to_b=401,
                    b_to_a=401,
                    empty_rejections=True,
                ),
                k,
            )
            aud(r["a"], arm)
            aud(r["b"], arm)
        elif k in ("RENEW-A", "RENEW-B"):
            match(
                r,
                dict(
                    response="200",
                    same_resource_request=True,
                    same_subject_client_bounded_scope=True,
                    own=200,
                    other=401,
                    empty_rejection=True,
                ),
                k,
            )
            aud(r["audience"], arm)
        elif k in ("O13a", "O13b"):
            secure(
                r["final_probe"][1] == 401
                and r["renew"] == "400/invalid_grant"
                and r["renew_after"] == "400/invalid_grant"
                and (r["prior_probe"][1] != 200 or r["remaining_to_exp_s"] <= 300),
                "terminal transition",
            )
        elif k == "I05":
            secure(r["reset"] == "observation_only_per_product_policy", "reset policy")
            for event in ("logout", "consent", "disable"):
                match(
                    r["transitions"][event],
                    dict(new_token=False, refresh="400/invalid_grant"),
                    event,
                )
        elif k == "I03":
            match(
                r["linking"],
                dict(
                    primary_proof=True,
                    still_single_before_proof=True,
                    both=True,
                    secondary_removed=True,
                    last_retained=True,
                    login_again=True,
                ),
                k,
            )
        elif k == "O14":
            match(r, dict(success_issuer=True, error_issuer=True), k)
        elif k == "SETTINGS":
            secure(
                all(
                    r[f] is True
                    for f in (
                        "two_clients",
                        "public_code",
                        "s256",
                        "implicit_off",
                        "password_flow_off",
                        "rotation",
                        "zero_reuse",
                        "readback_only",
                    )
                ),
                "readback",
            )
        elif k == "SEMANTIC":
            match(
                r,
                dict(
                    client_confirmed_in_signed_claims=True, default_audience_absent=True
                ),
                k,
            )
            for name in ("initial", "renewed"):
                for side in ("a", "b"):
                    aud(r[name][side], arm)


def audit(run):
    secure(re.fullmatch(r"iam02r-(?:a1x|a5|a6)-[0-9a-f]{10}", run), "id format")
    folder = ARCHIVE / run
    secure(
        {p.name for p in folder.iterdir()} == {"manifest.json", "cases.json"},
        "unexpected file",
    )
    for file in folder.iterdir():
        clean(file)
    m = read(folder / "manifest.json")
    rows = read(folder / "cases.json")
    arm = m["arm"]
    secure(
        arm in PROFILE["arms"] and run.startswith("iam02r-" + arm.lower() + "-"),
        "configuration",
    )
    match(
        m,
        dict(
            run_id=run,
            profile=PROFILE["revision"],
            mcp=PREV["protocol"],
            baseline=PROFILE["base_commit"],
            cleanup="verified",
            budget=BASE["bounds"],
            configuration=PROFILE["registration"][arm],
            fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
            evidence=dict(path="cases.json", sha256=digest(folder / "cases.json")),
        ),
        run,
    )
    start, end, closed = [
        dt.datetime.fromisoformat(m[k])
        for k in ("started_utc", "ended_utc", "finished_utc")
    ]
    secure(start <= end <= closed and m["elapsed_s"] > 0, "clock")
    secure(m["inputs"] == sources(), "source drift")
    ref = m["harness_commit"]
    # The run predates publication. Only the parent history outside EXP-002 differs.
    if ref == "ac875060e7a6718a2aab150a6921b06fe0a53743":
        ref = "ec90750e3ce3573db8eac79d47026c1293c76ea3"
        secure(
            git("rev-parse", "--verify", ref + ":./")
            == "c4fd100d1d1c20aacb0804f33a277665cc55cf4d",
            "published EXP-002 source tree",
        )
    secure(
        re.fullmatch("[0-9a-f]{40}", ref)
        and not git("diff", "--name-only", ref, "--", *m["inputs"]),
        "source commit",
    )
    cases = plan(arm)
    secure(
        [r["id"] for r in rows] == list(cases)
        and all(r["profile"] == cases[r["id"]] for r in rows),
        "case plan",
    )
    secure(
        m["counts"]
        == {
            p: dict(Counter(r["verdict"] for r in rows if r["profile"] == p))
            for p in set(cases.values())
        },
        "count drift",
    )
    if m["status"] == "BLOCKED":
        secure(m.get("blocker"), "unexplained diagnostic")
        return m, rows
    secure(
        m["status"] == "EXECUTED" and 0 < m["ready_s"] < m["elapsed_s"],
        "incomplete execution",
    )
    match(
        m["observations"],
        dict(provisioned=True, experimental=arm == "A1x", local_upstream=arm == "A1x"),
        "fixture",
    )
    if arm == "A5":
        secure(
            m["observations"]["network_exceptions_supplied"] is False,
            "network exceptions",
        )
    stack = {"app": "A1" if arm == "A1x" else arm, "gateway": "proxy"}
    if arm != "A6":
        stack["db"] = "db"
    if arm == "A1x":
        stack["up"] = "A1"
    lock = read(ROOT / "iam-01/images.json")
    secure(m["images"] == {k: lock[key]["image"] for k, key in stack.items()}, "images")
    secure(
        set(stack) == set(m["containers"])
        and all("@sha256:" in s for s in m["images"].values()),
        "deployment",
    )
    secure(
        {v["id"] for v in m["containers"].values()} == set(m["owned"]["container"]),
        "ownership",
    )
    bill = [v for n, v in m["containers"].items() if n != "up"]
    secure(
        all(x["cpu"] > 0 and x["ram"] > 0 for x in m["containers"].values())
        and sum(v["cpu"] for v in bill) <= 4
        and sum(v["ram"] for v in bill) <= 4096 * 2**20,
        "limits",
    )
    for r in rows:
        secure(r["verdict"] in STATUSES - {"N/A"}, "status")
        if r["verdict"] in ("PASS", "FAIL"):
            secure(
                len(r) > 4 and start <= dt.datetime.fromisoformat(r["utc"]) <= end,
                "missing observation",
            )
        elif r["verdict"] in ("NOT RUN", "BLOCKED"):
            secure(r.get("reason") or len(r) > 4, "unexplained status")
        assess(arm, r)
    byid = {r["id"]: r for r in rows}
    if arm == "A5":
        obs = m["observations"]
        for key, prop in [("PAIR", "native_pair"), ("TENANT", "dynamic")]:
            if byid[key]["verdict"] == "PASS":
                match(byid[key], obs[prop], key + " readback")
        nxt = byid["RENEW-B"].get("successor", {})
        if nxt.get("bound") and nxt.get("own") == 200:
            aud(nxt["audience"], arm)
    if arm == "A6" and byid["SEMANTIC"]["verdict"] == "PASS":
        for side in ("a", "b"):
            secure(
                byid["SEMANTIC"]["initial"][side]
                == byid["ISOLATION"][side]
                == byid["SINGLETON"][side]
                and byid["SEMANTIC"]["renewed"][side]
                == byid["RENEW-" + side.upper()]["audience"],
                "semantic contradiction",
            )
    return m, rows


def render(write):
    chosen = read(HERE / "selection.json")
    secure(list(chosen) == PROFILE["arms"], "arms")
    evidence = []
    attempts = []
    index = {}
    stamps = []
    common = None
    for arm, runs in chosen.items():
        options = []
        for run in runs:
            m, rows = audit(run)
            secure(m["arm"] == arm, "wrong arm")
            environment = [
                m[key]
                for key in ("tools", "python", "profile", "inputs", "fixture_sha256")
            ]
            if common is None:
                common = environment
            secure(environment == common, "tool or input drift")
            stamps.append((m["started_utc"], m["finished_utc"]))
            timeouts = sum(r.get("reason") == "TimeoutError" for r in rows)
            attempts.append(
                dict(
                    run=run,
                    sha256=digest(ARCHIVE / run / "manifest.json"),
                    status=m["status"],
                    timeouts=timeouts,
                    counts=m["counts"],
                    harness=m["harness_commit"],
                )
            )
            if m["status"] == "EXECUTED":
                options.append((timeouts, m["started_utc"], run, rows))
        secure(options, arm + " has no complete deployment")
        _, _, run, rows = min(options)
        index[arm] = run
        for r in rows:
            k = r["id"]
            evidence.append(
                dict(
                    arm=arm,
                    profile=r["profile"],
                    review=issue(k, arm),
                    case=k,
                    owner=OWNER.get(k, label(k)),
                    verdict=r["verdict"],
                    reason=r.get("reason", ""),
                    limit=limit(r),
                    run_id=run,
                    observation="../runs/" + run + "/cases.json",
                )
            )
    stamps.sort()
    secure(all(a[1] <= b[0] for a, b in zip(stamps, stamps[1:])), "overlap")
    secure(len(evidence) == 64 and len({x["harness"] for x in attempts}) == 1, "freeze")
    report = dump(
        dict(
            profile=PROFILE["revision"],
            baseline=PROFILE["base_commit"],
            selected=index,
            attempts=attempts,
            selection="Complete deployments only, fewest TimeoutError cases then earliest start. No case substitution.",
        )
    )
    for name, content in [
        ("IAM-02R.csv", table(evidence)),
        ("IAM-02R-runs.json", report),
    ]:
        out = OUTPUT / name
        secure(not REDACT.search(content), "unexpected field")
        if write:
            out.write_text(content, encoding="utf-8", newline="\n")
        secure(
            content == out.read_text(encoding="utf-8"), "regeneration mismatch " + name
        )
        print(name, digest(out))
    print("OK", len(evidence), "observations", len(attempts), "attempts")


if __name__ == "__main__":
    arg = argparse.ArgumentParser()
    arg.add_argument("--write", action="store_true")
    arg.add_argument("--run")
    args = arg.parse_args()
    if args.run:
        print(audit(args.run)[0]["counts"])
    else:
        render(args.write)
