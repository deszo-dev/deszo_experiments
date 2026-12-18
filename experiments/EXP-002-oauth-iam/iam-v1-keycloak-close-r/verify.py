"""Offline review. Python 3.11+, Git with the recorded history. No Docker or network."""

import hashlib
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
import independent as review
from report import H, K, ROOT, R, D, BASE, path, sha, csvrows, read

load = review.read
expect = review.expect
STAGE = "IAM-V1-KEYCLOAK-CLOSE-R"
SOURCE = "3f904d721d870419773776d89fca140a91abe632"


def git(*args, stdin=None):
    return subprocess.check_output(
        ["git", *args],
        input=stdin,
        cwd=ROOT,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
    )


def revision_files(commit, files):
    assert re.fullmatch("[a-f0-9]{40}", commit)
    assert all(
        re.fullmatch(r"[\w./-]+", f) and ".." not in f and not f.startswith("/")
        for f in files
    )
    prefix = git("rev-parse", "--show-prefix").decode().strip()
    queries = "".join(commit + ":" + prefix + f + "\n" for f in files)
    raw = git("cat-file", "--batch", stdin=queries.encode())
    result = {}
    for name in files:
        row, raw = raw.split(b"\n", 1)
        oid, kind, size = row.decode().split()
        assert kind == "blob"
        content, raw = raw[: int(size)], raw[int(size) + 1 :]
        result[name] = (
            oid,
            hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest(),
        )
    assert not raw
    return result


def inputs(r):
    assert D == STAGE == r["stage"] and r["profile"] == "0.2.0"
    scope = load(H / "SCOPE.json")
    assert scope["baseline_commit"] == SOURCE and len(scope["inputs"]) == 18
    files = {
        (H / i["path"]).resolve().relative_to(ROOT).as_posix(): i["git_blob"]
        for i in scope["inputs"]
    }
    assert len(files) == 18
    for f, (oid, digest) in revision_files(SOURCE, files).items():
        assert oid == files[f] and digest == sha(ROOT / f), f
    hashes = r["artifacts_sha256_lf"]
    for f, digest in hashes.items():
        assert (ROOT / f).resolve().is_relative_to(ROOT) and sha(ROOT / f) == digest, f
    for p in [
        *H.glob("*.py"),
        *H.glob("*.md"),
        *H.glob("*.csv"),
        *H.glob("*.json"),
        R / (D + ".csv"),
        R / (D + ".md"),
        R / (D + "-plan.md"),
        R / (D + "-review.md"),
    ]:
        assert p.relative_to(ROOT).as_posix() in hashes
    assert (
        load(H / "sources.json")["upstream_commit"] == scope["target"]["source_commit"]
    )
    assert len(load(H / "sources.json")["files"]) == 19
    assert (
        not scope["limits"]["external_execution_approved"]
        and not scope["limits"]["long_run_approved"]
    )
    subprocess.run(
        [sys.executable, "-B", str(K / "verify.py")],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        check=True,
    )
    print("18 pinned inputs and previous CLOSE archive verified")


def sanitize(value):
    if isinstance(value, dict):
        for k, v in value.items():
            assert not (
                k.lower()
                in {
                    "access_token",
                    "refresh_token",
                    "id_token",
                    "password",
                    "client_secret",
                    "cookie",
                    "client_assertion",
                    "api_key",
                    "code_verifier",
                    "private_key",
                    "authorization_code",
                    "accesstoken",
                    "request_body",
                    "response_body",
                }
                and isinstance(v, str)
            ), k
            if k in {"code", "nonce", "state", "sub", "email"} and isinstance(v, str):
                assert v in {"EXECUTED", "BLOCKED", "MANDATORY FAIL"}, k
            sanitize(v)
    elif isinstance(value, list):
        for v in value:
            sanitize(v)
    elif isinstance(value, str):
        assert not re.search(
            r"(?i)BEGIN .*PRIVATE KEY|eyJ[\w-]{15,}\.[\w-]{10,}\.|(bearer|basic)\s+[a-z0-9._-]{20,}|[^ ]+@example\.test|[?&](code|state|token)=|[A-Za-z]:\\Users\\",
            value,
        )


def runs(r, series):
    data = {}
    profiles = {"K1": "A1-ON", "MAIN": "CR-OPS", "KEYS": "CR-KEYS", "CONFIRM": "CR-OPS"}
    prev = None
    selected = {}
    configs = {}
    expected = load(H / "SCOPE.json")["target"]["images"]
    images = dict(
        app=expected["A1"],
        up=expected["A1"],
        db=expected["db"],
        gateway=expected["proxy"],
    )
    assert [x["block"] for x in r["attempts"]] == [
        "K1",
        "MAIN",
        "KEYS",
        "MAIN",
        "CONFIRM",
    ]
    assert len(series["attempts"]) == len(r["attempts"])
    for a, record in zip(series["attempts"], r["attempts"], strict=True):
        rid = a["run_id"]
        assert record.items() >= a.items()
        assert re.fullmatch(r"iamv1(?:qr-a|cr-(?:main|keys))-[0-9a-f]{10}", rid)
        assert {p.name for p in path(rid).parent.iterdir()} == {
            "manifest.json",
            "cases.json",
        }
        mp = path(rid, "manifest.json")
        m = load(mp)
        c = load(path(rid))
        for p in [mp, path(rid)]:
            assert p.relative_to(ROOT).as_posix() in r["artifacts_sha256_lf"]
        for k in [
            "run_id",
            "code_commit",
            "state",
            "arm",
            "block",
            "start",
            "end",
            "elapsed_s",
            "cases_sha256",
            "cleanup",
            "remaining",
        ]:
            assert m[k] == record[k], (k, rid)
        tag = m["block"]
        assert m["run_id"] == rid and m["arm"] == profiles[tag] and m["stage"] == STAGE
        assert m["version"] == "26.8.3" and m["images"] == images
        assert (
            m["state"] == "EXECUTED"
            and m["cleanup"].startswith("owned")
            and m["remaining"] == dict(container=0, network=0, volume=0)
        )
        assert (
            m["bounded_logs"]
            and m["internal_backend"]
            and m["front"] == "127.0.0.1:19443"
        )
        assert m["cases_sha256"] == sha(path(rid))
        assert 0 < m["elapsed_s"] <= 1200 and (
            prev is None or datetime.fromisoformat(m["start"]) >= prev
        )
        prev = datetime.fromisoformat(m["end"])
        assert (
            m["owned"]["volume"] == [rid + "_data"]
            and len(m["owned"]["container"]) == 4
        )
        assert record["host_peak_commit_bytes"] == m["host_job"]["peak_commit_bytes"]
        review.budget(m, c)
        sanitize(m)
        sanitize(c)
        frozen = m["freeze"]
        assert {
            "reports/" + D + "-plan.md",
            H.name + "/run.py",
            H.name + "/SERIES.md",
            H.name + "/SCOPE.json",
        } <= set(frozen)
        for f, (oid, digest) in revision_files(m["code_commit"], frozen).items():
            assert frozen[f] == digest, (rid, f)
            if f == "reports/" + D + "-plan.md":
                assert oid == "f482ce0c796be0e7730224ee3a56e420b7e0cb00"
            if a["use"] == "primary" or not f.startswith(H.name + "/"):
                assert sha(ROOT / f) == digest, f
        gaps = [i for i in c if i.startswith("gap_")]
        if a["use"] == "incomplete":
            assert gaps == ["gap_log_review"] and tag == "MAIN" and tag not in data
            assert "assurance.py:560" in c[gaps[0]]["frames"]
            assert c["matrix_summary"]["matched"] == 80
            continue
        assert not gaps and tag not in data
        assert (a["use"] == "primary") == (tag in {"MAIN", "CONFIRM"})
        if a["use"] == "primary":
            selected[tag] = rid
            review.settings(c["settings"])
            configs[tag] = m["supplement"]
        data[tag] = c
    assert configs["CONFIRM"] == configs["MAIN"]
    assert configs["MAIN"]["existing_operator_unchanged"]
    assert configs["MAIN"]["business_clients_unchanged"]
    assert configs["MAIN"]["feature_args"] == ["--features=resource-indicators"]
    short = load(path("iamv1kc-short-f22ebcb27f"))["settings"]
    for key in (
        "realm",
        "clients",
        "metadata",
        "offline_assigned",
        "distinct_fixture_subjects",
    ):
        assert short[key] == data["MAIN"]["settings"][key], key
    assert data["KEYS"]["settings"]["metadata"]["registration_endpoint"]
    assert "none" not in data["KEYS"]["settings"]["metadata"]["methods"]
    assert "none" in data["MAIN"]["settings"]["metadata"]["methods"]
    assert selected == r["selected"] == series["selected"] and set(data) == set(
        profiles
    )
    for name in [
        "realm",
        "clients",
        "metadata",
        "offline_assigned",
        "distinct_fixture_subjects",
    ]:
        assert all(
            data[x]["settings"][name] == data["MAIN"]["settings"][name]
            for x in ["K1", "CONFIRM"]
        )
    print(
        "All attempts, commits, host and Docker envelopes, cleanups and selection verified"
    )
    return data


def auth(c):
    assert c["main_end"]["gaps"] == [] and c["summary"]["gaps"] == []
    expect(
        c["server_info"]["flags"],
        "AS",
        PERSISTENT_USER_SESSIONS=True,
        RESOURCE_INDICATORS=True,
        CIMD=False,
        CLUSTERLESS=False,
    )
    expect(
        c["server_info"]["session_info"],
        "cache",
        **{
            "userSessions.infinispan.useCaches": "true",
            "userSessions.infinispan.sessionExpirationPeriod": "180",
        },
    )
    review.account_recovery(c)
    review.target_timing(c)
    for client in ["chat", "codex"]:
        for moment in ["initial", "rotated"]:
            rt = c["rt_" + client][moment]
            assert rt["resource_bound"] and not rt["resource_in_original_aud"]
    expect(c["exchange_count"], "unique", unique=7, code_ttl_s=60)
    for k in [
        "valid",
        "invalid_secret",
        "no_auth",
        "different_client",
        "omitted_redirect",
        "changed_redirect",
        "valid_again",
    ]:
        row = c["exchange_" + k]
        ok = k.startswith("valid")
        error = (
            "200"
            if ok
            else "401/unauthorized_client"
            if k in ["invalid_secret", "no_auth"]
            else "400/invalid_grant"
        )
        expect(
            row,
            k,
            oauth=error,
            http=int(error.split("/")[0]),
            at=ok,
            rt=ok,
            idt=ok,
            distinct=True,
            one_use=True,
            s256=True,
            issuer_state=True,
            method="none" if k == "no_auth" else "client_secret_post",
            exact_redirect=k not in ("omitted_redirect", "changed_redirect"),
            original_target=True,
        )
        assert 0 < row["request_to_response_ms"] < 60000
        if ok:
            assert row["verified_owner"]
        expect(
            row["wire_tokens"][0],
            k,
            http=row["http"],
            at=ok,
            rt=ok,
            id_token_present=ok,
        )
    reg = c["registration"]
    expect(
        reg,
        "DCR",
        both_overrides=True,
        published_matches=True,
        registration_advertised=True,
        cimd_published=False,
        anonymous_http=403,
        trusted_host_rejection=True,
        trusted_host_count=0,
        request_host_required=True,
        redirect_host_required=True,
        inventory_same=True,
        new_clients=0,
        before_count=21,
        after_count=21,
    )
    assert "trusted-hosts" in reg["policies"]["anonymous"]
    for tag in ("user", "service", "redirect", "resource", "scope"):
        row = c["dcr_" + tag]
        assert (
            400 <= row["http"] < 500
            and row["inventory_same"]
            and not row["new_clients"]
        )
    expect(
        c["unlisted"],
        "allowlist",
        http=401,
        read_delta=0,
        no_result=True,
        policy_rejected=True,
        genuine_as_at=True,
        target_a=True,
        has_read=True,
        caller_bound=True,
        subject_matches=True,
    )
    expect(c["one_time"], "code", issued=1, after_success="400/invalid_grant")
    assert c["one_time"]["overlap_ms"] > 0
    expect(c["log_review"], "sampled", containers=4, matching_samples=0)
    assert c["log_review"]["sample_count"] >= 17
    expect(
        c["objects"],
        "rights",
        own=200,
        same_tenant_other=403,
        cross_tenant=403,
        other_owner=200,
        admin_no_extra_scope=403,
        admin_foreign=403,
        withdraw_immediate=403,
        withdraw_persistent=403,
        withdraw_after_refresh=403,
        other_connection=200,
    )
    expect(
        c["rights_effects"],
        "rights",
        denials=8,
        objects_unchanged=True,
        no_leaks=True,
        denied_reads=0,
    )
    expect(
        c["reduced"],
        "scope",
        without_read=True,
        response=403,
        no_result=True,
        read_delta=0,
    )
    for tag in ("readonly", "readonly_renewed", "readonly_reconnected"):
        expect(
            c[tag],
            tag,
            only_read=True,
            unavailable=[403] * 4,
            reads_during_denials=0,
            objects_unchanged=True,
        )
    expect(c["sdk_transport"], "pre", sdk="2.3.0", passed=True, own_read=True)
    assert c["sdk_authorization"]["wire"][-1] == ["mcp", 403]
    expect(
        c["identity"],
        "identity",
        silent_merge=False,
        same_after_email=True,
        collision_challenge=True,
    )
    expect(
        c["link"],
        "link",
        unlink_http=204,
        last_preserved=True,
        confirmed_by_second_login=True,
        cancel_preserved=True,
    )
    expect(
        c["foreign"],
        "foreign",
        foreign_at=401,
        foreign_id=401,
        own_id=401,
        B_to_A=401,
        A_to_B=401,
        read_delta=0,
    )
    expect(c["cache_model"], "model", warm_outage=200, expired_outage=401, restored=200)
    print("R1, session recovery, rights and read-only controls checked")


def keys(c):
    expect(c["first_key"], "first", published=True, ttl_s=30, baseline_kept=True)
    expect(c["overlap"], "rollover", changed=True, both=True, binding=True, at_s=300)
    assert c["first_key"]["kid_hash"] != c["overlap"]["kid_hash"]
    expect(c["retired"], "retire", old_removed=True, new_kept=True, baseline_kept=True)
    expect(c["keys_end"], "end", inventory_restored=True, created_left=0)
    for k in "initial unseen_warm old_warm refetched old_overlap retired_warm retired_reload successor unavailable_warm unavailable_cold available_again".split():
        o = c[k]
        deny = k in ["unseen_warm", "retired_reload", "unavailable_cold"]
        refresh = k in [
            "refetched",
            "retired_reload",
            "unavailable_cold",
            "available_again",
        ]
        expect(
            o,
            k,
            http=401 if deny else 200,
            read_delta=int(not deny),
            no_data=deny,
            own_result=not deny,
            model_outage=k.startswith("unavailable_"),
            fetch_attempts=int(refresh),
        )
        assert o["remaining_ms"] > 5000 and (o["cache_left_ms"] < 0) == refresh
    print("Isolated key rotation and modeled outage checked")


def operators(c, r):
    expect(
        c["matrix_summary"],
        "matrix",
        observations=80,
        matched=80,
        positive_write_events=15,
        audit_matches=15,
        cleared=True,
    )
    expect(
        c["access_summary"],
        "log",
        total=80,
        matching_rows=80,
        tagged=80,
        as_actor_in_access_log=False,
    )
    roles = c["matrix_roles"]["effective"]
    assert (
        c["matrix_roles"]["distinct"] == 6
        and c["matrix_roles"]["baseline_admin_unchanged"]
    )
    for p in roles.values():
        expect(
            p,
            "actor",
            signed=True,
            admin_audience=True,
            api_scope=True,
            expected_client=True,
            assigned_subset=True,
        )
        assert "realm-admin" not in p["roles"]
    for who, rs in {
        "users": ["manage-users"],
        "config": ["manage-clients"],
        "realm": ["manage-realm"],
        "empty": [],
        "ordinary": [],
    }.items():
        assert roles[who]["roles"] == rs
    rows = csvrows(H / "I07.csv")
    ids = {v["observation_id"]: v for v in rows}
    assert len(ids) == len(rows) == 80
    assert set(ids) == {k for k in c if k.startswith("i07_")}
    for kind, owner in dict(
        users="users",
        clients="config",
        redirect_uris="config",
        client_scopes="config",
        roles="realm",
    ).items():
        for op in ["create", "read", "update", "delete"]:
            for subject in [
                owner,
                "config" if owner == "users" else "users",
                "ordinary",
                "empty",
            ]:
                tag = "_".join(["i07", kind, op, subject])
                p = ids[tag]
                obs = c[tag]
                good = subject == owner
                write = good and op != "read"
                expect(
                    p,
                    tag,
                    arm="CR-OPS",
                    run_id=r["selected"]["MAIN"],
                    result="ALLOW" if good else "DENY",
                )
                for key, v in obs.items():
                    if key not in {
                        "host_job",
                        "host_free_bytes",
                        "offset_ms",
                        "utc",
                        "vhdx_delta_bytes",
                    }:
                        assert p[key] == ("" if v is None else str(v)), (tag, key)
                expect(
                    obs,
                    tag,
                    object_kind=kind,
                    operator=owner,
                    actor=subject,
                    action=op,
                    previous_verified=True,
                    request_fixture_validated=True,
                    decision_observed=True,
                    authorization_denial=not good,
                    state_verified=True,
                    as_access_match=True,
                    subject_join=True,
                    distinct_request_tag=True,
                    as_event_match=write,
                    as_events_new=int(write),
                    same_state=not write,
                )
                assert obs["http"] == (
                    {"GET": 200, "POST": 201, "PUT": 204, "DELETE": 204}[obs["method"]]
                    if good
                    else 403
                )
                if not good:
                    assert obs["no_object_in_denial"]
                if kind == "redirect_uris":
                    assert obs["other_uris_preserved"]
    print("I07 checked for 80 unique object, operation and actor combinations")


def tables(r, d):
    spec = load(ROOT / "iam-v1/CASES.json")
    legacy = load(ROOT / "iam-00/CASES.json")
    src = {v["id"]: v for v in spec["cases"]}
    rev = {row["legacy_id"]: row for row in spec["legacy_mapping"]}
    assert set(rev) == {row["id"] for row in legacy["cases"]}
    assert set(src) == {f"V{i:02d}" for i in range(1, 21)}
    vv = csvrows(R / (D + ".csv"))
    ll = csvrows(H / "legacy-coverage.csv")
    assert len(vv) == 20 and len(ll) == len(rev) == 63
    assert vv == r["cases"]
    by_v = {row["case"]: row for row in vv}
    by_l = {row["legacy_id"]: row for row in ll}
    assert set(by_v) == set(src) and set(by_l) == set(rev)
    union = {(v, i) for v, val in src.items() for i in val["legacy_cases"]} | {
        (v, i) for i, val in rev.items() for v in val["v1_cases"]
    }
    assert ("V07", "M04a") in union
    assert union == {(v, i) for v, row in by_v.items() for i in row["legacy"].split()}
    assert union == {(v, i) for i, row in by_l.items() for v in row["v1"].split()}
    assert len(by_v["V03"]["legacy"].split()) == 21
    assert all(
        "| " + code + " |" in read(H / "V03.md")
        for code in by_v["V03"]["legacy"].split()
    )
    for rows, key, prior in [
        (vv, "case", R / (BASE + ".csv")),
        (ll, "legacy_id", K / "legacy-coverage.csv"),
    ]:
        old = {row[key]: row for row in csvrows(prior)}
        for row in rows:
            i = row[key]
            assert (
                row["previous_status"] == old[i]["assessment"]
                and row["previous_execution"] == old[i]["execution"]
            )
            assert (
                row["applicability"] == old[i]["applicability"]
                and row["oracle"] == old[i]["oracle"]
            )
            if key == "case":
                assert (
                    set(row["gates"].split()) == set(src[i]["gates"])
                    and row["stage"] == src[i]["stage"]
                )
            else:
                assert row["disposition"] == rev[i]["disposition"]
            assert row["arm"] == r["arm"] == "CR-OPS" and row["version"] == "26.8.3"
            assert row["config"] == H.name + "/MAIN.md" and all(
                row[k] for k in ["reason", "limitations", "basis"]
            )
            used = set()
            for ref in row["evidence_ids"].split():
                tag, oid = ref.split(":")
                assert (
                    tag in r["selected"]
                    and oid in d[tag]
                    and not oid.startswith("gap_")
                ), (i, ref)
                used.add(r["selected"][tag])
            assert used == set(row["run_id"].split())
            if row["execution"] == "NOT RUN":
                assert row["applicability"] in {"DEFERRED", "EXTERNAL"}
                assert row["assessment"] == (
                    "BLOCKED" if i in ("V01", "V20") or i.startswith("E") else "NOT RUN"
                )
            else:
                assert (
                    used
                    and row["execution"] == "EXECUTED"
                    and row["applicability"] not in {"EXTERNAL", "DEFERRED"}
                )
                status = "PASS"
                if i == "O15a":
                    status = "COMPATIBILITY GAP"
                if i in ("V09", "V10"):
                    status = r["timing"][i]["assessment"]
                if i in ("I07", "V16", "V17"):
                    status = r["audit"]["assessment"]
                assert row["assessment"] == status, (i, row["assessment"])
    assert "MAIN:exchange_invalid_secret" in by_l["O05"]["evidence_ids"]
    for row in (by_l["I07"], by_v["V16"], by_v["V17"]):
        assert (
            len([x for x in row["evidence_ids"].split() if x.startswith("MAIN:i07_")])
            == 80
        )
    for code in ("V09", "V10"):
        t = r["timing"][code]
        assert (
            t["assessment"] == "BLOCKED"
            and not t["accepted"]
            and not t["elapsed_observation"]
        )
        assert (
            t["next"]
            and t["reason"]
            and t["review"] == "iam-v1-keycloak-close-r/INDEPENDENT.md"
        )
        assert code in read(H / "TIME.md") and code in read(H / "INDEPENDENT.md")
    assert (H / "LONG-plan.md").exists() and r["timing"]["V09"]["reason"] != r[
        "timing"
    ]["V10"]["reason"]
    assert r["counts"]["local"] == dict(
        Counter(row["assessment"] for row in vv if row["stage"] != "EXTERNAL")
    )
    assert r["counts"]["legacy"] == dict(Counter(row["assessment"] for row in ll))
    assert r["counts"]["external_not_run"] == 2 and r["open_local"] == [
        row["case"]
        for row in vv
        if row["stage"] != "EXTERNAL" and row["assessment"] != "PASS"
    ]
    expected = {"G0": "PASS", "IAM-03": "BLOCKED", "G4": "NOT RUN"}
    for g in ["G1", "G2-IAM", "G2-MCP", "G3"]:
        scores = [v["assessment"] for v in vv if g in v["gates"].split()]
        assert scores
        expected[g] = (
            "FAIL"
            if "FAIL" in scores
            else "PASS"
            if all(x == "PASS" for x in scores)
            else "BLOCKED"
        )
    assert r["audit"]["assessment"] == "PASS"
    for code in ("V09", "V10"):
        assert "### " + code + " · BLOCKED" in read(H / "INDEPENDENT.md")
    for doc in [*H.glob("*.md"), R / (D + ".md"), R / (D + "-review.md")]:
        for target in re.findall(r"\]\(<?([^)>\n]+)>?\)", read(doc)):
            local = target.split("#")[0]
            if local and not local.startswith(("http://", "https://", "mailto:")):
                assert (doc.parent / local).exists(), (doc.name, local)
    assert expected == r["gates"] and r["assessment"] == "BLOCKED"
    assert (
        r["external_execution"] == "NOT RUN"
        and not r["production_approved"]
        and not r["historical_decisions_changed"]
    )
    print(
        "20 V, 63 legacy, both directions,", len(union), "links,", r["counts"], expected
    )


def main():
    if not __debug__:
        raise RuntimeError("Use Python without -O")
    r = load(R / (D + ".json"))
    series = load(H / "series.json")
    inputs(r)
    d = runs(r, series)
    for item in series["attempts"]:
        if item["use"] == "independent":
            review.archive(item["run_id"], "K1")
        elif item["use"] == "incomplete":
            review.target_timing(load(path(item["run_id"])), selected=False)
    assert r["timing"] == series["timing"] and r["audit"] == series["audit"]
    keys(d["KEYS"])
    auth(d["MAIN"])
    operators(d["MAIN"], r)
    review.diagnostic(review.archive(review.K5, "K5"))
    review.projection()
    past = [review.archive(review.QR, "QR"), review.archive(review.K1, "K1")]
    for name in ("K1", "CONFIRM"):
        review.k1_results(d[name], replay=True)
        for prior, c in zip(("QR", "old K1"), past, strict=True):
            review.compare(c, d[name], prior + "/" + name)
    tables(r, d)
    print(
        "CLOSE-R offline verification passed. No authorization for LONG, G3 or deployment."
    )


if __name__ == "__main__":
    main()
