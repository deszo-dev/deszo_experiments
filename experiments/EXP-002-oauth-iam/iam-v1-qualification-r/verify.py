"""Offline integrity and evidence checks for the archived author runs. No network or Docker."""

import csv
import hashlib
import json
import re
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path

Q = Path(__file__).resolve().parent
ROOT = Q.parent
STAGE = "IAM-V1-QUALIFICATION-R"
R = ROOT / "reports"
A, B, C = ARMS = ("A1-ON", "A9-MINT", "A6-SINGLE")
STATES = ("PASS", "FAIL", "BLOCKED", "NOT RUN", "N/A")


def read(p):
    return json.loads(p.read_bytes())


def csvread(p):
    with p.open(encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def sha(content):
    return hashlib.sha256(content.replace(b"\r\n", b"\n")).hexdigest()


def digest(p):
    return sha(p.read_bytes())


def check_inputs(report):
    source = read(Q / "sources.json")
    assert source["integrity"]["exit_code"] == 0
    assert source["baseline"] == report["baseline"]
    assert source["plan_commit"] == report["plan_commit"]
    assert digest(Q / "SCOPE.json") == report["scope_sha256"]
    for name, item in source["inputs"].items():
        assert digest(ROOT / name) == item["sha256"], name
        assert (
            git("rev-parse", item["commit"] + ":./" + name).decode().strip()
            == item["git_blob"]
        ), name
    for k in ("A1", "A6", "A9"):
        assert not source["security"][k]["additional_published_ids"]
    assert all(v["status"] == 200 for v in source["public_documents"].values())
    for v in source["selected_upstream"].values():
        assert re.fullmatch("[a-f0-9]{64}", v["sha256"]) and v["commit"] in v["url"]
    assert not read(Q / "arms/A6-SINGLE.json")["runtime_frozen"]
    print(
        "Inputs",
        len(source["inputs"]),
        "pinned upstream records",
        len(source["selected_upstream"]),
        "document records",
        len(source["public_documents"]),
    )


def sanitized(obj):
    if isinstance(obj, list):
        for x in obj:
            sanitized(x)
    elif isinstance(obj, dict):
        keys = {
            "access_token",
            "id_token",
            "refresh_token",
            "client_secret",
            "client_assertion",
            "password",
            "cookie",
            "api_key",
            "code_verifier",
            "private_key",
        }
        assert keys.isdisjoint(
            k.lower()
            for k, v in obj.items()
            if not (k == "password" and isinstance(v, bool))
        )
        for k, v in obj.items():
            if k in ("code", "state", "nonce", "sub", "email") and isinstance(v, str):
                assert v in ("EXECUTED", "BLOCKED", "MANDATORY FAIL")
            sanitized(v)
    elif isinstance(obj, str):
        assert not re.search(
            r"(?i)BEGIN .*PRIVATE KEY|eyJ[\w-]{15,}\.[\w-]{10,}\.|(bearer|basic)\s+[a-z0-9._-]{20,}|[^ ]+@example\.test|[?&](code|state|nonce|token)=|[A-Za-z]:\\Users\\",
            obj,
        )


def checks_a(c):
    assert c["settings"]["realm_match"] and not c["settings"]["offline_assigned"]
    assert c["double_submit"]["overlap_ms"] > 0
    assert sorted(c["double_submit"]["as_results"]) == ["200", "400/invalid_grant"]
    assert c["double_submit"]["fresh_count"] == 1
    assert c["lost_response"]["undelivered_successor_rejected_after_retry"]
    assert (
        c["lost_response"]["fresh_subject_same"]
        and c["lost_response"]["recovery_read"] == 200
    )
    for key in [
        "double_family",
        "lost_retry",
        "lost_family",
        "web_previous",
        "web_family",
    ]:
        assert c[key]["denied"] and not c[key]["access_issued"]
    assert c["web_rotate"]["replaced"]
    for key in ("outside", "unknown"):
        assert c[key + "_authorize"]["code"]
        for point in ("same_target", "code", "renew"):
            o = c[key + "_" + point]
            assert (
                o["as_result"] == "400/invalid_target"
                and o["requested_target_sent"]
                and not o["issued"]
            )
        assert c[key + "_renew"]["fresh_unspent_grant"]
    assert c["independent_B_renew"]["own_read"] == 200
    d = c["scope_subset"]
    assert all(
        d[k]
        for k in (
            "signed",
            "requested_openid_only",
            "target_A",
            "sent_A",
            "before_read",
            "subject_same",
            "client_same",
        )
    )
    assert not d["read_retained"] and not d["response_has_read"]
    assert (
        c["scope_superset"]["as_result"] == "400/invalid_scope"
        and not c["scope_superset"]["issued"]
    )
    assert all(
        c["isolation"][k] == 401
        for k in ("A_to_B", "B_to_A", "ID_to_A", "no_verification_key")
    )
    for alias in ("chat", "codex"):
        login = c["login_" + alias]
        assert all(
            login[k]
            for k in (
                "s256",
                "issuer",
                "state",
                "consent",
                "exact_redirect",
                "canonical_both",
                "id_nonce",
            )
        )
        for k in ("previous_", "family_", "disabled_"):
            assert c[k + alias]["denied"]
        for k in (
            "rotate_",
            "other_client_after_",
            "other_user_after_",
            "reconnected_renew_",
        ):
            r = c[k + alias]
            assert (
                r["http"] == "200"
                and r["own_read"] == 200
                and r["at_s"] == 300
                and all(
                    r[x]
                    for x in (
                        "target_exact",
                        "read_only_scopes",
                        "same_subject",
                        "same_client",
                        "replaced",
                        "sent_original_resource",
                    )
                )
            )
        ev = c["disconnect_" + alias]
        assert ev["complete_inventory"] and ev["before"] == dict(
            offline=0, online=2, consent=True
        )
        assert (
            ev["after"] == dict(offline=0, online=0, consent=False)
            and ev["response"] == 204
            and ev["confirmed"]
        )
        assert not ev["stale_transition"] and not ev["unconfirmed_transition"]
        assert (
            ev["before_reads"] == [200, 200]
            and ev["app_status"] == ev["new_read"] == 200
        )
        assert all(
            ev[k] == [403, 403]
            for k in (
                "pending_reads",
                "pending_reopened",
                "post_ack_reads",
                "original_at_still_denied",
            )
        )
        for j in range(2):
            for when in ("at_ack", "after_reconnect"):
                assert c[f"{alias}_old_{j}_{when}"]["denied"]
        assert c["restart_" + alias]["reconnected_read"] == 200 and c[
            "restart_" + alias
        ]["old_reads"] == [403, 403]
        assert c[alias + "_after_logout"]["own_read"] == 200
    assert (
        c["ordinary_logout"]["before"] == 200 and c["ordinary_logout"]["after"] == 403
    )
    assert (
        c["block"]["immediate"] == [403, 403]
        and c["unaffected_owner"]["own_read"] == 200
    )
    w = c["at_window"]
    assert (
        w["ttl_s"] == 300
        and w["before_read"] == 200
        and w["after_read"] == 401
        and w["skew_s"] == 0
    )
    assert (
        w["before_remaining_ms"] > 0
        and w["after_offset_ms"] >= 0
        and w["min_past_exp_ms"] >= 0
    )
    assert w["retired_at_end"] == [401] * 4 and w["disabled_at_end"] == [401] * 2
    assert (
        c["active_after_at_exp"]["own_read"] == 200
        and not c["timing"]["boundary_observed"]
    )


def checks_b(c):
    assert c["bootstrap"]["issuers_exact"] and c["bootstrap"]["s256"]
    assert all(c["restart_result"][k] for k in ("issuer", "metadata", "same_jwks"))
    for key in ("first_mint", "agent_change"):
        assert all(
            c[key][k]
            for k in ("consent_read_only", "state", "issuer", "exact_return", "s256")
        )
    for name in ("chat", "codex"):
        assert all(
            c["register_" + name][k] for k in ("exact", "public", "grants", "scope")
        )
        d = c["static_" + name]
        assert d["at_s"] == 300 and all(
            d[k]
            for k in (
                "signed",
                "target_A",
                "read_only",
                "subject_same",
                "replaced",
                "static_match",
            )
        )
        assert c[name + "_after_logout"]["exchange"] == "200"
    assert (
        c["same_email"]["federation_http"] == [409]
        and c["same_email"]["collision_message"]
    )
    assert (
        not c["mapping"]["external_binding_proven"]
        and not c["mapping"]["admin_sub_visible"]
    )
    assert all(
        c["mapping"][k]
        for k in (
            "app_distinct_same_email",
            "app_stable",
            "mint_stable",
            "mint_distinct",
            "app_email_changed",
            "mint_email_changed",
        )
    )
    assert c["read"]["own"] == [200] * 3 and c["read"]["upstream_at_and_id"] == [
        401,
        401,
    ]
    assert c["ordinary_logout"]["local_session"] == 403 and c["unaffected"][
        "reads"
    ] == [200, 200]
    assert c["group"]["active_families"] == 2 and c["group"]["full_page"]
    event = c["disconnect"]
    assert (
        event["http"] == 204
        and not event["transitioned"]
        and event["pending"] == event["reopen"] == event["deny_after"] == 403
    )
    assert (
        event["revoked_issuances"] == 4
        and event["revoked_families"] == 2
        and event["same_families"]
    )
    gap = c["confirmation_interrupted"]
    assert (
        gap["lookup"] >= 500
        and gap["peer_read"] == 200
        and gap["pending_after_reopen"] == [403, 403]
        and not gap["transitioned"]
    )
    assert (
        c["confirmation"]["matched_all"]
        and c["confirmation"]["transitioned"]
        and c["confirmation"]["still_denied"] == 403
    )
    for k in ("after_revoke_1", "after_revoke_2", "after_block"):
        assert not c[k]["issued"] and c[k]["exchange"] == "400/invalid_grant"
    assert (
        c["block_both"]["upstream_disabled"]
        and c["block_both"]["as_disabled"]
        and c["block_both"]["local_read"] == 403
    )
    assert c["unaffected_after_block"]["exchange"] == "200"


def published_revisions():
    # The publication excludes unrelated experiments. Each archived EXP-002
    # tree must match its exact counterpart, including the superseded runners.
    mapping = read(Q / "published-commits.json")
    revisions = {}
    for original, record in mapping.items():
        published = record["published"]
        tree = record["experiment_tree"]
        assert all(re.fullmatch("[0-9a-f]{40}", v) for v in (original, published, tree))
        assert git("rev-parse", published + ":./").decode().strip() == tree
        if (
            subprocess.run(
                ["git", "cat-file", "-e", original], cwd=ROOT, stderr=subprocess.DEVNULL
            ).returncode
            == 0
        ):
            assert git("rev-parse", original + ":./").decode().strip() == tree
        revisions[original] = published
    return revisions


def runs(report):
    revisions = published_revisions()
    selected = {}
    latest = None
    images = read(Q / "images.json")["images"]
    records = report["attempts"]
    assert len({a["run_id"] for a in records}) == len(records)
    for summary in records:
        p = ROOT / "runs" / summary["run_id"]
        assert {f.name for f in p.iterdir()} == {"cases.json", "manifest.json"}
        assert digest(p / "manifest.json") == summary["manifest_sha256"]
        m = read(p / "manifest.json")
        assert m["run_id"] == p.name and m["stage"] == STAGE and m["arm"] in (A, B)
        assert m["cases_sha256"] == digest(p / "cases.json") == summary["cases_sha256"]
        for field in (
            "code_commit",
            "state",
            "arm",
            "start",
            "end",
            "elapsed_s",
            "remaining",
            "cleanup",
            "ready_s",
        ):
            assert m[field] == summary[field]
        revision = revisions[m["code_commit"]]
        for name in summary["method_files"]:
            assert sha(
                git("show", revision + ":./iam-v1-qualification-r/" + name)
            ) == digest(Q / name)
        for name, value in m["freeze"].items():
            assert (
                sha(git("show", revision + ":./iam-v1-qualification-r/" + name))
                == value
            )
            if summary["selected"]:
                assert digest(Q / name) == value
        assert (
            m["state"] == "EXECUTED"
            and m["cleanup"].startswith("owned")
            and not any(m["remaining"].values())
        )
        assert (
            m["internal_backend"]
            and m["bounded_logs"]
            and m["front"] == "127.0.0.1:19443"
        )
        arm = m["arm"]
        prof = read(Q / "arms" / (arm + ".json"))
        assert m["actual_caps"] == prof["isolation"]["container_caps"]
        assert m["images"] == {k: images[v]["image"] for k, v in prof["images"].items()}
        assert m["elapsed_s"] < 1200 and m["host"]["host_free"] >= 24 * 1024**3
        assert latest is None or datetime.fromisoformat(m["start"]) >= latest
        latest = datetime.fromisoformat(m["end"])
        c = read(p / "cases.json")
        sanitized(c)
        sanitized(m)
        events = [v for k, v in c.items() if k != "ui"]
        offsets = [v["offset_ms"] for v in events]
        assert sorted(offsets) == offsets and max(offsets) < 1000 * m["elapsed_s"]
        assert all(
            datetime.fromisoformat(v["utc"]).utcoffset().total_seconds() == 0
            for v in events
        )
        if summary["selected"]:
            assert arm not in selected and p.name == report["arms"][arm]["selected"]
            selected[arm] = c
            assert c["gate"]["decision"] == "BLOCKED"
        else:
            assert summary["rationale"]
    assert set(selected) == {A, B} and not report["arms"][C]["selected"]
    checks_a(selected[A])
    checks_b(selected[B])
    print("Author runs", len(records), "selected", len(selected), "cleanup checked")
    supplement = read(Q / "sources-b1.json")
    assert supplement["commit"] == report["arms"][B]["release"]["A9"]["commit"]
    assert all(
        supplement["commit"] in item["url"] for item in supplement["files"].values()
    )
    assert round(sum(a["elapsed_s"] for a in records), 3) == report["total_elapsed_s"]
    assert all(
        o["run"] in {r["run_id"] for r in records}
        for o in read(Q / "host-samples.json")["samples"]
    )
    return selected


def matrices(report, data):
    cases = read(ROOT / "iam-v1/CASES.json")
    v_index = {r["id"]: set(r["legacy_cases"]) for r in cases["cases"]}
    l_index = {r["legacy_id"]: set(r["v1_cases"]) for r in cases["legacy_mapping"]}
    for k, ls in v_index.items():
        for j in ls:
            l_index[j].add(k)
    for k, vs in l_index.items():
        for j in vs:
            v_index[j].add(k)
    assert "M04a" in v_index["V07"] and len(v_index) == 20 and len(l_index) == 63
    for kind, path, key in [
        ("V", R / (STAGE + ".csv"), "case"),
        ("legacy", Q / "legacy-coverage.csv", "legacy_id"),
        ("targeted", Q / "targeted.csv", "case"),
    ]:
        rows = csvread(path)
        meta = report["matrices"][path.relative_to(ROOT).as_posix()]
        assert digest(path) == meta["sha256"] and len(rows) == meta["rows"]
        assert {r["arm"] for r in rows} == set(ARMS)
        for arm in ARMS:
            sel = [r for r in rows if r["arm"] == arm]
            assert (
                len({r[key] for r in sel})
                == len(sel)
                == {"V": 20, "legacy": 63, "targeted": 6}[kind]
            )
            counts = Counter(r["assessment"] for r in sel)
            a = report["arms"][arm]
            assert not counts.keys() - set(STATES)
            assert {st: counts[st] for st in STATES} == a[kind]
            assert a["gates"]["G3"] == "BLOCKED" and a["gates"]["G4"] == "NOT RUN"
            if kind == "V":
                assert [r[key] for r in sel if r["assessment"] == "PASS"] == a[
                    "pass_ids"
                ]
            for r in sel:
                k = r[key]
                assert r["reason"] and (ROOT / r["evidence"]).is_file()
                if kind == "V":
                    assert set(r["legacy"].split()) == v_index[k]
                    if k in ("V01", "V20"):
                        assert (
                            r["assessment"] == "BLOCKED" and r["execution"] == "NOT RUN"
                        )
                elif kind == "legacy":
                    assert set(r["v1"].split()) == l_index[k]
                if arm == C:
                    assert r["execution"] == "NOT RUN" and not r["run_id"]
                if r["execution"] != "NOT RUN":
                    assert (
                        r["run_id"] == a["selected"]
                        and r["evidence"] == "runs/" + a["selected"] + "/cases.json"
                    )
                    assert r["evidence_ids"] and set(r["evidence_ids"].split()) <= set(
                        data[arm]
                    )
                else:
                    assert not r["run_id"] and not r["evidence_ids"]
        print(kind, len(rows))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    report = read(R / (STAGE + ".json"))
    assert (
        not report["production"]
        and report["independent_review"] == "PENDING"
        and not report["independent_repeats"]
    )
    check_inputs(report)
    matrices(report, runs(report))
    print("Offline consistency only. No independent repeat or production approval.")
