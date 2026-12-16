"""Check the archived D0 observations and coverage without a running IAM or network."""

import io
import csv
from collections import Counter
from datetime import datetime
import importlib.util
from pathlib import Path

from time_model import model

K = Path(__file__).resolve().parent
ROOT = K.parent
Q = ROOT / "iam-v1-qualification-r"
R = ROOT / "reports"
STAGE = "IAM-V1-KEYCLOAK-CLOSE"
spec = importlib.util.spec_from_file_location("baseline_verify", Q / "verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
read, csvread, digest = base.read, base.csvread, base.digest


def evidence(report):
    scope = read(K / "SCOPE.json")
    assert scope["base"] == report["base"] and scope["stage"] == STAGE
    for k, v in scope["input_sha256_lf"].items():
        assert digest(ROOT / k) == v, k
    for k, v in report["artifacts_sha256_lf"].items():
        assert digest(ROOT / k) == v, k
    sources = read(K / "sources.json")
    assert len(sources["sources"]) == 12
    assert all(
        sources["commit"] in url for d in sources["sources"] for url in d["urls"]
    )
    assert model() == read(K / "time-model.json")
    original = read(Q / "arms/A1-ON.json")
    images = read(Q / "images.json")["images"]
    recorded = {}
    latest = None
    names = set()
    for row in report["attempts"]:
        name = row["run_id"]
        assert name not in names
        names.add(name)
        p = ROOT / "runs" / name
        assert {s.name for s in p.iterdir()} == {"manifest.json", "cases.json"}
        assert digest(p / "manifest.json") == row["manifest_sha256"]
        m = read(p / "manifest.json")
        c = read(p / "cases.json")
        base.sanitized(m)
        base.sanitized(c)
        assert m["cases_sha256"] == digest(p / "cases.json") == row["cases_sha256"]
        assert all(
            row[k] == m[k]
            for k in (
                "run_id",
                "start",
                "end",
                "code_commit",
                "state",
                "elapsed_s",
                "cleanup",
                "remaining",
                "arm",
            )
        )
        assert latest is None or latest <= datetime.fromisoformat(m["start"])
        latest = datetime.fromisoformat(m["end"])
        root = "iam-v1-qualification-r/" if m["stage"] != STAGE else ""
        for f, value in m["freeze"].items():
            assert (
                base.sha(base.git("show", m["code_commit"] + ":./" + root + f)) == value
            ), f
        assert m["cleanup"].startswith("owned") and m["remaining"] == dict(
            container=0, network=0, volume=0
        )
        assert m["images"] == {
            k: images[v]["image"] for k, v in original["images"].items()
        }
        assert m["actual_caps"] == original["isolation"]["container_caps"]
        assert (
            m["internal_backend"]
            and m["bounded_logs"]
            and m["front"] == "127.0.0.1:19443"
        )
        assert m["elapsed_s"] < 1200 and m["host"]["guest_free_kib"] >= 24 * 1024**2
        assert m["host"]["host_free"] >= m["limits"]["host_free_min_gib"] * 1024**3
        if "vhdx_growth_max_gib" in m["limits"]:
            monitored = [
                v for k, v in c.items() if isinstance(v, dict) and "offset_ms" in v
            ]
            assert monitored and all(
                v["host_free_bytes"]
                >= m["limits"]["host_runtime_reserve_gib"] * 1024**3
                and v["vhdx_delta_bytes"]
                <= m["limits"]["vhdx_growth_max_gib"] * 1024**3
                for v in monitored
            )
        if row["selected"]:
            assert m["block"] not in recorded and m["block"] == row["block"]
            assert m["state"] == "EXECUTED" and m["version"] == "26.8.3"
            assert report["selected"][m["block"]] == name
            recorded[m["block"]] = c
        print(name, m["state"], "cleanup verified")
    assert set(recorded) == set(report["selected"]) == {"K1", "SHORT", "K5"}
    prior_run = read(ROOT / "runs" / "iamv1kc-short-877b8dfc48" / "cases.json")
    assert set(prior_run["summary"]["gaps"]) == {"gap_callback", "gap_link"}
    for key in (
        "static",
        "objects",
        "foreign",
        "cache_model",
        "id_validation",
        "readonly",
        "readonly_renewed",
        "readonly_reconnected",
        "sdk_transport",
        "sdk_authorization",
        "admin",
    ):

        def stable(obj):
            return {
                k: v
                for k, v in obj.items()
                if k not in ("offset_ms", "utc", "host_free_bytes", "vhdx_delta_bytes")
            }

        assert stable(prior_run[key]) == stable(recorded["SHORT"][key]), key
    previous = read(ROOT / "runs" / "iamv1qr-a-63ae0eac7a" / "cases.json")
    base.checks_a(previous)
    base.checks_a(recorded["K1"])
    assert previous["settings"]["realm"] == recorded["K1"]["settings"]["realm"]
    assert previous["settings"]["clients"] == recorded["K1"]["settings"]["clients"]
    return recorded


def matrices(report, cases):
    frozen = read(ROOT / "iam-v1/CASES.json")
    v = csvread(R / (STAGE + ".csv"))
    rows = csvread(K / "legacy-coverage.csv")
    ids = {r["case"]: r for r in v}
    links = {r["legacy_id"]: r for r in rows}
    assert len(v) == len(ids) == 20 and len(rows) == len(links) == 63
    prior = csvread(R / "IAM-V1-QUALIFICATION-R.csv")
    legacy = csvread(Q / "legacy-coverage.csv")
    for group, field, source in ((v, "case", prior), (rows, "legacy_id", legacy)):
        ref = {r[field]: r for r in source if r["arm"] == "A1-ON"}
        assert set(ref) == {r[field] for r in group}
        for r in group:
            original = ref[r[field]]
            for col in (
                "arm",
                "version",
                "oracle",
                "criteria",
                "requirements",
                "applicability",
                "config",
                "legacy" if field == "case" else "v1",
            ):
                assert original[col] == r[col], (r[field], col)
            assert original["assessment"] == r["qr_assessment"]
            assert (
                r["assessment"] in base.STATES
                and r["execution"] in base.STATES
                and r["reason"]
            )
            if r["assessment"] == "PASS":
                assert r["execution"] == "PASS" and r["evidence_ids"]
                assert "K5:" not in r["evidence_ids"]
            for refid in r["evidence_ids"].split():
                block, key = refid.split(":", 1)
                assert block in cases and key in cases[block], (r[field], refid)
                assert report["selected"][block] in r["run_id"].split()
                assert (
                    "runs/" + report["selected"][block] + "/cases.json"
                    in r["evidence"].split()
                )
    for canon in frozen["cases"]:
        code = canon["id"]
        partners = set(canon["legacy_cases"]) | {
            k for k, row in links.items() if code in row["v1"].split()
        }
        assert partners == set(ids[code]["legacy"].split())
        assert ids[code]["oracle"] == canon["oracle"]
        assert all(code in links[k]["v1"].split() for k in partners)
    assert "V07" in links["M04a"]["v1"].split()
    for n in ("V01", "V20"):
        assert ids[n]["assessment"] == "BLOCKED" and ids[n]["execution"] == "NOT RUN"
    for n in ("V09", "V10"):
        assert ids[n]["assessment"] == "BLOCKED"
    for name, data in (("v1", v), ("legacy", rows)):
        for dim in ("execution", "assessment"):
            assert dict(Counter(r[dim] for r in data)) == report["counts"][name][dim]
    for gate in ("G1", "G2-IAM", "G2-MCP", "G3"):
        missing = [
            r["case"]
            for r in v
            if gate in r["gates"].split() and r["assessment"] != "PASS"
        ]
        assert missing == report["open"][gate] and report["gates"][gate] == (
            "BLOCKED" if missing else "PASS"
        )
    assert report["gates"]["G4"] == "NOT RUN" and report["gates"]["IAM-03"] == "BLOCKED"
    assert (
        report["production_approved"] is False and report["independent_replay"] is False
    )
    print("V1", report["counts"]["v1"], "legacy", report["counts"]["legacy"])


def timing_table(d):
    stream = io.StringIO(newline="")
    keys = (
        "offset_from_iat_s",
        "idle_before_s",
        "absolute_left_s",
        "schedule_lag_s",
        "as_result",
        "response_ms",
        "issued",
        "replacement",
        "same_sso",
        "remaining_reported_s",
        "at_s",
        "own_read",
        "outcome",
    )
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(
        ("case_id", "group", "client", "planned_offset_s", "expected_success", *keys)
    )
    for name, plan in read(K / "timing.json")["groups"].items():
        for offset, wanted in plan["schedule"]:
            key = f"{name}_{offset}"
            obs = d[key]
            writer.writerow(
                [
                    key,
                    name,
                    plan["client"],
                    offset,
                    wanted,
                    *(obs.get(k, "") for k in keys),
                ]
            )
    return stream.getvalue()


def timing(d):
    cfg = read(K / "timing.json")
    c = d["K5"]
    assert (K / "timing.csv").read_text(encoding="utf8") == timing_table(c)
    for label, key in (("K1", "target"), ("SHORT", "target"), ("K5", "diagnostic")):
        settings = d[label]["settings"]
        policy = cfg[key]
        assert settings["realm_match"]
        assert settings["realm"]["ssoSessionIdleTimeout"] == policy["idle"]
        assert settings["realm"]["ssoSessionMaxLifespan"] == policy["maximum"]
        assert (
            settings["realm"]["revokeRefreshToken"]
            and not settings["realm"]["refreshTokenMaxReuse"]
        )
        targets = cfg["clients"] + (
            cfg["subject_to_realm_limit"] if label == "K5" else []
        )
        for client in targets:
            r = settings["clients"][client]
            assert [int(r[k]) for k in ("ttl", "online_idle", "online_max")] == [
                policy[k] for k in ("at", "idle", "maximum")
            ]
    for field in ("realm", "clients", "metadata"):
        assert d["K1"]["settings"][field] == d["SHORT"]["settings"][field]
    assert (
        c["isolation"]["coupled"]
        and c["isolation"]["same_account"]
        and c["isolation"]["all_present"]
    )
    assert c["isolation"]["distinct_sso"] == len(cfg["groups"]) - 1
    n = 0
    for name, plan in cfg["groups"].items():
        assert c["start_" + name]["sid_observed"]
        for offset, wanted in plan["schedule"]:
            row = c[f"{name}_{offset}"]
            assert row["expected_success"] == wanted and row["issued"] == wanted
            assert row["outcome"] == "AS EXPECTED" and abs(row["schedule_lag_s"]) < 4
            if wanted:
                assert row["as_result"] == "200" and row["replaced"] and row["same_sso"]
                assert row["own_read"] == 200
            else:
                assert (
                    row["as_result"] == "400/invalid_grant" and not row["replacement"]
                )
            n += 1
    assert n == c["summary"]["matched"] == c["summary"]["samples"]
    assert (
        not c["summary"]["target_idle_observed"]
        and not c["summary"]["target_24h_observed"]
    )
    print("Clock diagnostics", n, "measurements, projection kept separate")


def supplemental(c):
    assert c["static"]["same_account"] and c["static"]["different_clients"]
    assert (
        c["static"]["chat_read"]
        == c["static"]["codex_read"]
        == c["static"]["web_active"]
        == 200
    )
    for client in ("chat", "codex"):
        assert (
            c[client]["exchange"] == "200"
            and c[client]["consent"]
            and c[client]["s256"]
        )
        assert c["decline_" + client]["denied"] and c["decline_" + client]["issuer"]
        assert (
            c["renew_" + client]["same_subject"] and c["renew_" + client]["same_client"]
        )
    assert c["discovery"]["challenge"] == 401 and c["discovery"]["prm"] == 200
    assert all(
        c["discovery"][k]
        for k in (
            "metadata_link",
            "canonical",
            "issuer",
            "header_only",
            "read_only",
            "oidc_issuer",
            "endpoints_agree",
            "pkce",
            "public",
            "confidential",
            "scopes_match",
        )
    )
    assert (
        not c["discovery"]["dcr_invoked"] and c["discovery"]["registration_advertised"]
    )
    assert (
        c["native_alternate"]["actual_port"] == 8766
        and c["alternate_read"]["status"] == 200
    )
    assert all(
        c["authorization_" + name]["rejected"]
        for name in (
            "chat_host",
            "chat_path",
            "chat_query",
            "native_host",
            "native_path",
            "implicit",
            "plain",
            "no_challenge",
        )
    )
    for key in (
        "bff_without_auth",
        "bff_without_verifier",
        "public_without_verifier",
        "other_transaction",
        "other_client_binding",
        "different_redirect",
        "disabled_password",
        "disabled_client_credentials",
    ):
        assert not c[key]["issued"]
    assert c["one_time"]["overlap_ms"] > 0 and c["one_time"]["issued"] == 1
    assert sorted(c["one_time"]["results"]) == ["200", "400/invalid_grant"]
    assert c["one_time"]["after_success"] == "400/invalid_grant"
    pair = c["foreign"]
    assert pair["subject_pair_checked"] and not pair["read_delta"]
    assert all(
        pair[k] == 401
        for k in ("foreign_at", "foreign_id", "own_id", "B_to_A", "A_to_B")
    )
    assert all(
        c["validator"][k]
        for k in (
            "valid_purpose",
            "wrong_issuer",
            "wrong_signature",
            "wrong_algorithm",
            "unknown_key",
        )
    )
    assert c["purpose_model"]["checked"] == c["purpose_model"]["rejected"] == 6
    assert all(
        c["id_validation"][k]
        for k in (
            "valid",
            "wrong_nonce",
            "wrong_client",
            "wrong_issuer",
            "expiry_policy",
            "wrong_signature",
        )
    )
    assert [
        c["cache_model"][k]
        for k in ("live", "warm_outage", "expired_outage", "other_key_set", "restored")
    ] == [200, 200, 401, 401, 200]
    for key in ("readonly", "readonly_renewed", "readonly_reconnected"):
        row = c[key]
        assert row["positive"] == row["catalog"] == 200 and row["only_read"]
        assert row["unavailable"] == [403] * 4 and row["operation_denied"] == 404
        assert not row["reads_during_denials"] and row["objects_unchanged"]
    assert c["sdk_transport"]["passed"] and c["sdk_transport"]["sdk"] == "2.3.0"
    sdk = c["sdk_authorization"]
    assert all(
        sdk[k]
        for k in (
            "protocol",
            "authorization_target",
            "exchange_target",
            "public_exchange",
            "catalog",
            "schema_match",
            "read_hint",
            "read",
            "missing_denied",
        )
    )
    assert sdk["wire"][:4] == [
        ["mcp", 401],
        ["prm", 200],
        ["discovery", 200],
        ["token", 200],
    ]
    assert sdk["wire"][-1] == ["mcp", 403]
    rights = c["objects"]
    assert rights["own"] == rights["other_owner"] == rights["other_connection"] == 200
    assert all(
        rights[k] == 403
        for k in (
            "same_tenant_other",
            "cross_tenant",
            "admin_no_extra_scope",
            "admin_foreign",
            "withdraw_immediate",
            "withdraw_persistent",
            "withdraw_after_refresh",
        )
    )
    a = c["admin"]
    assert set(a["ordinary"].values()) == {401} and set(a["operator"].values()) == {200}
    assert a["read"] and [a[k] for k in ("create", "update", "delete", "gone")] == [
        201,
        204,
        204,
        404,
    ]
    assert all(a["audit"].values()) and not a["client_mutation_in_scope"]
    block = c["account_block"]
    assert (
        block["before"] == [200] * 3
        and block["other_active"] == block["fresh_read"] == 200
    )
    assert block["disabled"] and block["enabled"] and block["audit_disabled"]
    assert not block["remaining"] and not block["consents_left"]
    assert all(
        block[k] == [403] * 3
        for k in ("immediate", "pending_restart", "idp_only_recovery", "old_after_new")
    )
    for stage in ("disabled", "reenabled"):
        for client in ("web", "chat", "codex"):
            assert c[stage + "_" + client]["as_result"] == "400/invalid_grant"
    actor = c["identity"]
    assert all(
        actor[k]
        for k in (
            "repeat",
            "chat",
            "codex",
            "equal_email",
            "distinct_upstream",
            "one_initial_link",
            "upstream_binding",
            "collision_challenge",
            "unchanged",
            "upstream_email_changed",
            "same_after_email",
            "existing_link",
        )
    )
    assert not actor["silent_merge"]
    assert not c["summary"]["gaps"]
    assert actor["binding_checks"] >= 7
    linking = c["link"]
    assert linking["unlink_http"] == 204 and linking["last_result"] == 400
    assert all(
        linking[k]
        for k in (
            "alpha_session",
            "cancel_preserved",
            "before_proof",
            "after_proof",
            "beta_binding",
            "confirmed_by_second_login",
            "only_alpha",
            "last_preserved",
            "alpha_after",
            "beta_separate_after_unlink",
        )
    )
    assert all(
        c["callback_policy"][k]
        for k in (
            "positive",
            "missing_state",
            "other_state",
            "other_issuer",
            "missing_issuer",
            "absent_cookie",
            "ambiguous",
            "repeat_callback",
        )
    )
    browser = c["browser_policy"]
    assert all(
        browser[k]
        for k in (
            "authorized",
            "protected_cookie",
            "clean_storage",
            "clean_location",
            "cache_forbidden",
            "no_referrer",
        )
    )
    assert (
        not browser["sensitive_values_in_url"]
        and browser["no_app_cookie"] == 403
        and browser["query_only"] == 404
    )
    reduced = c["reduced"]
    assert (
        reduced["initial"] == 200
        and reduced["response"] == 403
        and reduced["without_read"]
    )
    assert reduced["challenge"] and reduced["no_result"] and not reduced["read_delta"]
    machine = c["operator_boundary"]
    assert (
        machine["separate"]
        and machine["scoped_read"] == 200
        and machine["business_denied"] == 401
        and not machine["read_delta"]
    )
    audit = c["log_review"]
    assert (
        audit["containers"] == 4
        and audit["sample_count"] == 17
        and not audit["matching_samples"]
    )
    print("Selected SHORT observations and denial controls verified")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    report = read(R / (STAGE + ".json"))
    observations = evidence(report)
    supplemental(observations["SHORT"])
    timing(observations)
    matrices(report, observations)
    print("Archive OK. Independent replay and release approval remain open.")
