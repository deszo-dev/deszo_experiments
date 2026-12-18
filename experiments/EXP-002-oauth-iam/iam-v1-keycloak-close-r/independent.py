"""Independent CLOSE-R review. Standard library, local files and optional read-only Git mirror."""

import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CLOSE = ROOT / "iam-v1-keycloak-close"
QR = "iamv1qr-a-63ae0eac7a"
K1 = "iamv1qr-a-ffbc587827"
K5 = "iamv1kc-k5-0d9951dd41"
MAIN = "iamv1cr-main-f6c8e2ecdd"
INCOMPLETE = "iamv1cr-main-495e78e17e"
PIN = "877a59c2b810b774b743818e805d132983803b0c"
HISTORY = {
    QR: "3cea4490074bbe3799ef95ad4fbcf3d7f631f9224444755be19ff013cfa68821",
    K1: "f64a43ae1a2d284ceb0ff3f0ec1f86c3f144679ee3206d1537f75b9bbc5cf689",
    K5: "308d48f33a8dfe071cd933a19823d101518746c7ab7d9e24ec5c4cc3ac52428f",
}
IDLE = 604800
MAX = 2592000


def require(condition, label):
    if not condition:
        raise ValueError(label)


def unique(pairs):
    d = dict(pairs)
    require(len(d) == len(pairs), "duplicate JSON key")
    return d


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def digest(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def expect(row, name, **fields):
    for k, v in fields.items():
        require(type(row.get(k)) is type(v) and row[k] == v, f"{name}.{k}")


def archive(run, block):
    require(re.fullmatch(r"iamv1(?:qr-a|kc-k5|cr-main)-[a-f0-9]{10}", run), "run ID")
    path = ROOT / "runs" / run
    m = read(path / "manifest.json")
    c = read(path / "cases.json")
    expect(
        m,
        run,
        run_id=run,
        state="EXECUTED",
        internal_backend=True,
        bounded_logs=True,
        front="127.0.0.1:19443",
        remaining=dict(container=0, network=0, volume=0),
    )
    require(m["cleanup"].startswith("owned") and 0 < m["elapsed_s"] <= 1200, run)
    require(
        m["owned"]["volume"] == [run + "_data"] and len(m["owned"]["container"]) == 4,
        "D0 ownership",
    )
    h = digest((path / "cases.json").read_bytes())
    require(h == m["cases_sha256"] == HISTORY.get(run, h), "journal " + run)
    if run == "iamv1qr-a-e719c670a0":
        expect(
            m,
            run,
            code_commit="731e3dd1d302f46ff34b5d4da18ce3a6fe312725",
            cases_sha256="531a9ff8565e8687577ded9c851627844674ef69053b6887d4c22e4ffb4917fa",
        )
    if run == MAIN:
        expect(
            m,
            run,
            code_commit="1c745457d9d02f8ce197bd6b01a099a39845e55d",
            cases_sha256="589ea88bcb648139ad618db424be97586a318de4fc2a4ae687cb48aafd4b136b",
        )
        expect(c["main_end"], run, gaps=[])
        require(not any(k.startswith("gap_") for k in c), "MAIN completeness")
        key = "iam-v1-keycloak-close-r/duration.py"
        require(m["freeze"][key] == digest((ROOT / key).read_bytes()), "MAIN method")
    if run == INCOMPLETE:
        expect(
            m,
            run,
            code_commit="9bf483bef3f889d00e703bf111c75f74e67319d9",
            cases_sha256="50fd57c909d7c1d474e5795e7ccd78588478698b306731aa4811f28a4cff1a60",
        )
        expect(c["main_end"], run, gaps=["gap_log_review"])
        require("assurance.py:560" in c["gap_log_review"]["frames"], "old log check")
    target = read(HERE / "SCOPE.json")["target"]
    refs = target["images"]
    expect(
        m,
        run,
        images=dict(
            app=refs["A1"], up=refs["A1"], db=refs["db"], gateway=refs["proxy"]
        ),
    )
    if run not in HISTORY:
        expect(
            m,
            run,
            stage="IAM-V1-KEYCLOAK-CLOSE-R",
            block=block,
            version="26.8.3",
            arm="A1-ON" if block == "K1" else "CR-OPS",
        )
        budget(m, c)
        if block == "K1":
            expect(m["supplement"], "procedure", unchanged_decision=True)
            for f in (
                "iam-v1-keycloak-close-r/REPLAY.md",
                "iam-v1-qualification-r/keycloak_checks.py",
            ):
                require(
                    m["freeze"][f] == digest((ROOT / f).read_bytes()), "procedure " + f
                )
    else:
        require(m["arm"] == ("K5-DIAGNOSTIC" if run == K5 else "A1-ON"), "profile")
    rows = [v for v in c.values() if isinstance(v, dict) and "utc" in v]
    times = [datetime.fromisoformat(v["utc"]) for v in rows]
    offsets = [v["offset_ms"] for v in rows]
    require(
        times == sorted(times)
        and offsets == sorted(offsets)
        and 0 <= offsets[0] <= offsets[-1] <= 1000 * m["elapsed_s"],
        "chronology",
    )
    print(run, m["code_commit"], m["state"], "cleanup verified")
    return c


def budget(m, c):
    limits = m["limits"]
    caps = m["actual_caps"]
    # Docker can round fractional CPU quotas downward. Match the original qr.audit
    # tolerance while independently bounding actual and configured totals below.
    planned = limits["container_caps"]
    require(caps.keys() == planned.keys() and limits["pull"] == "never", "caps")
    for name, (cpu, mib) in caps.items():
        expected_cpu, expected_mib = planned[name]
        require(
            0 <= expected_cpu - cpu < 0.00001 and mib == expected_mib, name + " caps"
        )
    require(
        sum(v[0] for v in planned.values()) + limits["host_job_cpu"] <= 4,
        "configured CPU",
    )
    require(
        sum(v[0] for v in caps.values()) + limits["host_job_cpu"] <= 4
        and sum(v[1] for v in caps.values()) + limits["host_job_mib"] <= 4096,
        "envelope",
    )
    require(
        m["host"]["guest_free_kib"] >= 24 * 1024**2
        and m["host"]["host_free"] >= 16 * 1024**3,
        "initial disk",
    )
    rows = [v for v in c.values() if isinstance(v, dict) and "utc" in v]
    for r in rows:
        require(
            r["host_free_bytes"] >= 12 * 1024**3
            and r["vhdx_delta_bytes"] <= 2 * 1024**3,
            "disk samples",
        )
    for job in [r["host_job"] for r in rows] + [m["host_job"]]:
        require(
            job["memory_limit_mib"] == limits["host_job_mib"]
            and 0 < job["peak_commit_bytes"] <= job["memory_limit_mib"] * 1024**2
            and 0 < job["cpu_cap"] <= limits["host_job_cpu"],
            "host job",
        )


def settings(row, diagnostic=False):
    q = read(ROOT / "iam-v1-qualification-r/arms/A1-ON.json")["q5"]
    ttl, idle, maximum = (20, 60, 155) if diagnostic else (300, IDLE, MAX)
    realm = dict(
        q["realm"],
        accessTokenLifespan=ttl,
        clientSessionIdleTimeout=idle,
        ssoSessionIdleTimeout=idle,
        clientSessionMaxLifespan=maximum,
        ssoSessionMaxLifespan=maximum,
    )
    expect(row, "settings", realm_match=True, realm=realm, offline_assigned={})
    expect(
        row["metadata"],
        "metadata",
        issuer=True,
        s256=True,
        iss_response=True,
        online_scopes=True,
        methods=sorted(q["discovery_methods"]),
        cimd=False,
        registration_endpoint=True,
    )
    require(row["clients"].keys() == q["clients"].keys(), "client set")
    for name, client in row["clients"].items():
        short = name in ("web", "control") and not diagnostic
        expect(
            client,
            name,
            public=name != "web",
            consent=name != "web",
            exact=True,
            code=True,
            implicit=False,
            password=False,
            service=False,
            resource_url=True,
            pkce="S256",
            ttl=str(ttl),
            online_idle=str(1800 if short else idle),
            online_max=str(28800 if short else maximum),
            optional=["research:read"],
        )


def wire(c):
    # Correlate each entry with the phase active at the unmodified Browser.token call.
    seen = 0
    for tag, row in c.items():
        if not isinstance(row, dict):
            continue
        code = "exchange" in row or tag in {
            "outside_code",
            "outside_same_target",
            "unknown_code",
            "unknown_same_target",
        }
        grant = "authorization_code" if code else "refresh_token"
        statuses = row.get("as_results", [])
        for key in ("exchange", "http", "as_result"):
            if key in row:
                statuses = [row[key]]
        events = row.get("wire_tokens", [])
        expected = sorted(int(s.split("/")[0]) for s in statuses)
        require(
            sorted(e["http"] for e in events) == expected, "wire count/status " + tag
        )
        for event in events:
            issued = event["http"] == 200
            expect(event, tag, grant=grant, at=issued, rt=issued)
            if not issued:
                expect(event, tag, id_token_present=False)
            seen += 1
    require(seen == 65, "all original token exchanges")
    print("wire_tokens", seen, "including six 400/invalid_target with no AT/RT")


def k1_results(c, replay=False):
    settings(c["settings"])
    require(len(c["ui"]) == 21, "21 browser flows")
    previous = []
    for name, row in c.items():
        if not isinstance(row, dict):
            continue
        if "exchange" in row:
            expect(
                row,
                name,
                mode="online",
                exchange="200",
                storage_empty=True,
                issuer=True,
                s256=True,
                state=True,
                exact_redirect=True,
                canonical_both=True,
                auth_consistent=True,
                id_nonce=True,
                fixture_subject=True,
                same_subject=True,
                read=True,
                target_exact=True,
                refresh_available=True,
                at_s=300,
                offline_scope=False,
            )
        if "replaced" in row:
            expect(
                row,
                name,
                http="200",
                replaced=True,
                target_exact=True,
                same_subject=True,
                same_client=True,
                read=True,
                granted_scopes_equal=True,
                sent_original_resource=True,
                sent_same_client=True,
                read_only_scopes=True,
                at_s=300,
                offline_scope=False,
            )
            require(row["iat_step_s"] >= 0, name + " iat")
            if name != "web_rotate":
                expect(row, name, own_read=200)
        if "rt_remaining_s" in row:
            idle = 1800 if name.startswith(("web", "independent_B")) else IDLE
            require(0 < row["rt_remaining_s"] <= idle, name + " reported remaining")
        if "denied" in row:
            previous.append(name)
            expect(row, name, denied=True, access_issued=False, refresh_issued=False)
            require(
                row["as_result"] in ("400/invalid_grant", "400/invalid_token"), name
            )
    require(len(previous) == 19, "19 retired RT observations")
    expect(
        c["isolation"],
        "isolation",
        A_to_B=401,
        B_to_A=401,
        ID_to_A=401,
        no_verification_key=401,
    )
    for name in ("outside", "unknown"):
        expect(c[name + "_authorize"], name, code=True, invalid_target=False)
        for suffix in ("same_target", "code", "renew"):
            tag = f"{name}_{suffix}"
            expect(
                c[tag],
                tag,
                requested_target_sent=True,
                issued=False,
                as_result="400/invalid_target",
                appropriate_error=True,
            )
        expect(c[name + "_renew"], name, fresh_unspent_grant=True)
    expect(
        c["scope_subset"],
        "subset",
        token_issued=True,
        read_retained=False,
        response_has_read=False,
        subject_same=True,
        client_same=True,
        target_A=True,
        requested_openid_only=True,
        signed=True,
        before_read=True,
        sent_A=True,
    )
    expect(c["scope_superset"], "superset", issued=False, as_result="400/invalid_scope")
    pair = c["double_submit"]
    require(
        pair["overlap_ms"] > 0
        and pair["fresh_count"] == 1
        and sorted(pair["as_results"]) == ["200", "400/invalid_grant"],
        "overlap",
    )
    expect(
        c["lost_response"],
        "loss",
        as_result="200",
        response_discarded=True,
        recovery_read=200,
        fresh_subject_same=True,
        undelivered_successor_rejected_after_retry=True,
    )
    expect(c["fresh_consent"], "consent", consent=True)
    expect(c["web_protected"], "web", auth="client_secret_post", protected_cookie=True)
    for name in ("chat", "codex"):
        expect(c["login_" + name], name, auth="none", consent=True)
        expect(c["reconnect_" + name], name, consent=True)
        disconnect(c, name, replay)
    expect(c["ordinary_logout"], "app", before=200, after=403)
    expect(c["block"], "block", immediate=[403, 403], disable=204)
    window = c["at_window"]
    expect(
        window,
        "window",
        ttl_s=300,
        skew_s=0,
        before_read=200,
        after_read=401,
        retired_at_end=[401] * 4,
        disabled_at_end=[401] * 2,
    )
    require(
        window["before_remaining_ms"] > 0
        and window["after_offset_ms"] >= 0
        and window["min_past_exp_ms"] >= 0,
        "AT boundary",
    )
    expect(c["timing"], "timing", shortened_test=False, boundary_observed=False)
    if replay:
        wire(c)
    print(
        "K1",
        len(c),
        "records. overlap ms",
        pair["overlap_ms"],
        "before/after exp ms",
        window["before_remaining_ms"],
        window["after_offset_ms"],
    )


def disconnect(c, name, replay):
    row = c["disconnect_" + name]
    expect(
        row,
        name,
        complete_inventory=True,
        response=204,
        confirmed=True,
        before=dict(online=2, offline=0, consent=True),
        after=dict(online=0, offline=0, consent=False),
        before_reads=[200, 200],
        pending_reads=[403, 403],
        pending_reopened=[403, 403],
        post_ack_reads=[403, 403],
        original_at_still_denied=[403, 403],
        unconfirmed_transition=False,
        stale_transition=False,
        app_status=200,
        new_read=200,
    )
    expect(c["restart_" + name], name, old_reads=[403, 403], reconnected_read=200)
    for i in range(2):
        for when in ("at_ack", "after_reconnect"):
            expect(c[f"{name}_old_{i}_{when}"], name, denied=True)
    require(
        0
        <= row["request_to_response_ms"]
        <= row["request_to_readback_ms"]
        <= row["request_to_direct_confirmation_ms"]
        <= row["intent_to_direct_confirmation_ms"]
        and 0 <= row["pending_checked_ms"] <= row["intent_to_direct_confirmation_ms"]
        and 0 <= row["post_check_ms"]
        and 0 < row["fresh_remaining_ms"] <= 300000,
        name + " timing",
    )
    if replay:
        samples = row["at_samples"]
        require(
            [s["when"] for s in samples] == ["pending"] * 4 + ["confirmed"] * 2,
            name + " pending/reopened/confirmed",
        )
        require(
            all(s["http"] == 403 and 0 < s["remaining_ms"] <= 300000 for s in samples),
            name + " early denial",
        )
        for first, reopened, confirmed in zip(samples[:2], samples[2:4], samples[4:]):
            require(
                first["remaining_ms"]
                >= reopened["remaining_ms"]
                >= confirmed["remaining_ms"],
                name + " original exp",
            )


def compare(a, b, label):
    # Compare every shared observation except measurements and new passive observations.
    skip = {
        "utc",
        "offset_ms",
        "host_job",
        "host_free_bytes",
        "vhdx_delta_bytes",
        "wire_tokens",
        "at_samples",
        "rt_remaining_s",
        "iat_step_s",
        "response_elapsed_ms",
        "overlap_ms",
        "fresh_remaining_ms",
        "pending_checked_ms",
        "request_to_response_ms",
        "request_to_readback_ms",
        "request_to_direct_confirmation_ms",
        "intent_to_direct_confirmation_ms",
        "post_check_ms",
        "before_remaining_ms",
        "after_offset_ms",
        "min_past_exp_ms",
    }

    def stable(v):
        if not isinstance(v, dict):
            return v
        return {
            k: sorted(x) if k == "as_results" else x
            for k, x in v.items()
            if k not in skip
        }

    require(list(a) == list(b), "phase sequence " + label)
    diff = [tag for tag in a if stable(a[tag]) != stable(b[tag])]
    require(not diff, label + " divergent IDs " + ", ".join(diff))
    remaining = [tag for tag in a if "rt_remaining_s" in a[tag]]
    changes = [
        tag for tag in remaining if a[tag]["rt_remaining_s"] != b[tag]["rt_remaining_s"]
    ]
    delta = max(
        abs(a[tag]["rt_remaining_s"] - b[tag]["rt_remaining_s"]) for tag in remaining
    )
    print(
        label, len(a), "matched. Reported RT differences", len(changes), "max s", delta
    )


def diagnostic(c):
    settings(c["settings"], diagnostic=True)
    timing = read(CLOSE / "timing.json")
    expect(timing["target"], "target", at=300, idle=IDLE, maximum=MAX)
    expect(timing["diagnostic"], "K5", at=20, idle=60, maximum=155)
    expect(
        c["isolation"],
        "K5",
        all_present=True,
        distinct_sso=6,
        coupled=True,
        same_account=True,
    )
    expect(
        c["summary"],
        "K5",
        samples=21,
        matched=21,
        target_idle_observed=False,
        target_24h_observed=False,
    )
    hits = errors = 0
    for name, group in timing["groups"].items():
        expect(
            c["start_" + name],
            name,
            mode="online",
            at_s=20,
            offline_scope=False,
            sid_observed=True,
            same_subject=True,
            read=True,
            target_exact=True,
            refresh_available=True,
        )
        # K5 clocks are measured from signed AT iat. These are not claims from the RT.
        mark = 0
        for offset, expected in group["schedule"]:
            tag = f"{name}_{offset}"
            row = c[tag]
            expect(
                row,
                tag,
                outcome="AS EXPECTED",
                expected_success=expected,
                issued=expected,
                replacement=expected,
                as_result="200" if expected else "400/invalid_grant",
            )
            t = row["offset_from_iat_s"]
            require(
                abs(row["schedule_lag_s"]) < 4
                and abs(t - offset - row["schedule_lag_s"]) < 0.002
                and abs(t - mark - row["idle_before_s"]) < 0.002
                and abs(155 - t - row["absolute_left_s"]) < 0.002,
                tag + " clocks",
            )
            require((t < min(mark + 60, 155)) == expected, tag + " window")
            if expected:
                mark += row["iat_delta_s"]
                expect(
                    row,
                    tag,
                    replaced=True,
                    same_sso=True,
                    own_read=200,
                    at_s=min(20, 155 - mark),
                    remaining_reported_s=min(60, 155 - mark),
                )
                hits += 1
            else:
                errors += 1
    require((hits, errors) == (16, 5), "K5 sample partition")
    print("K5: 16 accepted, 5 denied. Short profile only.")


def projection():
    # Session validity uses strict inequalities. Stable permissions, no revocation or loss.
    def issued_at(t, joined=0, sso_start=0, client_idle=IDLE, client_max=MAX):
        return min(t + client_idle, t + IDLE, joined + client_max, sso_start + MAX)

    for rt, baseline in (("initial", 0), ("after rotation", 21600)):
        deadline = issued_at(baseline)
        require(deadline == baseline + IDLE, rt)
        for delta in (-1, 0, 1):
            now = baseline + IDLE + delta
            valid = now < deadline and now < min(baseline + IDLE, MAX)
            # SSO activity by a peer can move only the SSO idle deadline.
            peer = min(deadline, baseline + IDLE, (deadline - 1) + IDLE, MAX)
            require(valid == (delta < 0) == (now < peer), rt + " boundary")
    # Model only. A near miss in the online DB expiration scan after one rotation.
    # Times relative to SSO creation. The cleaner period and margin are distinct.
    renewed = 21600
    coarse = renewed // (IDLE // 2) * (IDLE // 2)
    now = IDLE + 180 + 1
    cutoff = now - IDLE - 180
    require(coarse < cutoff <= renewed and now < issued_at(renewed), "coarse vs exact")
    require(163 < 60 + 180, "K5 cannot witness the same DB selection")
    require(issued_at(0, client_idle=1800, client_max=28800) == 1800, "web/control")
    for t in (86399, 86400, 86401):
        require(t < issued_at(64800) and issued_at(t) == t + IDLE, "24 h model")
    for delta in (-1, 0, 1):
        require(
            ((MAX + delta) < issued_at(MAX - 21600)) == (delta < 0), "30 d boundary"
        )
    require(issued_at(MAX - 10, joined=MAX - 10) == MAX, "late SSO")
    end = issued_at(0)
    schedule = {}
    for hour in range(6, 721, 6):
        now = hour * 3600
        if now >= end:
            require(hour == 720, "earlier deadline")
            break
        end = issued_at(now)
        schedule[hour] = end - now
    require(
        len(schedule) == 119
        and schedule[18] == schedule[24] == schedule[30] == IDLE
        and schedule[552] == IDLE
        and schedule[558] == 583200
        and schedule[714] == 21600,
        "regular refresh",
    )
    print("Model only: 119 renewals through hour 714. Absolute limit at hour 720.")


def sources(mirror):
    evidence = read(CLOSE / "sources.json")
    require(evidence["commit"] == PIN and len(evidence["sources"]) == 12, "sources")
    for item in evidence["sources"]:
        data = subprocess.check_output(
            ["git", "--git-dir=" + str(mirror), "show", PIN + ":" + item["path"]],
            cwd=ROOT,
        )
        blob = hashlib.sha1(
            f"blob {len(data)}".encode() + bytes([0]) + data
        ).hexdigest()
        require(
            blob == item["git_blob"]
            and hashlib.sha256(data).hexdigest() == item["sha256"],
            item["id"],
        )
    server = "server-spi-private/src/main/java/org/keycloak/models/"
    cache = "model/infinispan/src/main/java/org/keycloak/models/sessions/infinispan/"
    jpa = "model/jpa/src/main/java/org/keycloak/models/jpa/session/"
    extra = [
        "common/src/main/java/org/keycloak/common/util/Time.java",
        "common/src/main/java/org/keycloak/common/util/MultiSiteUtils.java",
        "core/src/main/java/org/keycloak/representations/RefreshToken.java",
        "services/src/main/java/org/keycloak/jose/jws/DefaultTokenManager.java",
        server + "Constants.java",
        server + "utils/SessionTimeoutHelper.java",
        cache + "InfinispanUserSessionProviderFactory.java",
        cache + "PersistentUserSessionProvider.java",
        cache + "changes/ClientSessionPersistentChangelogBasedTransaction.java",
        cache + "changes/UserSessionPersistentChangelogBasedTransaction.java",
        cache + "changes/PersistentSessionsChangelogBasedTransaction.java",
        cache + "util/SessionTimeouts.java",
        cache + "expiration/BaseExpirationTask.java",
        jpa + "JpaUserSessionPersisterProvider.java",
        jpa + "PersistentUserSessionEntity.java",
        jpa + "UserSessionExpirationLogic.java",
        "services/src/main/java/org/keycloak/protocol/oidc/resourceindicators/ResourceIndicatorsPostProcessor.java",
        "model/storage-private/src/main/java/org/keycloak/models/session/PersistentUserSessionAdapter.java",
        cache + "changes/JpaChangesPerformer.java",
    ]
    aggregate = hashlib.sha256()
    for path in extra:
        data = subprocess.check_output(
            ["git", "--git-dir=" + str(mirror), "show", PIN + ":" + path], cwd=ROOT
        )
        aggregate.update(path.encode() + bytes([0]) + hashlib.sha256(data).digest())
    require(
        aggregate.hexdigest()
        == "987ce8fdcaa5fc001173d6933b447656c84a264f50cf619e3bb225d5357e6d6f",
        "supplemental source digest",
    )
    print(
        "Pinned Keycloak sources: 12 Git blobs and SHA-256, 19 supplemental files verified."
    )


def account_recovery(c):
    # Separate V16 lifecycle readback, without claiming full I07 audit coverage.
    o = c["account_block"]
    good, denied = [200] * 3, [403] * 3
    expect(
        o,
        "account_block",
        before=good,
        immediate=denied,
        pending_restart=denied,
        web_policy=False,
        other_active=200,
        disabled=True,
        disable_http=204,
        close_sessions=204,
        revokes=[204, 204],
        audit_disabled=True,
        remaining=0,
        consents_left=0,
        enabled=True,
        reenable_http=204,
        idp_only_recovery=denied,
        released_before_login=denied,
        fresh=good,
        new_chain=good,
        old_after_new=denied,
        other_after_new=200,
    )
    require(len(o["old_remaining_s"]) == 3 and min(o["old_remaining_s"]) > 0, "old AT")
    expect(c["other_after_block"], "other_after_block", own_read=200, replaced=True)
    for n, tag in (
        ("web", "new_after_web"),
        ("chat", "fresh_after_reenable"),
        ("codex", "new_after_codex"),
    ):
        for event in ("block_" + n, tag):
            expect(
                c[event],
                event,
                exchange="200",
                fixture_subject=True,
                target_exact=True,
                consent=n != "web",
                same_subject=True,
                at_s=300,
                refresh_available=True,
            )
        expect(
            c["fresh_renew_" + n],
            n,
            http="200",
            replaced=True,
            same_subject=True,
            same_client=True,
            read_only_scopes=True,
            target_exact=True,
        )
        for phase in ("disabled_", "reenabled_", "after_new_consent_"):
            tag = phase + n
            row = c[tag]
            require(
                row["as_result"] in ("400/invalid_grant", "400/invalid_token")
                and row["issued"] is False
                and len(row["wire_tokens"]) == 1,
                tag,
            )
            expect(
                row["wire_tokens"][0],
                tag,
                http=400,
                grant="refresh_token",
                at=False,
                rt=False,
                id_token_present=False,
            )
    print("Three-app block/recovery checked separately from I07.")


def target_timing(c, *, selected=True):
    settings(c["settings"])
    expect(
        c["server_info"], "AS", version="26.8.3", issuer_checked=True, cache_local=True
    )
    expect(
        c["server_info"]["session_info"],
        "session SPI",
        **{
            "userSessions.infinispan.useCaches": "true",
            "userSessions.infinispan.sessionExpirationPeriod": "180",
        },
    )
    expect(
        c["server_info"]["flags"],
        "runtime",
        PERSISTENT_USER_SESSIONS=True,
        RESOURCE_INDICATORS=True,
        CLUSTERLESS=False,
        CIMD=False,
    )
    expect(
        c["session_group"],
        "SSO",
        shared=True,
        app_status=200,
        online_only=True,
        web_reported_s=c["duration_web"]["rt_remaining_s"],
    )
    require(1799 <= c["session_group"]["web_reported_s"] <= 1800, "web idle")
    require(
        [v["client"] for v in c["ui"][-3:]] == ["web", "chat", "codex"],
        "browser sequence",
    )
    require(
        all(v.get("consent_form") and not v.get("login") for v in c["ui"][-2:]), "SSO"
    )
    expect(c["restart"], "AS restart", same_db=True, issuer_same=True, app_owned=True)
    expect(
        c["duration_done"],
        "duration",
        as_accepted_originals=4,
        week_observed=False,
        day_observed=False,
        new_interactive_logins=0,
        host_clock_changed=False,
    )
    for name in ("chat", "codex"):
        initial = c["duration_" + name]
        expect(
            initial,
            name,
            exchange="200",
            mode="online",
            at_s=300,
            refresh_available=True,
            same_subject=True,
            target_exact=True,
            read=True,
            offline_scope=False,
        )
        for slot, phase in (
            ("initial", "first_rotation_"),
            ("rotated", "post_restart_"),
        ):
            rt = c["rt_" + name][slot]
            renew = c[phase + name]
            if selected:
                expect(rt, name + "." + slot, resource_bound=True)
            else:
                require("resource_bound" not in rt, "no retroactive claim")
            expect(
                rt,
                name + "." + slot,
                resource_in_original_aud=False,
                rt_minus_at_iat_s=0,
            )
            restarted = slot == "rotated"
            require(
                (renew["offset_ms"] > c["restart"]["offset_ms"]) == restarted,
                name + " restart order",
            )
            expect(
                rt,
                name + "." + slot,
                verified_by_as=True,
                as_status="200",
                changed=True,
                verified_at=True,
                online=True,
                internal_hs512=True,
                rt_lifetime_s=IDLE,
                at_lifetime_s=300,
                subject_same=True,
                issuer_match=True,
                intended_client=True,
                session_link=True,
                same_session=True,
                read_control=200,
                preserved_read=200,
            )
            require(
                rt["response_remaining_s"] == initial["rt_remaining_s"]
                and rt["ttl_minus_reported_s"] == IDLE - rt["response_remaining_s"]
                and rt["ttl_minus_reported_s"] in (0, 1)
                and rt["next_exp_step_s"] == rt["iat_step_s"] > 0,
                name + " rotation timing",
            )
            expect(
                renew,
                phase + name,
                http="200",
                replaced=True,
                own_read=200,
                granted_scopes_equal=True,
                read_only_scopes=True,
                same_subject=True,
                same_client=True,
                sent_original_resource=True,
                sent_same_client=True,
                target_exact=True,
                offline_scope=False,
            )
            require(len(renew["wire_tokens"]) == 1, phase + name)
            expect(
                renew["wire_tokens"][0],
                phase + name,
                http=200,
                grant="refresh_token",
                at=True,
                rt=True,
            )
            initial = renew
    print(
        "Target settings, four RT lifetime observations and restart checked. No long observation."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replay", nargs="?", help="run ID of independent K1")
    parser.add_argument("--source", type=Path, help="existing bare mirror of Keycloak")
    parser.add_argument("--main", help="run ID of CR-OPS for the R3 timing review")
    args = parser.parse_args()
    if args.source:
        sources(args.source)
    old = archive(QR, "QR")
    author = archive(K1, "K1")
    k1_results(old)
    k1_results(author)
    compare(old, author, "QR/K1")
    diagnostic(archive(K5, "K5"))
    projection()
    if args.main:
        require(args.main == MAIN, "selected CR-OPS run required")
        early = archive(INCOMPLETE, "MAIN")
        print("Unselected CR-OPS attempt, comparison only, gap_log_review retained.")
        target_timing(early, selected=False)
        ops = archive(args.main, "MAIN")
        target_timing(ops)
        account_recovery(ops)
        print("Selected CR-OPS: 4 accepted RT bound to A via resource. No A in aud_x.")
        print("Independent transfer: V09 BLOCKED / V10 BLOCKED. See INDEPENDENT.md.")
    if args.replay:
        require(args.replay not in HISTORY, "fresh D0 required")
        replay = archive(args.replay, "K1")
        k1_results(replay, replay=True)
        compare(old, replay, "QR/replay")
        compare(author, replay, "K1/replay")
    else:
        print("No independent run supplied. Archive review only.")


if __name__ == "__main__":
    main()
