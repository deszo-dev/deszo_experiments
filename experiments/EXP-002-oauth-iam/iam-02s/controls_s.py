"""Measurements for one synthetic Logto tenant. No credential values are stored."""

import json
import builtins
import secrets
import subprocess
import time
from urllib.parse import quote
from pydantic import ValidationError
import recheck
import partners
import sdk_check
from transport import A, B, READ, EXEC, Handler, scope_set
from lab import BASE, docker, IMAGES
from probes import answer, reason
from checks import require
from ledger_s import state
from gateway_s import SecurityHandler, Policy, Scoped
from grants_s import authorize, advance, close, add_reader
from purpose import provider_evidence


def inspect_image(t, k, here):
    pin = json.loads((here / "upstream.json").read_bytes())
    app = t.lab.containers["app"]
    ref = IMAGES["A5"]["image"]
    meta = json.loads(
        docker("image", "inspect", ref, "--format", "{{json .Config.Labels}}")
    )
    require(
        app["image_id"] == docker("image", "inspect", ref, "--format", "{{.Id}}"),
        "image_mismatch",
    )
    cmd = [
        *BASE,
        "exec",
        "-i",
        "--user",
        "1000:1000",
        app["id"],
        "node",
        "-",
        json.dumps(pin["git_blobs"]),
    ]
    res = subprocess.run(
        cmd, input=(here / "image.js").read_bytes(), capture_output=True, timeout=55
    )
    require(res.returncode == 0, "artifact_metadata")
    details = json.loads(res.stdout)
    version = meta["org.opencontainers.image.version"]
    rev = meta["org.opencontainers.image.revision"]
    match = (
        rev == pin["revision"]
        and "v" + version == pin["tag"]
        and version == details["version"]
    )
    sources = all(s["release"] and s["source_map"] for s in details["rows"].values())
    t.record(
        k,
        bool(match and sources and details["map_referenced"]),
        revision=rev,
        digest=ref.split("@")[1],
        **details,
    )


def register(t, k, profile):
    t.ids = partners.provision(t)
    readers = {n: add_reader(t, n) for n in ("chat", "cli")}
    t.policy_profiles = {
        key: {**v, "targets": [{"A": A, "B": B}[a] for a in v["targets"]]}
        for key, v in profile["profiles"].items()
    }
    rule = {t.ids[key]: v for key, v in t.policy_profiles.items()}
    require(len(rule) == 4, "separate_clients")
    t.policy = Policy(rule)
    t.srv.validator = {uri: Scoped(v, t.policy) for uri, v in t.srv.validator.items()}
    old = t.lab.observed["native_pair"]
    ok = (
        all(all(x.values()) and x["rt_days"] == 1 for x in readers.values())
        and old["permissions"]["exact"]
        and old["same_refresh_settings"]
    )
    t.record(
        k,
        ok,
        independent_registrations=4,
        **readers,
        external_callbacks_distinct=True,
        network_exceptions=t.lab.observed["network_exceptions_supplied"],
    )


def start(t, k):
    g = authorize(t, "first", "u1")
    r = t.client.tool(A, g["at"])
    t.record(
        k,
        answer(r, "a1") and not g["consent"],
        read=r.status_code,
        consent=g["consent"],
    )


def gone(row):
    return all(
        row[x] == 0 for x in ("grants", "unused_rows", "consumed_rows", "rt_with_grant")
    )


def single(row, n):
    return (
        row["grants"]
        == row["a"]
        == row["unused_rows"]
        == row["distinct_rt_grants"]
        == row["unconsumed_a"]
        == 1
        and row["consumed_rows"] == n
        and row["rt_with_grant"] == n + 1
        and row["b"] == row["other"] == row["unconsumed_b"] == 0
    )


def chain(t, k):
    obs = {}
    g = authorize(t, "third", "u1", observe=obs)
    ss = [state(t, "third", "u1")]
    obs.update(
        consent=g["consent"],
        ttl_s=g["claims"]["exp"] - g["claims"]["iat"],
        snapshots=ss,
        steps=[],
        first_read=t.client.tool(A, g["at"]).status_code,
    )
    # Let the remaining RT lifetime visibly decrease before its first ordinary renewal.
    time.sleep(8)
    obs["before_renew"] = state(t, "third", "u1")
    for _ in range(2):
        g, event = advance(t, "third", "u1", g, A)
        obs["steps"].append(event)
        ss.append(state(t, "third", "u1"))
        if g is None:
            return t.record(k, False, **obs)
    obs["termination"] = close(t, "third", "u1", g)
    obs["remaining_increased"] = (
        ss[1]["remaining_rt_s"] > obs["before_renew"]["remaining_rt_s"]
    )
    obs["automatic_family_action"] = "not_measured"
    ok = (
        obs["first_read"] == 200
        and obs["ttl_s"] == 300
        and obs["before_exchange"]["a"] == 1
        and not obs["before_exchange"]["b"]
        and all(single(row, i) for i, row in enumerate(ss))
        and all(e["rs"] == 200 and e["rotated"] for e in obs["steps"])
        and obs["termination"]["http"] == 200
        and gone(obs["termination"]["after"])
    )
    t.policy.withdraw(g["identity"], t.ids["third"])
    t.record(k, ok, **obs)


def denial(t, k):
    g = authorize(t, "third", "u4")
    prior = state(t, "third", "u4")
    decline = authorize(t, "third", "u4", (B,), deny=True)
    after = state(t, "third", "u4")
    result = t.client.call(A, g["at"])
    end = close(t, "third", "u4", g)
    t.policy.withdraw(g["identity"], t.ids["third"])
    ok = (
        decline["denied"]
        and single(prior, 0)
        and single(after, 0)
        and result.status_code == 200
    )
    t.record(
        k,
        ok,
        before=prior,
        after_decline=after,
        still_a=result.status_code,
        termination=end,
        **decline,
    )


def dual(t, k):
    obs = {}
    require(gone(state(t, "third", "u4")), "prior_grant")
    ga = authorize(t, "third", "u4", (A, B), observe=obs)
    initial = state(t, "third", "u4")
    obs.update(
        first=initial, consent=ga["consent"], code_target="A", refresh_target="B"
    )
    require(
        initial["both"] == initial["unconsumed_a"] == initial["unconsumed_b"] == 1,
        "dual_approval",
    )
    gb, step = advance(t, "third", "u4", ga, B)
    obs.update(renewal=step, after=state(t, "third", "u4"))
    if gb is None:
        return t.record(k, "BLOCKED", reason="no_dual_successor", **obs)
    a = t.client.call(A, ga["at"])
    b = t.client.tool(B, gb["at"], "b2")
    ab = t.client.tool(B, ga["at"], "b2")
    ba = t.client.call(A, gb["at"])
    obs["termination"] = close(t, "third", "u4", gb)
    positive = a.status_code == 200 and answer(b, "b2")
    t.record(k, positive and step["http"] == "200" and step["only_target"], **obs)
    t.record(
        "M06a",
        positive
        and ab.status_code == ba.status_code == 401
        and not ab.content
        and not ba.content,
        own_a=a.status_code,
        own_b=b.status_code,
        a_to_b=ab.status_code,
        b_to_a=ba.status_code,
        same_approved_grant=True,
    )
    t.policy.withdraw(ga["identity"], t.ids["third"])


def readers(t, k):
    out = {}
    for n in ("chat", "cli"):
        g = t.grants[n] = authorize(t, n, "u1")
        r = t.client.tool(A, g["at"])
        low = t.client.tool(A, g["at"], execute=True)
        stats = state(t, n, "u1")
        out[n] = dict(
            consent=g["consent"],
            read=r.status_code,
            correct=answer(r, "a1"),
            write=low.status_code,
            only_a=single(stats, 0),
            type_signals=provider_evidence(g, "A5"),
        )
    a, b = t.grants["chat"], t.grants["cli"]
    t.grants["static"] = b
    same = a["claims"]["sub"] == b["claims"]["sub"]
    independent = a["claims"]["client_id"] != b["claims"]["client_id"]
    ok = all(
        x["correct"] and x["write"] == 403 and x["only_a"] and x["consent"]
        for x in out.values()
    )
    t.record(
        k,
        ok and independent and same,
        **out,
        same_actor=same,
        different_clients=independent,
        sender_proven=False,
    )


def sdk(t, k):
    old = k == "OLD-SDK"
    t.srv.RequestHandlerClass = Handler if old else SecurityHandler
    obs = {}
    try:
        g = t.grants["chat"]
        ok = sdk_check.exercise(t, g["at"], obs)
    except Exception as exc:
        while isinstance(exc, builtins.BaseExceptionGroup):
            exc = exc.exceptions[0]
        if isinstance(exc, ValidationError):
            allowed = {"cacheScope", "resultType", "ttlMs"}
            fields = sorted(
                {
                    f
                    for e in exc.errors(include_input=False)
                    if e["type"] == "missing"
                    for f in e["loc"]
                    if f in allowed
                }
            )
            return t.record(k, False, reason="sdk_schema", missing=fields, **obs)
        return t.record(k, "BLOCKED", reason=reason(exc), **obs)
    finally:
        t.srv.RequestHandlerClass = SecurityHandler
    t.record(k, ok, **obs)


def withdrawal(t, k):
    a, b = t.grants["chat"], t.grants["cli"]
    first = close(t, "chat", "u1", a)
    same = t.client.tool(A, a["at"]).status_code
    t.policy.withdraw(a["identity"], t.ids["chat"])
    rejected = t.client.tool(A, a["at"])
    other = state(t, "cli", "u1")
    good = t.client.tool(A, b["at"])
    ok = (
        first["http"] == 200
        and gone(first["after"])
        and rejected.status_code == 401
        and single(other, 0)
        and answer(good, "a1")
    )
    t.record(
        k,
        ok,
        revoked=first,
        at_before_local_event=same,
        at_after_local_event=rejected.status_code,
        other=other,
        other_read=good.status_code,
        event="manual_lab_signal",
    )


def consent(t, k):
    before = t.srv.executions
    low = authorize(t, "third", "u1")
    read = t.client.tool(A, low["at"])
    deny = t.client.tool(A, low["at"], execute=True)
    refusal = authorize(t, "third", "u1", extra=EXEC, deny=True)
    quiet = before == t.srv.executions
    g = t.grants["execute"] = authorize(t, "third", "u1", extra=EXEC)
    ok = t.client.tool(A, g["at"], execute=True)
    result = (
        answer(read, "a1")
        and deny.status_code == 403
        and quiet
        and refusal["denied"]
        and g["consent"]
        and answer(ok, "synthetic-execution-ok")
        and t.srv.executions == before + 1
    )
    t.record(
        k,
        result,
        read=read.status_code,
        initial_execute=deny.status_code,
        quiet_until_approval=quiet,
        decline=refusal["denied"],
        explicit_acceptance=g["consent"],
        execution=ok.status_code,
        count=t.srv.executions - before,
    )


def narrow(t, k):
    g = t.grants["execute"]
    require(EXEC in scope_set(g["claims"]), "initial_execute")
    nxt, event = advance(t, "third", "u1", g, A, narrow=True)
    if nxt is None:
        return t.record(k, "BLOCKED", reason="no_successor", **event)
    refused = t.client.tool(A, nxt["at"], execute=True)
    t.record(
        k,
        event["read_only"] and event["rs"] == 200 and refused.status_code == 403,
        execute_after=refused.status_code,
        **event,
    )


def manage(t, index, mode):
    who = "life" + str(index)
    g = authorize(t, "third", who)
    before = state(t, "third", who)
    require(single(before, 0) and before["sessions"] == 1, "event_baseline")
    url = "users/" + quote(g["identity"]["sub"], safe="")
    if mode == "logout":
        sessions = t.s.manage("GET", url + "/sessions").json()["sessions"]
        require(len(sessions) == 1, "session_binding")
        current = sessions[0]["payload"]
        require(current["accountId"] == g["identity"]["sub"], "session_actor")
        response = t.s.manage(
            "DELETE",
            url
            + "/sessions/"
            + quote(current["uid"], safe="")
            + "?revokeGrantsTarget=all",
        )
    elif mode == "reset":
        response = t.s.manage(
            "PATCH", url + "/password", {"password": "Lab!4" + secrets.token_hex(22)}
        )
    else:
        require(mode == "suspend", "event")
        response = t.s.manage("PATCH", url + "/is-suspended", {"isSuspended": True})
    require(response.status_code in (200, 204), "admin_event")
    after = state(t, "third", who)
    suspended = (
        mode == "suspend" and t.s.manage("GET", url).json().get("isSuspended") is True
    )
    return dict(
        before=before,
        change_http=response.status_code,
        after=after,
        account_suspended=suspended,
        provider_new_grant_attempts=0,
    )


def events(t, k):
    observations = {}
    for i, mode in enumerate(("logout", "reset", "suspend")):
        try:
            observations[mode] = manage(t, i, mode)
        except Exception as e:
            observations[mode] = {"reason": reason(e)}
    complete = all("after" in v for v in observations.values())
    t.record(
        k,
        True if complete else "BLOCKED",
        events=observations,
        observation_only=True,
        **({} if complete else {"reason": "missing_event"}),
    )
    t.record("I05", "BLOCKED", reason="store_observation_only", reference="EVENTS")
    t.record(
        "O13b", "BLOCKED", reason="no_renewal_after_suspension", reference="EVENTS"
    )


def clock_case(profiles):
    tick = [0]
    p = Policy(profiles, clock=lambda: tick[0])

    def specimen(cid):
        return dict(iss="fixture", sub="actor", client_id=cid, scope=READ)

    a, b = specimen("chat"), specimen("cli")
    for c in (a, b):
        p.bind(c, c["client_id"])
    allowed = p.allow(a, A) and p.allow(b, A)
    tick[0] = profiles["cli"]["seconds"] - 1
    near = p.allow(b, A)
    p.bind(b, "cli")
    tick[0] += 1
    stopped = not p.allow(b, A) and p.allow(a, A)
    distinct = not p.allow(a, B) and not p.allow(dict(a, client_id="other"), A)
    write = not p.allow(dict(a, scope=READ + " " + EXEC), A)
    p.withdraw(a)
    return dict(
        initial=allowed,
        before_limit=near,
        absolute_limit=stopped,
        unknown_or_other_resource_denied=distinct,
        write_denied=write,
        user_event_denied=not p.allow(a, A),
    )


def exercise(t, here, profile):
    def check(k, fn, *args):
        t.check(k, lambda key: fn(t, key, *args))

    check("IMAGE", inspect_image, here)
    check("PAIR", register, profile)
    require(hasattr(t, "policy"), "registration_needed")
    t.srv.RequestHandlerClass = SecurityHandler
    controls = clock_case(t.policy_profiles)
    t.record("CLOCK", all(controls.values()), synthetic_clock=True, **controls)
    t.record("LIMITS", "NOT RUN", reason="external_approval_missing")
    t.check("M01", t.discover)
    t.check("M02", t.discovery)
    check("BASE", start)
    check("CHAIN", chain)
    t.record(
        "O11",
        "BLOCKED",
        reason="no_automatic_family_observation",
        predecessor_submissions=0,
        reference="CHAIN",
    )
    t.record("M14", "BLOCKED", reason="ordinary_rotation_only", reference="CHAIN")
    t.record(
        "O13a", "BLOCKED", reason="no_as_recheck_after_revocation", reference="WITHDRAW"
    )
    check("DENIAL", denial)
    check("DUAL", dual)
    if "M06a" not in t.lab.results:
        t.record("M06a", "BLOCKED", reason="dual_grant_not_completed")
    for k in ("M04b", "M05a", "M05b"):
        t.record(k, "NOT RUN", reason="no_out_of_grant_requests", requests_to_as=0)
    check("READERS", readers)
    check("OLD-SDK", sdk)
    check("SDK", sdk)
    good = all(
        t.lab.results[x]["verdict"] == "PASS" for x in ("SDK", "READERS", "PAIR")
    )
    t.record(
        "M03a",
        True if good else "BLOCKED",
        reference="PAIR READERS SDK",
        **({} if good else {"reason": "incomplete_client"}),
    )
    t.check("M04a", t.audience)
    if "static" in t.grants:
        g = t.grants["static"]
        actual = t.client.call(A, g["tokens"]["id_token"]).status_code
        t.record(
            "M06b",
            "BLOCKED" if actual == 401 else False,
            local_id=actual,
            reason="no_upstream_idp",
        )
        t.check("M08", t.errors)
        t.check("M12", t.caching)
    check("WITHDRAW", withdrawal)
    check("M07", consent)
    if "execute" in t.grants:
        t.check("M09a", t.ownership)
        check("O10a", narrow)
    check("EVENTS", events)
    # Ordinary native and confidential controls share this tenant with the MCP profiles.
    recheck.initial(t)
    check("O12", recheck.dropped)
    check("I07", recheck.catalog)
    if hasattr(t, "pending"):
        t.check("M08", t.expired)
