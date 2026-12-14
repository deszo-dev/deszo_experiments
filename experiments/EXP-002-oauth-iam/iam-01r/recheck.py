"""Fresh positive controls and targeted repeat measurements. No historic verdict is copied."""

import threading
import time
from urllib.parse import urlsplit
from checks import Incomplete, Flow, Endpoint, Callback, require, status, token_json
from lab import NATIVE, RS
from scenarios import scopes, READ, EXEC, start_rs, rs
from identity import repeat, kc
from followup import ledger, dual_proof
from federation import (
    prepare_logto,
    prepare_rauthy,
    sign_in,
    logto_limit,
    rauthy_logout,
)
from stack import ALT


class RootCallback(Callback):
    def do_GET(self):
        # Root path is the registered callback on the additional client only.
        if (
            urlsplit(self.path).path == "/"
            and self.server.target.redirect == "http://127.0.0.1:8766"
        ):
            self.path = "/cb" + self.path[1:]
        super().do_GET()


def setup_port(s):
    if 8766 not in s.servers:
        srv = Endpoint(("127.0.0.1", 8766), RootCallback)
        s.servers[8766] = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()


def loopback(t):
    setup_port(t.s)
    redir = "http://127.0.0.1:8766"
    first, refused, _ = t.authorize_only(redirect=redir, extra={"client_id": ALT})
    t.lab.observed["loopback_special"] = dict(
        registered="http://127.0.0.1", actual=redir, authorize=first.status_code
    )
    if refused:
        return
    f = t.s.login(Flow(t.s, redirect=redir, extra={"client_id": ALT}))
    r = f.exchange(client_id=ALT)
    require(r.ok, "loopback_exchange_" + status(r))
    d = token_json(r)
    c = t.s.verify(d["access_token"], RS)
    user = t.s.verify(d["id_token"], ALT, f.nonce)
    ok = c["sub"] == user["sub"] and READ in scopes(c)
    t.lab.observed["loopback_special"] = dict(
        registered="http://127.0.0.1",
        actual=redir,
        exchange=r.status_code,
        identity_and_scope=ok,
        rs=rs(t.s, d["access_token"], "a1") if ok and t.s.actors else None,
    )
    print("special_registration", ok, flush=True)


def alternate(t, k):
    setup_port(t.s)
    if t.arm == "A1":
        try:
            loopback(t)
        except Exception as e:
            t.lab.observed.setdefault("loopback_special", {})["blocked"] = type(
                e
            ).__name__
    alt = NATIVE.replace("8765", "8766")
    response, refused, _ = t.authorize_only(redirect=alt)
    obs = dict(
        exact_registration=True,
        alternate_port=8766,
        authorize=response.status_code,
        different_host="not_sent",
    )
    if refused:
        return t.record(k, False, **obs, port_accepted=False)
    flow = t.s.login(Flow(t.s, redirect=alt))
    reply = flow.exchange()
    require(reply.ok, "loopback_exchange_" + status(reply))
    c = t.s.verify(reply.json()["access_token"], RS)
    require(READ in scopes(c), "read_scope")
    t.record(
        k,
        "BLOCKED",
        **obs,
        port_accepted=True,
        exchange=reply.status_code,
        rs=rs(t.s, reply.json()["access_token"], "a1"),
        reason="port_only",
    )


def web(t, k):
    f, d = t.s.fresh("web")
    a = t.s.verify(d["access_token"], RS)
    user = t.s.verify(d["id_token"], t.lab.clients["web"], f.nonce)
    require(a["sub"] == user["sub"] and READ in scopes(a), "web_identity_or_scope")
    native = t.good.get("native")
    if native:
        require(
            a["sub"] == t.s.verify(native[1]["access_token"], RS)["sub"],
            "different_native_subject",
        )
    t.s.actors[(a["iss"], ("user", a["sub"]))] = "u1"
    t.good["web"] = (f, d)
    code = rs(t.s, d["access_token"], "a1")
    t.record(
        k,
        "BLOCKED" if code == 200 else False,
        reason="positive_control_only",
        confidential=t.lab.observed["confidential_registration"],
        exchange=200,
        signature_and_identity=True,
        read=True,
        rs=code,
    )


def initial(t):
    start_rs(t.s, Endpoint)
    t.check("O01", t.positive, "native")
    t.check("O02", lambda k: web(t, k))
    if t.arm == "A6":
        for case in ("O10a", "O11", "O12"):
            t.prepared[case] = t.s.fresh(
                scope=t.lab.scope + (" " + EXEC if case == "O10a" else "")
            )[1]
    t.check("O09a", t.machine)
    t.check("O07a", t.callback)
    t.check("O07b", t.callback)
    t.check("I04", t.id_token)
    t.check("I06", t.browser)
    if t.arm == "A5":
        t.check("O16", lambda k: logto_limit(t, k))
    else:
        t.check("O16", t.query)
    t.check("O06b", lambda k: alternate(t, k))
    t.check("O14", t.issuer)
    t.check("O15a", t.compat)
    t.record(
        "O15b",
        "BLOCKED",
        reason="positive_control_only",
        legacy_exact="native" in t.good,
    )


def lifecycle(t, k):
    """Follow only the current, authorized successor. Never resubmit a predecessor."""
    d = t.grant(k)
    c = t.s.verify(d["access_token"], RS)
    initial = d
    events = []
    snapshots = {"initial": session_snapshot(t, c, initial)}
    for i in range(2):
        if t.arm == "A6" and i:
            for case in ("O13a", "O13b"):
                t.prepared[case] = t.s.fresh()[1]
            time.sleep(max(0, min(155, c["exp"] - 149 - time.time())))
        r = t.rt(d)
        new = token_json(r)
        step = {
            "http": status(r),
            "access": bool(new.get("access_token")),
            "successor": bool(new.get("refresh_token")),
        }
        events.append(step)
        if not all((r.ok, step["access"], step["successor"])):
            return t.record(k, "BLOCKED", steps=events, reason="incomplete_renewal")
        latest = t.s.verify(new["access_token"], RS)
        step.update(
            rotated=new["refresh_token"] != d["refresh_token"],
            same_subject=c["sub"] == latest["sub"],
            scope_bound=READ in scopes(latest) and scopes(latest) <= scopes(c),
            rs=rs(t.s, new["access_token"], "a1"),
        )
        if not all(
            (
                step["rotated"],
                step["same_subject"],
                step["scope_bound"],
                step["rs"] == 200,
            )
        ):
            return t.record(k, False, steps=events)
        d, c = new, latest
    snapshots["after_successors"] = session_snapshot(t, c, initial)
    endpoint = t.s.md.get("revocation_endpoint")
    revoked = None
    if endpoint:
        revoke = t.lab.call(
            "POST",
            endpoint,
            data=dict(
                client_id=t.lab.clients["native"],
                token_type_hint="refresh_token",
                token=d["refresh_token"],
            ),
        )
        revoked = revoke.status_code
        snapshots["after_explicit_revocation"] = session_snapshot(t, c, initial)
    t.record(
        k,
        "BLOCKED",
        steps=events,
        explicit_revoke=revoked,
        session_references=snapshots,
        reason="family_and_grant_after_reuse_unmeasured",
    )


def federation(t, k):
    if t.arm == "A1":
        return repeat(t, k)
    (prepare_logto if t.arm == "A5" else prepare_rauthy)(t)
    first = sign_in(t, "alpha", "u1")
    require(first, "no_first_login")
    t.broker = {first: "u1"}
    second = sign_in(t, "alpha", "u1")
    t.record(k, first == second, stable=first == second, upstream="alpha")


def catalog(t, k):
    """Authorized readback, without attempting administrative writes as a normal user."""
    if t.arm == "A1":
        endpoints = ["clients", "users", "client-scopes", "roles", "admin-events"]
        rows = {p: kc(t, "GET", p) for p in endpoints}
    elif t.arm == "A5":
        endpoints = ["applications", "users", "resources", "roles", "logs"]
        rows = {p: t.s.manage("GET", p) for p in endpoints}
    else:
        from federation import rauthy_api

        endpoints = ["clients", "users", "scopes", "roles"]
        rows = {p: rauthy_api(t, "GET", p) for p in endpoints}
    audit = {}
    if t.arm == "A5":
        response = t.s.manage("GET", "logs?page_size=100")
        audit["logs_http"] = response.status_code
        if response.ok and isinstance(response.json(), list):
            audit["events_inspected"] = len(response.json())
            audit["management_keys"] = sum(
                "management" in row.get("key", "").lower() for row in response.json()
            )
    t.record(
        k,
        "BLOCKED",
        reason="authorized_readback_only",
        audit=audit,
        status={k: r.status_code for k, r in rows.items()},
        nonempty={k: bool(r.ok and r.content and r.json()) for k, r in rows.items()},
    )


def remaining(t):
    t.check("I01", lambda k: federation(t, k))
    t.check("I07", lambda k: catalog(t, k))
    t.check("O10a", t.refresh_scope)
    t.check("O12", lambda k: dropped(t, k))
    t.check("O11", lambda k: lifecycle(t, k))
    if t.arm == "A1":
        t.check("I03", lambda k: dual_proof(t, k))
        t.check("I05", lambda k: ledger(t, k))
    elif t.arm == "A5":
        t.check("I05", lambda k: logto_sessions(t, k))
    elif t.arm == "A6":
        t.check("I05", lambda k: rauthy_logout(t, k))
    t.check("I02", lambda k: changed_email(t, k))
    t.check("O13a", t.revoke)
    t.check("O13b", t.disable)
    t.finish_expiry()


def dropped(t, k):
    """One real request. The client discards the reply, then restarts interactive authorization."""
    from controls import Renewal

    d = t.grant(k)
    old = t.s.verify(d["access_token"], RS)
    state = Renewal()
    # Two local consumers race for admission. Only the winner can request renewal.
    from concurrent.futures import ThreadPoolExecutor

    gate = threading.Barrier(2)

    def reserve(_):
        gate.wait(timeout=10)
        return state.renew(0)

    with ThreadPoolExecutor(max_workers=2) as workers:
        choices = sorted(workers.map(reserve, range(2)))
    require(
        choices == ["already_updated", "updated"] and state.calls == 1,
        "client_coordination",
    )
    response = t.rt(d)
    code = status(response)
    require(
        response.ok and token_json(response).get("access_token"), "no_success_to_drop"
    )
    del response, d
    state.relogin = True
    require(state.renew(0) == "login" and state.calls == 1, "unexpected_dispatch")
    _, fresh = t.s.fresh()
    c = t.s.verify(fresh["access_token"], RS)
    ok = c["sub"] == old["sub"] and scopes(c) <= scopes(old) and READ in scopes(c)
    read = rs(t.s, fresh["access_token"], "a1") if ok else None
    t.record(
        k,
        "BLOCKED" if ok and read == 200 else False,
        discarded=code,
        old_retries=0,
        local_consumers=2,
        provider_requests=state.calls,
        interactive_restart=True,
        same_subject_and_scopes=ok,
        rs=read,
        reason="no_concurrent_requests_to_provider",
    )


def logto_sessions(t, k):
    from sessions import transition

    rows = {}
    for n, mode in enumerate(("logout", "consent", "reset", "disable")):
        row = rows[mode] = {}
        try:
            transition(t.s, mode, "life" + str(n), row)
        except Exception as e:
            row["reason"] = str(e) if isinstance(e, Incomplete) else type(e).__name__
    required = [rows[key] for key in ("logout", "consent", "disable")]
    failed = any(x.get("issued") for x in required)
    ok = (
        all("reason" not in item for item in rows.values())
        and rows["logout"]["after"] == 0
        and all(x.get("refused") for x in required)
    )
    t.record(
        k,
        False if failed else True if ok else "BLOCKED",
        transitions=rows,
        reset="observation_only_per_product_policy",
        logout_target="all",
    )


def session_reference(t, claims, initial):
    """Read administrative evidence as context only. A session reference is not an active grant."""
    from urllib.parse import quote
    from federation import rauthy_api

    client = t.lab.clients["native"]
    sub = claims["sub"]
    sid = claims.get("sid")
    if not sid and initial.get("id_token"):
        user = t.s.verify(initial["id_token"], client)
        require(user["sub"] == sub, "initial_subject")
        sid = user.get("sid")
    url = "users/" + quote(sub, safe="") + "/sessions"
    if t.arm == "A1":
        r = kc(t, "GET", url)
        require(r.ok, "no_session_readback")
        rows = [
            (row.get("id"), client in row.get("clients", {}).values())
            for row in r.json()
        ]
        kind = "client_session"
    elif t.arm == "A5":
        r = t.s.manage("GET", url)
        require(r.ok, "no_session_readback")
        rows = []
        for item in r.json()["sessions"]:
            data = item["payload"]
            if data["accountId"] == sub:
                link = data.get("authorizations", {}).get(client, {})
                rows.append((link.get("sid"), bool(link.get("grantId"))))
        kind = "session_grant_reference"
    else:
        r = rauthy_api(t, "GET", "sessions")
        require(r.ok, "no_session_readback")
        rows = [(v.get("id"), None) for v in r.json() if v.get("user_id") == sub]
        kind = "user_session_only"
    same = [ref for key, ref in rows if sid and key == sid]
    return dict(
        source=kind,
        visible=len(rows),
        locator=bool(sid),
        exact_session=bool(same) if sid else None,
        linked=same[0] if len(same) == 1 else None,
    )


def session_snapshot(t, claims, d):
    try:
        return session_reference(t, claims, d)
    except Exception as exc:
        return dict(unavailable=type(exc).__name__)


def changed_email(t, k):
    """Exercise a normal profile edit for one already authenticated synthetic identity."""
    from identity import external

    require(hasattr(t, "broker"), "initial_mapping_missing")
    r = kc(t, "GET", "users?username=ext-u1&exact=true", up="alpha")
    require(r.ok and len(r.json()) == 1, "upstream_admin_read")
    user = "users/" + r.json()[0]["id"]
    changed = kc(
        t, "PUT", user, dict(email="moved@example.test", emailVerified=True), up="alpha"
    )
    require(
        changed.ok
        and kc(t, "GET", user, up="alpha").json().get("email") == "moved@example.test",
        "profile_edit_unconfirmed",
    )
    login = external if t.arm == "A1" else sign_in
    again = login(t, "alpha", "u1")
    require(again, "no_repeat")
    stable = again in t.broker
    t.record(
        k,
        "BLOCKED" if stable else False,
        stable_after_change=stable,
        reason="single_identity_control_only",
    )
