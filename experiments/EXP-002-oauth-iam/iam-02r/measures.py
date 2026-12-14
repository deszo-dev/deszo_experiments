"""Compare paired, authorized grants against our local HTTPS MCP fixtures."""

import time
from checks import require, token_json, status
from identity import kc
from transport import A, B, READ, EXEC, ADMIN, DOCUMENT, scope_set
from probes import metadata_ok, answer
import recheck
import partners
from purpose import PurposeValidator, client_bound, audience, provider_evidence


def settings(t, k):
    realm = kc(t, "GET", "")
    clients = kc(t, "GET", "clients")
    require(realm.ok and clients.ok, "administrative_readback")
    d = realm.json()
    public = {
        x["clientId"]: x
        for x in clients.json()
        if x["clientId"] in ("lab-native", t.lab.mcp)
    }
    checks = dict(
        two_clients=len(public) == 2,
        public_code=all(
            x.get("publicClient") and x.get("standardFlowEnabled")
            for x in public.values()
        ),
        s256=all(
            x.get("attributes", {}).get("pkce.code.challenge.method") == "S256"
            for x in public.values()
        ),
        implicit_off=all(
            x.get("implicitFlowEnabled") is False for x in public.values()
        ),
        password_flow_off=all(
            x.get("directAccessGrantsEnabled") is False for x in public.values()
        ),
        rotation=d.get("revokeRefreshToken") is True,
        zero_reuse=d.get("refreshTokenMaxReuse") == 0,
    )
    t.record(k, all(checks.values()), **checks, readback_only=True)


def register(t, k):
    t.ids.update(partners.provision(t))
    obs = t.lab.observed["native_pair"]
    p = obs["permissions"]
    t.record(
        k,
        obs["same_refresh_settings"]
        and p["post"] in (200, 201, 204)
        and p["exact"]
        and p["assigned"] == 3,
        **obs,
    )


def tenant(t, k):
    obs = partners.enable(t, t.ids)
    p = obs["permissions"]
    ok = (
        obs["enabled"] is True
        and not obs["advertised_before"]
        and obs["advertised_after"]
        and obs["reset"] in (200, 204)
        and obs["reset_enabled"] is False
        and not obs["advertised_reset"]
        and obs["same_endpoints"]
        and p["exact"]
        and p["assigned"] == 3
        and p["post"] in (200, 201, 204)
    )
    t.record(k, ok, **obs)


def document(t, k):
    doc = t.client.get(DOCUMENT)
    t.record(
        k,
        doc.ok and metadata_ok(doc.json()),
        http=doc.status_code,
        local_only=True,
        as_fetch=False,
    )


def authorize(t, mode, who, uri, extra=""):
    cid = t.ids[mode]
    if t.arm == "A5":
        g = partners.login(t, t.ids, mode, who, uri, extra)
    else:
        g = t.s.request_grant(who, uri, extra)
    raw = g["tokens"]["access_token"]
    c = t.s.verify(raw, uri)
    require(
        c["sub"] == g["identity"]["sub"] and client_bound(c, {cid}), "subject_or_client"
    )
    require(
        scope_set(c) & {READ, EXEC, ADMIN} == ({READ, extra} if extra else {READ}),
        "scopes",
    )
    t.srv.bindings.bind(g["identity"], who)
    g.update(claims=c, at=raw)
    return g


def single(t, k, mode):
    g = authorize(t, mode, "u1", A)
    t.grants[mode] = g
    r = t.client.tool(A, g["at"])
    t.record(
        k,
        answer(r, "a1") and g["consent"] == (mode == "third"),
        consent=g["consent"],
        read_http=r.status_code,
        read_result=answer(r, "a1"),
        refresh_issued=bool(g["tokens"].get("refresh_token")),
        s256=True,
        exact_identity=True,
    )


def purpose(t, k, mode):
    if mode not in t.grants:
        t.grants[mode] = authorize(t, mode, "u1", A)
    g = t.grants[mode]
    typ = provider_evidence(g, t.arm)
    at = t.client.tool(A, g["at"])
    identity = t.client.call(A, g["tokens"]["id_token"])
    ok = (
        typ["access"]["rule"] != "reject"
        and typ["identity"]["rule"] == "reject"
        and answer(at, "a1")
        and identity.status_code == 401
        and not identity.content
    )
    t.record(
        k,
        ok,
        mode=mode,
        verified_separately=True,
        purpose_uses_aud=False,
        purpose_uses_scope=False,
        access_http=at.status_code,
        identity_http=identity.status_code,
        **typ,
    )


def choice(t, k):
    g = t.grants["third"]
    count = t.srv.executions
    early = t.client.tool(A, g["at"], execute=True)
    require(early.status_code == 403 and t.srv.executions == count, "pre_consent")
    denial = partners.login(t, t.ids, "third", "u1", A, EXEC, deny=True)
    refused = t.srv.executions == count
    allow = authorize(t, "third", "u1", A, EXEC)
    same = allow["claims"]["sub"] == g["claims"]["sub"]
    after = t.client.tool(A, allow["at"], execute=True)
    ok = (
        denial["denied"]
        and refused
        and same
        and allow["consent"]
        and answer(after, "synthetic-execution-ok")
        and t.srv.executions - count == 1
    )
    t.record(
        k,
        ok,
        read_only_execute=early.status_code,
        declined_without_code=denial["denied"],
        decline_screen=denial["consent"],
        no_execution_on_decline=refused,
        approval_screen=allow["consent"],
        same_user=same,
        execute_granted=EXEC in scope_set(allow["claims"]),
        after_approval=after.status_code,
        executions=t.srv.executions - count,
    )


def isolation(t, k, mode):
    ga = authorize(t, mode, "u4", A)
    gb = authorize(t, mode, "u4", B)
    require(ga["claims"]["sub"] == gb["claims"]["sub"], "actor_mismatch")
    t.pair = {A: ga, B: gb}
    a = t.client.call(A, ga["at"])
    b = t.client.tool(B, gb["at"], "b2")
    require(answer(b, "b2") and a.status_code == 200, "positive_controls")
    ab = t.client.tool(B, ga["at"], "b2")
    ba = t.client.call(A, gb["at"])
    different = ga["at"] != gb["at"]
    ok = (
        different
        and ab.status_code == ba.status_code == 401
        and not ab.content
        and not ba.content
    )
    t.record(
        k,
        ok,
        mode=mode,
        same_actor_client_read=True,
        consent_a=ga["consent"],
        consent_b=gb["consent"],
        list_a=a.status_code,
        own_b=b.status_code,
        a_to_b=ab.status_code,
        b_to_a=ba.status_code,
        empty_rejections=not ab.content and not ba.content,
        distinct=different,
        a=audience(ga["claims"], t.ids[mode], A),
        b=audience(gb["claims"], t.ids[mode], B),
    )


def follow_current(t, cid, uri, d, c):
    """Continue a successful Logto renewal once and explicitly end this synthetic grant."""
    previous = d.pop("refresh_token")
    r = t.s.token(
        "native",
        client_id=cid,
        grant_type="refresh_token",
        refresh_token=previous,
        resource=uri,
    )
    nxt = token_json(r)
    out = dict(
        response=status(r),
        rotated=bool(nxt.get("refresh_token") and nxt["refresh_token"] != previous),
    )
    del previous
    if not r.ok or not nxt.get("access_token"):
        return out
    raw = nxt["access_token"]
    fresh = t.srv.validator[uri].check(raw, uri)
    out.update(
        bound=fresh["sub"] == c["sub"]
        and client_bound(fresh, {cid})
        and scope_set(fresh) <= scope_set(c),
        own=t.client.call(uri, raw).status_code,
        audience=audience(fresh, cid, uri),
    )
    if out["rotated"] and t.s.md.get("revocation_endpoint"):
        out["explicit_revoke"] = t.lab.call(
            "POST",
            t.s.md["revocation_endpoint"],
            data=dict(
                client_id=cid,
                token_type_hint="refresh_token",
                token=nxt.pop("refresh_token"),
            ),
        ).status_code
    return out


def renewal(t, k, mode, uri):
    g = t.pair[uri]
    cid = t.ids[mode]
    previous = g["tokens"].pop("refresh_token", None)
    require(previous, "no_refresh_issued")
    if t.arm == "A6":
        time.sleep(max(0, min(155, g["claims"]["exp"] - 149 - time.time())))
    r = t.s.token(
        "native",
        client_id=cid,
        grant_type="refresh_token",
        refresh_token=previous,
        resource=uri,
    )
    d = token_json(r)
    if not r.ok or not d.get("access_token"):
        return t.record(k, "BLOCKED", response=status(r), reason="no_fresh_access")
    rotated = bool(d.get("refresh_token") and d["refresh_token"] != previous)
    del previous
    raw = d["access_token"]
    c = t.s.verify(raw, uri)
    info = audience(c, cid, uri)
    same = (
        c["sub"] == g["claims"]["sub"]
        and client_bound(c, {cid})
        and READ in scope_set(c)
        and scope_set(c) <= scope_set(g["claims"])
    )
    own = t.client.call(A, raw) if uri == A else t.client.tool(B, raw, "b2")
    other = t.client.tool(B, raw, "b2") if uri == A else t.client.call(A, raw)
    ok = (
        same
        and (own.status_code == 200 if uri == A else answer(own, "b2"))
        and other.status_code == 401
        and not other.content
    )
    more = {}
    if t.arm == "A5" and ok and rotated and uri == B:
        more = follow_current(t, cid, uri, d, c)
    t.record(
        k,
        ok,
        successor=more,
        response=status(r),
        same_resource_request=True,
        same_subject_client_bounded_scope=same,
        rotated=rotated,
        own=own.status_code,
        other=other.status_code,
        empty_rejection=not other.content,
        audience=info,
    )


def semantic(t, k, mode):
    initial = {
        n: audience(t.pair[uri]["claims"], t.ids[mode], uri)
        for n, uri in [("a", A), ("b", B)]
    }
    if k == "SINGLETON":
        return t.record(
            k, initial["a"]["only_target"], **initial, profile_rule="M04a_exact_A"
        )
    fresh = {n: t.lab.results["RENEW-" + n.upper()]["audience"] for n in initial}
    exact = all(
        t.lab.results[k]["verdict"] == "PASS"
        for k in ("RENEW-A", "RENEW-B", "ISOLATION")
    ) and all(
        info["exact_target_and_client"]
        and not info["other_api"]
        and not info["unexpected"]
        for info in [*initial.values(), *fresh.values()]
    )
    t.record(
        k,
        exact,
        initial=initial,
        renewed=fresh,
        client_confirmed_in_signed_claims=True,
        default_audience_absent=True,
    )


def measure(t):
    mode = "third" if t.arm == "A5" else "static"
    t.ids = {"static": t.lab.mcp}
    t.pair = {}

    def check(k, fn, *args):
        t.check(k, lambda key: fn(t, key, *args))

    if t.arm == "A1":
        check("SETTINGS", settings)
        recheck.initial(t)
    if t.arm == "A5":
        check("PAIR", register)
    clients = {v for k, v in t.ids.items() if k in ("first", "third", "static")}
    t.srv.validator = {
        uri: PurposeValidator(v, t.arm, clients) for uri, v in t.srv.validator.items()
    }
    if t.arm == "A5":
        check("FIRST", single, "first")
        check("THIRD", single, "third")
        check("CHOICE", choice)
    check("PURPOSE", purpose, mode)
    check("ISOLATION", isolation, mode)
    for name, uri in (("A", A), ("B", B)):
        check("RENEW-" + name, renewal, mode, uri)
    t.record(
        "FAMILY",
        "BLOCKED",
        reason="family_invalidation_unmeasured",
        predecessor_retries=0,
    )
    for k in ("M04b", "M05a", "M05b"):
        t.record(k, "NOT RUN", reason="as_negative_not_sampled", as_requests=0)
    if t.arm == "A6":
        for k in ("SINGLETON", "SEMANTIC"):
            check(k, semantic, mode)
    if t.arm == "A5":
        check("TENANT", tenant)
        check("DOCUMENT", document)
        t.record(
            "DYNAMIC",
            "BLOCKED",
            reason="no_public_metadata_origin",
            as_fetch_observed=False,
            authorization_requests=0,
        )
    if t.arm == "A1":
        recheck.remaining(t)
