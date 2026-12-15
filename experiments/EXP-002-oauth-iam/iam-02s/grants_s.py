"""Synthetic public clients. Exchange only for the approved resource of the current login."""

from urllib.parse import urlencode
import re
from checks import Flow, require, status, token_json
from controls import valid_exchange
from lab import NATIVE
from transport import A, B, READ, EXEC, ADMIN, CB, scope_set
from purpose import client_bound, audience
from ledger_s import state
import partners


def add_reader(t, mode):
    require(mode in ("chat", "cli"), "reader_mode")
    callback = CB if mode == "chat" else NATIVE
    r = t.s.manage(
        "POST",
        "applications",
        dict(
            name="Synthetic " + mode,
            type="Native",
            isThirdParty=True,
            oidcClientMetadata=dict(redirectUris=[callback], postLogoutRedirectUris=[]),
            customClientMetadata=dict(
                refreshTokenTtlInDays=1,
                rotateRefreshToken=True,
                alwaysIssueRefreshToken=True,
            ),
        ),
    )
    require(r.ok, "registration_" + status(r))
    cid = token_json(r)["id"]
    app = t.s.manage("GET", "applications/" + cid).json()
    scope = t.lab.created["read"]["id"]
    rights = partners.rights(t, "applications/" + cid + "/user-consent-scopes", [scope])
    t.ids[mode] = cid
    meta = app["customClientMetadata"]
    return dict(
        native=app["type"] == "Native",
        external=app["isThirdParty"],
        callback=app["oidcClientMetadata"]["redirectUris"] == [callback],
        read_only=rights["exact"]
        and rights["assigned"] == 1
        and rights["user_permissions"] == 0,
        rotates=meta["rotateRefreshToken"],
        rt_days=meta["refreshTokenTtlInDays"],
    )


def verified(t, cid, who, d, uri, subject, extra=""):
    raw = d["access_token"]
    c = t.s.verify(raw, uri)
    require(
        client_bound(c, {cid})
        and c["sub"] == subject
        and c["sub"] == t.lab.created[who]["id"],
        "binding",
    )
    rights = scope_set(c) & {READ, EXEC, ADMIN}
    require(
        rights == ({READ, extra} if extra else {READ})
        and audience(c, cid, uri)["only_target"],
        "rights",
    )
    return c


def authorize(t, mode, who, targets=(A,), extra="", deny=False, observe=None):
    require(targets in ((A,), (B,), (A, B)) and extra in ("", EXEC), "local_scope")
    require(
        mode in ("first", "third") or (targets == (A,) and not extra), "reader_only"
    )
    cid = t.ids[mode]
    cb = NATIVE if mode == "cli" else CB
    primary = targets[0]
    s = t.s
    f = Flow(
        s,
        "native",
        redirect=cb,
        extra={"client_id": cid, "resource": primary},
        scope=t.lab.scope + (" " + extra if extra else ""),
    )
    if len(targets) > 1:
        f.url += "&" + urlencode({"resource": B})
    ctx = s.context()
    seen = False
    try:
        ctx.set_default_timeout(55000)
        page = ctx.new_page()
        page.goto(s.endpoint(f), wait_until="domcontentloaded", timeout=60000)
        if not f.callback:
            s.signin(page, f, who)
        if not f.callback:
            page.wait_for_function(
                """() => location.pathname === '/done' ||
                (/authorize/i.test(document.body.innerText) && /cancel/i.test(document.body.innerText))""",
                timeout=50000,
            )
        if not f.callback:
            yes = page.get_by_text(re.compile("^authorize$", re.I))
            no = page.get_by_text(re.compile("^cancel$", re.I))
            require(
                yes.count() == no.count() == 1 and yes.is_visible() and no.is_visible(),
                "choice_controls",
            )
            seen = True
            (no if deny else yes).click()
        if not f.callback:
            page.wait_for_url("**/done", timeout=45000)
        if deny:
            return dict(
                consent=seen,
                denied=seen
                and f.callback.get("error") == "access_denied"
                and "code" not in f.callback,
            )
        require(mode == "first" or seen, "no_explicit_consent")
        require(
            "code" in f.callback
            and valid_exchange(False, False, cb, f.redirect, f.secret),
            "exchange_control",
        )
        if observe is not None or len(targets) > 1:
            check = state(t, mode, who)
            if observe is not None:
                observe["before_exchange"] = check
            require(
                check["grants"] > 0 and check["a" if primary == A else "b"] > 0,
                "no_target_grant",
            )
            if len(targets) > 1:
                require(
                    check["both"] == 1 and check["other"] == 0, "dual_grant_unconfirmed"
                )
        r = f.exchange(client_id=cid, resource=primary)
        require(r.ok, "exchange_" + status(r))
        d = token_json(r)
        identity = s.verify(d["id_token"], cid, f.nonce)
        if who.startswith("life"):
            details = s.manage("GET", "users/" + identity["sub"])
            require(
                details.ok and details.json()["username"] == "lab" + who,
                "synthetic_actor",
            )
            t.lab.created[who] = {"id": identity["sub"]}
        c = verified(t, cid, who, d, primary, identity["sub"], extra)
        if not who.startswith("life"):
            t.srv.bindings.bind(identity, who)
            t.policy.bind(identity, cid)
        return dict(
            tokens=d,
            identity=identity,
            consent=seen,
            claims=c,
            at=d["access_token"],
            primary=primary,
            targets=targets,
        )
    finally:
        ctx.close()


def close(t, mode, who, g):
    r = t.lab.call(
        "POST",
        t.s.md["revocation_endpoint"],
        data=dict(
            client_id=t.ids[mode],
            token_type_hint="refresh_token",
            token=g["tokens"].pop("refresh_token"),
        ),
    )
    return {"http": r.status_code, "after": state(t, mode, who)}


def advance(t, mode, who, g, uri, *, narrow=False):
    """One normal renewal with a fresh RT. Additional target only under confirmed dual consent."""
    require(uri in g["targets"], "consent_required")
    if uri != g["primary"]:
        st = state(t, mode, who)
        require(
            g["targets"] == (A, B)
            and st["grants"]
            == st["both"]
            == st["unused_rows"]
            == st["unconsumed_a"]
            == st["unconsumed_b"]
            == 1
            and not st["other"],
            "need_dual_approval",
        )
    prior = g["tokens"].pop("refresh_token")
    cid = t.ids[mode]
    r = t.s.token(
        "native",
        grant_type="refresh_token",
        client_id=cid,
        refresh_token=prior,
        resource=uri,
        **({"scope": READ} if narrow else {}),
    )
    d = token_json(r)
    rotated = bool(d.get("refresh_token") and d["refresh_token"] != prior)
    del prior
    out = dict(http=status(r), issued=bool(d.get("access_token")), rotated=rotated)
    if not r.ok or not out["issued"]:
        return None, out
    c = verified(t, cid, who, d, uri, g["identity"]["sub"])
    raw = d["access_token"]
    out.update(
        same_actor_client=True,
        only_target=True,
        ttl_s=c["exp"] - c["iat"],
        read_only=scope_set(c) & {READ, EXEC, ADMIN} == {READ},
        rs=t.client.call(uri, raw).status_code,
    )
    if not rotated:
        return None, out
    return dict(
        tokens=d, at=raw, claims=c, identity=g["identity"], primary=uri, targets=(uri,)
    ), out
