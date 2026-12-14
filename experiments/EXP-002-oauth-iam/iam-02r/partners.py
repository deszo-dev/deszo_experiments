"""Logto OSS native registrations and tenant CIMD settings in an ephemeral local deployment."""

import time
import re
from checks import Flow, Incomplete, require, status, token_json
from transport import A, B, CB, READ, EXEC
from controls import valid_exchange, bound


def rights(t, path, ids):
    r = t.s.manage("POST", path, {"resourceScopes": ids})
    back = t.s.manage("GET", path)
    data = token_json(back)
    groups = data.get("resourceScopes", [])
    assigned = {s["id"] for row in groups for s in row.get("scopes", [])}
    return dict(
        post=r.status_code,
        readback=back.status_code,
        requested=len(ids),
        assigned=len(assigned),
        exact=set(ids) == assigned,
        user_permissions=len(data.get("userScopes", [])),
    )


def provision(t):
    lab = t.lab

    def get(path):
        r = t.s.manage("GET", path)
        require(r.ok, "admin_read_" + status(r))
        return r.json()

    # First-party control supplied by the frozen 0.1.2 bootstrap.
    first = get("applications/" + lab.mcp)
    require(
        first.get("isThirdParty") is False and first["type"] == "Native",
        "first_control",
    )
    resources = {
        r["indicator"]: r["id"]
        for r in get("resources")
        if r.get("indicator") in (A, B)
    }
    scope_ids = []
    for uri, labels in [(A, {READ, EXEC}), (B, {READ})]:
        items = get("resources/" + resources[uri] + "/scopes")
        matches = [s["id"] for s in items if s["name"] in labels]
        require(len(matches) == len(labels), "api_scope_catalog")
        scope_ids.extend(matches)
    config = dict(
        refreshTokenTtlInDays=1, rotateRefreshToken=True, alwaysIssueRefreshToken=True
    )
    r = t.s.manage(
        "POST",
        "applications",
        dict(
            name="Lab External MCP",
            type="Native",
            isThirdParty=True,
            oidcClientMetadata=dict(redirectUris=[CB], postLogoutRedirectUris=[]),
            customClientMetadata=config,
        ),
    )
    obs = lab.observed["native_pair"] = dict(
        first_is_third=False, third_create=r.status_code
    )
    require(r.ok, "third_party_" + status(r))
    cid = r.json()["id"]
    app = get("applications/" + cid)
    obs.update(
        third_is_third=app["isThirdParty"],
        both_native=app["type"] == first["type"] == "Native",
        exact_callback=first["oidcClientMetadata"]["redirectUris"]
        == app["oidcClientMetadata"]["redirectUris"]
        == [CB],
        same_refresh_settings=all(
            first["customClientMetadata"].get(k)
            == app["customClientMetadata"].get(k)
            == v
            for k, v in config.items()
        ),
        different_registrations=cid != lab.mcp,
    )
    require(
        obs["third_is_third"]
        and obs["both_native"]
        and obs["exact_callback"]
        and cid != lab.mcp,
        "registration_pair",
    )
    obs["permissions"] = rights(
        t, "applications/" + cid + "/user-consent-scopes", scope_ids
    )
    return dict(first=lab.mcp, third=cid, scope_ids=scope_ids)


def enable(t, clients):
    path = "configs/cimd"

    def get():
        return t.s.manage("GET", path)

    before = get()
    obs = t.lab.observed["dynamic"] = dict(
        read=before.status_code,
        initial=token_json(before).get("enabled"),
        advertised_before=t.s.md.get("client_id_metadata_document_supported") is True,
    )
    require(before.ok, "config_read_" + status(before))
    r = t.s.manage("PATCH", path, {"enabled": True})
    after = get()
    obs.update(
        change=r.status_code,
        readback=after.status_code,
        enabled=token_json(after).get("enabled"),
    )
    require(r.ok and obs["enabled"] is True, "enable_" + status(r))
    obs["permissions"] = rights(t, "cimd/user-consent-scopes", clients["scope_ids"])
    for _ in range(6):
        md = t.lab.call("GET", t.lab.discovery).json()
        require(md.get("issuer") == t.lab.issuer, "issuer_changed")
        if md.get("client_id_metadata_document_supported") is True:
            break
        time.sleep(1)
    obs.update(
        advertised_after=md.get("client_id_metadata_document_supported") is True,
        same_endpoints=all(
            md[k] == t.s.md[k]
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")
        ),
    )
    # Reverse the one setting while retaining the same client limits and network.
    require(obs["initial"] is False, "not_clean_tenant")
    reset = t.s.manage("PATCH", path, {"enabled": False})
    check = get()
    for _ in range(8):
        restored = t.lab.call("GET", t.lab.discovery).json()
        require(restored.get("issuer") == t.lab.issuer, "issuer_changed")
        if restored.get("client_id_metadata_document_supported") is not True:
            break
        time.sleep(1)
    obs.update(
        reset=reset.status_code,
        reset_enabled=token_json(check).get("enabled"),
        advertised_reset=restored.get("client_id_metadata_document_supported") is True,
    )
    t.s.md = restored
    return obs


def login(t, clients, mode, user, uri, extra="", deny=False):
    require(uri in (A, B) and extra in ("", EXEC), "requested_scope")
    s = t.s
    cid = clients[mode]
    f = Flow(
        s,
        "native",
        redirect=CB,
        extra={"client_id": cid, "resource": uri},
        scope=t.lab.scope + (" " + extra if extra else ""),
    )
    ctx = s.context()
    seen = False
    try:
        ctx.set_default_timeout(45000)
        page = ctx.new_page()
        page.goto(s.endpoint(f), wait_until="domcontentloaded", timeout=60000)
        if not f.callback:
            s.signin(page, f, user)
        if not f.callback:
            page.wait_for_function(
                """() => location.pathname === '/done' ||
                (/authorize/i.test(document.body.innerText) && /cancel/i.test(document.body.innerText))""",
                timeout=45000,
            )
        if not f.callback:
            accept = page.get_by_text(re.compile("^authorize$", re.I))
            refuse = page.get_by_text(re.compile("^cancel$", re.I))
            require(
                accept.count() == refuse.count() == 1
                and accept.is_visible()
                and refuse.is_visible(),
                "consent_controls",
            )
            seen = True
            (refuse if deny else accept).click()
        if not f.callback:
            page.wait_for_url("**/done", timeout=45000)
        if deny:
            return dict(
                consent=seen,
                denied=seen
                and f.callback.get("error") == "access_denied"
                and "code" not in f.callback,
            )
        if f.callback.get("error"):
            error = f.callback["error"]
            raise Incomplete(
                "authorize_"
                + (
                    error
                    if error
                    in (
                        "invalid_scope",
                        "access_denied",
                        "invalid_request",
                        "invalid_target",
                        "invalid_client",
                    )
                    else "error"
                )
            )
        require(
            bound(f.params.get("resource"), uri, (A, B))
            and valid_exchange(False, False, CB, f.redirect, f.secret),
            "client_policy",
        )
        result = f.exchange(client_id=cid, resource=uri)
        require(result.ok, "exchange_" + status(result))
        data = token_json(result)
        claims = s.verify(data["id_token"], cid, f.nonce)
        return {"tokens": data, "identity": claims, "consent": seen}
    finally:
        ctx.close()


def bootstrap(s):
    """Original local console workflow with longer timeouts for a cold start."""
    from lab import ADMIN as CONSOLE, AS

    ctx = s.context()
    try:
        ctx.set_default_timeout(65000)
        page = ctx.new_page()
        page.goto(CONSOLE, wait_until="domcontentloaded")
        page.get_by_text("Create account", exact=True).first.click()
        page.locator("[name=identifier]").first.fill("laboperator")
        page.locator("button[type=submit]").first.click()
        page.locator("input[name=newPassword]").fill(s.lab.users["operator"])
        page.locator("input[name=confirmPassword]").fill(s.lab.users["operator"])
        page.locator("button[type=submit]").first.click()
        with page.expect_request(
            lambda r: r.url.startswith(AS + "/api/applications")
        ) as q:
            page.get_by_text("Applications", exact=True).first.click()
        s.lab.management = {"Authorization": q.value.header_value("authorization")}
    finally:
        ctx.close()
