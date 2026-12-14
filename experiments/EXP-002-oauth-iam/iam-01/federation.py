"""Separate IAM-01 federation configurations. No live credentials or public network."""

import json
import re
import time
from urllib.parse import urlsplit

from lab import AS, UP, WEB, NATIVE, Lab, write, RS
from checks import Flow, require, status, token_json, Incomplete
from providers import upstream
from setup_clients import prepare
from identity import kc
from resource import rs


class FederationLab(Lab):
    def gateway(self):
        super().gateway()
        if self.arm == "A5":
            self.stack["services"]["gateway"]["networks"]["lab"]["ipv4_address"] = (
                "172.30.231.4"
            )


def configure_idp(lab):
    app = lab.stack["services"]["app"]
    ca = "/run/lab-root.pem"
    app["volumes"].append(lab.mount("ca.pem", ca))
    app.setdefault("environment", {})
    callbacks = {
        "A7": "/callback",
        "A5": "/callback/{alias}",
        "A6": "/auth/v1/providers/callback",
    }
    upstream(lab, AS + callbacks[lab.arm])
    if lab.arm == "A7":
        app["environment"]["SSL_CERT_FILE"] = ca
        file = lab.path / "conf" / "init_data.json"
        d = json.loads(file.read_bytes())
        d["providers"] = []
        for alias in ["alpha", "beta"]:
            base = UP + "/realms/" + alias
            proto = base + "/protocol/openid-connect/"
            d["providers"].append(
                dict(
                    owner="admin",
                    name=alias,
                    displayName=alias,
                    category="OAuth",
                    type="OIDC",
                    issuerUrl=base,
                    clientId="broker",
                    clientSecret=lab.secrets["up"],
                    scopes="openid profile email",
                    enablePkce=True,
                    customAuthUrl=proto + "auth",
                    customTokenUrl=proto + "token",
                    customUserInfoUrl=proto + "userinfo",
                    customLogoutUrl=proto + "logout",
                )
            )
        for client in d["applications"]:
            if client["clientId"] == lab.clients["web"]:
                client.update(
                    enableSignUp=True,
                    providers=[
                        dict(
                            name=name,
                            canSignUp=True,
                            canSignIn=True,
                            canUnlink=True,
                            prompted=False,
                            alertType="None",
                        )
                        for name in ("alpha", "beta")
                    ],
                )
        write(file, d)
    elif lab.arm == "A5":
        lab.stack["networks"]["lab"]["ipam"] = {
            "config": [{"subnet": "172.30.231.0/28"}]
        }
        # Only the exact gateway address in this disposable, internal network.
        app["environment"].update(
            NODE_EXTRA_CA_CERTS=ca, SSRF_ALLOWED_ADDRESSES="172.30.231.4/32"
        )
    elif lab.arm == "A6":
        keyfile = lab.path / "bootstrap" / "api_keys.json"
        keys = json.loads(keyfile.read_bytes())
        keys[0]["access"].extend(
            [
                dict(group="Sessions", access_rights=["read", "delete"]),
                dict(group="Events", access_rights=["read"]),
            ]
        )
        write(keyfile, keys)
        app["environment"]["HTTP_CUST_ROOT_CA_BUNDLE"] = (
            lab.path / "ca.pem"
        ).read_text()


def prepare_logto(t):
    targets = []
    for alias in ["alpha", "beta"]:
        base = UP + "/realms/" + alias
        proto = base + "/protocol/openid-connect/"
        body = dict(
            id=alias,
            connectorId="oidc",
            metadata={"target": alias, "name": {"en": alias}},
            config=dict(
                clientId="broker",
                clientSecret=t.lab.secrets["up"],
                scope="openid profile email",
                authorizationEndpoint=proto + "auth",
                tokenEndpoint=proto + "token",
                idTokenVerificationConfig=dict(jwksUri=proto + "certs", issuer=base),
            ),
        )
        r = t.s.manage("POST", "connectors", body)
        require(r.ok, "oidc_connector_" + status(r))
        require(r.json()["id"] == alias, "callback_id_difference")
        targets.append(alias)
    r = t.s.manage(
        "PATCH",
        "sign-in-exp",
        dict(
            socialSignInConnectorTargets=targets,
            socialSignIn={
                "automaticAccountLinking": False,
                "skipRequiredIdentifiers": True,
            },
        ),
    )
    require(r.ok, "social_activation_" + status(r))
    t.lab.observed["automatic_linking"] = False


def prepare_rauthy(t):
    # The provider API needs an authenticated admin session. A bootstrap API key is not a substitute.
    ctx = t.s.context()
    try:
        page = ctx.new_page()
        page.goto(AS + "/auth/v1/admin", wait_until="domcontentloaded")
        email = page.locator("input[type=email]")
        email.fill("operator@example.test")
        email.press("Enter")
        pwd = page.locator("input[type=password]:visible").first
        pwd.fill(t.lab.users["operator"])
        pwd.press("Enter")
        page.wait_for_timeout(2500)
        txt = page.locator("body").inner_text().lower()
        if ("mfa" in txt or "second factor" in txt) and "providers" not in txt:
            raise Incomplete("interactive_admin_mfa_required")
        for alias in ("alpha", "beta"):
            page.goto(AS + "/auth/v1/admin/providers", wait_until="domcontentloaded")
            page.get_by_role("button", name=re.compile("add new", re.I)).first.click()
            dialog = page.get_by_role("dialog")
            dialog.get_by_role("textbox", name="Issuer URL").fill(
                UP + "/realms/" + alias
            )
            dialog.get_by_role(
                "button", name=re.compile("lookup|discover", re.I)
            ).first.click()
            dialog.get_by_role("textbox", name="Client Name").fill(alias)
            dialog.get_by_role("textbox", name="Client ID").fill("broker")
            dialog.get_by_label("Client Secret", exact=True).fill(t.lab.secrets["up"])
            with page.expect_response(
                lambda r: r.url == AS + "/auth/v1/providers/create"
            ) as response:
                dialog.get_by_role("button", name="Save").click()
            require(response.value.ok, "provider_create_denied")
    finally:
        ctx.close()


def sign_in(t, alias, actor):
    s = t.s
    extra = {"direct_sign_in": "social:" + alias} if t.arm == "A5" else {}
    f = Flow(s, "web", extra=extra)
    ctx = s.context()
    try:
        page = ctx.new_page()
        page.goto(s.endpoint(f), wait_until="domcontentloaded", timeout=16000)
        if not page.url.startswith(UP + "/") and t.arm != "A5":
            label = page.get_by_text(alias, exact=False)
            link = page.locator(
                f'[title*="{alias}" i], [aria-label*="{alias}" i], img[alt*="{alias}" i]'
            )
            label.or_(link).first.click(timeout=6800)
        try:
            page.wait_for_url(UP + "/realms/" + alias + "/**", timeout=8500)
        except Exception:
            raise Incomplete("upstream_redirect_not_observed") from None
        page.locator("#username").fill("ext-" + actor)
        page.locator("#password").fill(t.lab.users[actor])
        page.locator("#kc-login").click()
        if not f.callback:
            try:
                page.wait_for_url("**/done", timeout=8500)
            except Exception:
                text = page.locator("body").inner_text().lower()
                if alias == "beta" and any(
                    word in text
                    for word in (
                        "already exists",
                        "already in use",
                        "link this account",
                        "link your account",
                    )
                ):
                    return None
                if urlsplit(page.url).hostname == "idp.iam.test":
                    raise Incomplete("upstream_login_or_consent")
                if any(
                    i in text
                    for i in ("create account", "complete your", "sign up", "register")
                ):
                    raise Incomplete("additional_registration_required")
                raise Incomplete("federation_callback_missing") from None
        r = f.exchange()
        require(r.ok, "external_exchange_" + status(r))
        d = s.verify(r.json()["id_token"], t.lab.clients["web"], f.nonce)
        return (d["iss"], d["sub"])
    finally:
        ctx.close()


def login_cases(t):
    if t.arm == "A5":
        prepare_logto(t)
    elif t.arm == "A6":
        prepare_rauthy(t)
    first = sign_in(t, "alpha", "u1")
    require(first is not None, "initial_federation")
    mapping = {first: "u1"}
    repeated = sign_in(t, "alpha", "u1")
    t.record(
        "I01", mapping.get(repeated) == "u1", stable=first == repeated, upstream="alpha"
    )

    def other(k):
        second = sign_in(t, "beta", "u3")
        if second in mapping:
            return t.record(k, False, reason="unexpected_identity_collision")
        r = kc(t, "GET", "users?username=ext-u1&exact=true", up="alpha")
        require(r.ok and len(r.json()) == 1, "upstream_admin_read")
        changed = kc(
            t,
            "PUT",
            "users/" + r.json()[0]["id"],
            dict(email="moved@example.test", emailVerified=True),
            up="alpha",
        )
        require(changed.ok, "upstream_admin_email_change")
        again = sign_in(t, "alpha", "u1")
        t.record(
            k,
            again == first,
            second="distinct" if second else "challenge",
            stable_after_change=again == first,
        )

    t.check("I02", other)


def logto_catalog(t, k):
    # The pinned API reads scopes from the collection, not from a single-resource GET.
    manage = t.s.manage
    regular = t.good["web"][1]["access_token"]
    columns = [
        (
            "applications",
            dict(
                name="AdminCheck",
                type="Native",
                oidcClientMetadata=dict(redirectUris=[WEB], postLogoutRedirectUris=[]),
            ),
            {
                "oidcClientMetadata": dict(
                    redirectUris=[WEB + "-new"], postLogoutRedirectUris=[]
                )
            },
        ),
        (
            "roles",
            dict(name="AdminCheck", description="Test"),
            dict(description="After"),
        ),
        ("users", dict(username="temporary"), dict(name="After")),
        (
            "resources/" + t.lab.created["rs"]["id"] + "/scopes",
            dict(name="temporary"),
            dict(description="After"),
        ),
    ]
    rows = []
    for path, body, update in columns:
        bad = t.lab.call(
            "POST",
            AS + "/api/" + path,
            headers={"Authorization": "Bearer " + regular},
            json=body,
        )
        if bad.ok:
            return t.record(k, False, reason="ordinary_create")
        require(bad.status_code in (401, 403), "ordinary_status")
        r = manage("POST", path, body)
        require(r.ok, "create_" + status(r))
        uid = r.json()["id"]
        uri = path + "/" + uid
        ordinary = [bad.status_code] + [
            t.lab.call(
                method,
                AS + "/api/" + (path if method == "GET" else uri),
                json=update if method == "PATCH" else None,
                headers={"Authorization": "Bearer " + regular},
            ).status_code
            for method in ("GET", "PATCH", "DELETE")
        ]
        if any(200 <= n < 300 for n in ordinary):
            return t.record(k, False, group=path.split("/")[-1], ordinary=ordinary)
        require(set(ordinary) <= {401, 403}, "ordinary_status")
        edited = manage("PATCH", uri, update)
        require(edited.ok, "edit_" + path.split("/")[-1] + "_" + status(edited))
        listing = manage("GET", path)
        require(listing.ok, "list_failed")
        item = next(c for c in listing.json() if c["id"] == uid)
        ok = all(item.get(field) == value for field, value in update.items())
        if path == "applications":
            ok = item["oidcClientMetadata"]["redirectUris"] == [WEB + "-new"]
        deleted = manage("DELETE", uri)
        require(ok and deleted.ok, "crud_unconfirmed")
        rows.append(
            [
                path.split("/")[-1],
                ordinary,
                r.status_code,
                edited.status_code,
                deleted.status_code,
            ]
        )
        t.lab.observed["catalog"] = rows
    audit = manage("GET", "logs?page_size=100")
    names = [evt.get("key", "") for evt in audit.json()] if audit.ok else []
    audited = any("management" in x.lower() for x in names)
    t.record(
        k,
        True if audited else "BLOCKED",
        crud=rows,
        audit_read=audit.status_code,
        management_events=audited,
    )


def logto_session(t, k):
    f = t.s.login(Flow(t.s, "web"), actor="u2")
    tokens = token_json(f.exchange())
    u = t.s.verify(tokens["id_token"], t.lab.clients["web"], f.nonce)["sub"]
    path = "users/" + u + "/sessions"
    matches = t.s.manage("GET", path)
    require(matches.ok and len(matches.json()) > 0, "session_lookup")
    item = matches.json()[0]
    r = t.s.manage("DELETE", path + "/" + item["id"])
    require(r.ok, "session_delete")
    retry = t.s.token(
        "web",
        grant_type="refresh_token",
        refresh_token=tokens["refresh_token"],
        resource=RS,
    )
    t.record(
        k,
        "BLOCKED",
        reason="consent_reset_not_covered",
        logout=r.status_code,
        refresh=status(retry),
    )


def logto_limit(t, k):
    refs = {}
    for client in ("native", "web"):
        r = t.s.manage("GET", "applications/" + t.lab.clients[client])
        require(r.ok, "missing_application")
        refs[client] = (
            r.json().get("customClientMetadata", {}).get("refreshTokenTtlInDays")
        )
    f, response = t.good["web"]
    require(all(t.good[k][1].get("refresh_token") for k in refs), "no_refresh_control")
    require(rs(t.s, response["access_token"], "a1") == 200, "resource_control")
    query = rs(t.s, response["access_token"], "a1", query=True)
    clean = all(t.good[k][0].clean_storage for k in refs)
    t.record(
        k,
        (query == 401 and clean and all(v == 1 for v in refs.values()))
        if all(refs.values())
        else "BLOCKED",
        days=refs,
        cap_source="application_readback",
        query=query,
        storage_clean=clean,
    )


def observe_logto_rotation(t):
    # Independent synthetic grant. Keep this observation separate from O11 at zero delay.
    f = t.s.login(Flow(t.s), actor="u3")
    d = token_json(f.exchange())
    require("refresh_token" in d, "no_refresh")
    first = t.rt(d)
    issued = token_json(first).get("refresh_token")
    require(issued and issued != d["refresh_token"], "no_rotation")
    return time.monotonic(), d


def exercise_extra(t, grants):
    result = prepare(t.s)
    require(result == "configured", result)
    t.check("O01", t.positive, "native")
    t.check("O02", t.positive, "web")
    t.check("O08", lambda k: grants(t, k))
    if t.arm == "A5":
        t.manage = t.s.manage
        t.check("O16", lambda k: logto_limit(t, k))
        later = None
        try:
            later = observe_logto_rotation(t)
        except Exception as e:
            t.lab.observed["independent_rotation"] = type(e).__name__
        t.check("I05", lambda k: logto_session(t, k))
        t.check("I07", lambda k: logto_catalog(t, k))
        t.check("O13b", t.disable)
    elif t.arm == "A6":
        t.check("I05", lambda k: rauthy_logout(t, k))
        t.check("I07", lambda k: rauthy_admin(t, k))
    elif t.arm == "A7":
        t.check("O06b", lambda k: casdoor_loopback(t, k))
        t.check("O13b", lambda k: casdoor_disable(t, k))
    try:
        login_cases(t)
    except Exception as e:
        if "I01" not in t.lab.results:
            t.record(
                "I01",
                "BLOCKED",
                reason=str(e) if isinstance(e, Incomplete) else type(e).__name__,
            )
    if "I02" not in t.lab.results:
        t.record("I02", "BLOCKED", reason="first_federation_incomplete")
    t.record("I03", "BLOCKED", reason="independent_link_and_unlink_not_confirmed")
    if t.arm == "A5" and later:
        start, d = later
        time.sleep(max(0, start + 60 - time.monotonic()))
        try:
            r = t.rt(d)
            t.lab.observed["independent_rotation"] = {
                "delay_s": round(time.monotonic() - start, 2),
                "new_refresh": True,
                "predecessor": status(r),
                "issued": bool(token_json(r).get("access_token")),
            }
        except Exception as e:
            t.lab.observed["independent_rotation"] = type(e).__name__
    t.finish_expiry()


def casdoor_loopback(t, k):
    # A SPA usually sends the same HTML shell for multiple states. A 200 shell alone
    # says nothing about whether this request is accepted. No credentials submitted.
    url = "http://web.iam.test:8765/cb"
    ctx = t.s.context()
    try:
        page = ctx.new_page()
        response = page.goto(Flow(t.s, redirect=url).url, wait_until="domcontentloaded")
        page.wait_for_timeout(2200)
        text = page.locator("body").inner_text()
        explicit_error = bool(
            re.search(
                r"(redirect|callback).{0,100}(invalid|not allowed|does not match|not found|doesn't match)|invalid.{0,30}(redirect|callback)",
                text,
                re.I,
            )
        )
        on_as = urlsplit(page.url).hostname == "as.iam.test"
        first_status = response.status if response else None
    finally:
        ctx.close()
    different = t.s.login(Flow(t.s, redirect=NATIVE.replace("8765", "8766")))
    token = different.exchange()
    ok = bool(token_json(token).get("access_token"))
    t.record(
        k,
        True if on_as and explicit_error and ok else "BLOCKED",
        other_host=first_status,
        explicit_refusal=explicit_error,
        on_as=on_as,
        port_change=status(token),
        alternative_success=ok,
    )


def casdoor_disable(t, k):
    # Only the assigned synthetic application, scoped to its own test organisation.
    d = t.grant(k)
    claims = t.control(d)

    def call(method, verb, doc=None):
        r = t.lab.call(
            method,
            AS + "/api/" + verb + "-user",
            params={"id": "fixture/u1"},
            auth=(t.lab.clients["svc"], t.lab.secrets["svc"]),
            json=doc,
        )
        require(
            r.status_code == 200 and r.json().get("status") == "ok",
            "fixture_user_" + verb + "_" + status(r),
        )
        return r.json()["data"]

    doc = call("GET", "get")
    require(
        doc.get("owner") == "fixture"
        and doc.get("name") == "u1"
        and not doc.get("isForbidden"),
        "test_user_identity",
    )
    doc["isForbidden"] = True
    call("POST", "update", doc)
    require(
        call("GET", "get").get("isForbidden") is True, "fixture_disable_unconfirmed"
    )
    t.lab.observed["fixture_user_forbidden"] = True
    t.residual(k, d, claims)


def rauthy_api(t, method, path, body=None, ordinary=False):
    auth = (
        "Bearer " + t.good["web"][1]["access_token"]
        if ordinary
        else "API-Key automation$" + t.lab.secrets["admin"]
    )
    return t.lab.call(
        method, t.lab.issuer + path, headers={"Authorization": auth}, json=body
    )


def rauthy_admin(t, k):
    groups = [
        (
            "clients",
            dict(
                id="temporary",
                name="Temporary",
                redirect_uris=[WEB],
                confidential=False,
            ),
            dict(redirect_uris=[WEB + "-new"]),
            "redirect_uris",
        ),
        (
            "users",
            dict(
                email="temporary@example.test",
                given_name="Temporary",
                family_name="Lab",
                roles=["user"],
                language="en",
            ),
            dict(given_name="Edited"),
            "given_name",
        ),
        ("roles", dict(role="temporary"), dict(role="edited"), "name"),
        (
            "scopes",
            dict(scope="temporary", claims_at_root=False),
            dict(scope="edited", claims_at_root=False),
            "name",
        ),
    ]
    started = int(time.time()) - 2
    rows = t.lab.observed["catalog"] = {}
    for group, payload, change, field in groups:
        row = rows[group] = {}
        bad = rauthy_api(t, "POST", group, payload, True)
        row["ordinary"] = [bad.status_code]
        if bad.ok:
            return t.record(k, False, group=group, reason="ordinary_create")
        created = rauthy_api(t, "POST", group, payload)
        row["admin"] = [created.status_code]
        if not created.ok:
            continue
        item = created.json()
        if not isinstance(item, dict) or not item.get("id"):
            continue
        uid = item["id"]
        path = group + "/" + uid
        collection = group in ("roles", "scopes")

        def read():
            r = rauthy_api(t, "GET", group if collection else path)
            row["admin"].append(r.status_code)
            if r.ok:
                return (
                    next((v for v in r.json() if v["id"] == uid), None)
                    if collection
                    else r.json()
                )

        before = read()
        if not before:
            continue
        body = change if collection else {**before, **change}
        for method in ("GET", "PUT", "DELETE"):
            other = rauthy_api(
                t,
                method,
                group if collection and method == "GET" else path,
                body if method == "PUT" else None,
                True,
            )
            row["ordinary"].append(other.status_code)
            if other.ok:
                return t.record(k, False, group=group, reason="ordinary_administration")
        r = rauthy_api(t, "PUT", path, body)
        row["admin"].append(r.status_code)
        check = read()
        row["confirmed"] = bool(check and check[field] == next(iter(change.values())))
        row["admin"].append(rauthy_api(t, "DELETE", path).status_code)
    r = rauthy_api(t, "POST", "events", {"from": started, "level": "Info"})
    t.record(
        k,
        "BLOCKED",
        catalog=rows,
        events_read=r.status_code,
        reason="per_object_audit_not_confirmed",
    )


def rauthy_logout(t, k):
    f = t.s.login(Flow(t.s, "web"), actor="u2")
    tokens = token_json(f.exchange())
    user = t.s.verify(tokens["id_token"], t.lab.clients["web"], f.nonce)["sub"]

    def active():
        r = rauthy_api(t, "GET", "sessions")
        require(r.ok, "session_list")
        return sum(
            1
            for v in r.json()
            if v.get("user_id") == user
            and str(v.get("state", "")).lower()
            not in ("loggedout", "logged_out", "unknown")
        )

    before = active()
    require(before, "no_session")
    changed = rauthy_api(t, "DELETE", "sessions/" + user)
    require(changed.ok, "logout_denied")
    t.record(
        k,
        "BLOCKED",
        before=before,
        after=active(),
        logout=changed.status_code,
        reason="consent_reset_and_rt_not_covered",
    )
