"""Additional approved registrations and unmodified provider images for the two profiles."""

# ruff: noqa: E402
import copy
import json
import secrets
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "harness"), str(ROOT / "iam-01"), str(ROOT / "iam-01r")]
import lab as base
from lab import AS, LABEL, NATIVE, UP, local_resolver, write
from controls import bound, valid_exchange
from providers import configure, kc_client
from checks import Suite, require, Flow, status, token_json, Incomplete
from identity import kc
from setup_clients import prepare
from federation import FederationLab, configure_idp
from followup import admin_arm, manager_scopes, install_scopes
from transport import A, B, CB, CLIENT, READ, EXEC, ADMIN, META, DOCUMENT

PROFILE = json.loads((ROOT / "iam-01r/profile.json").read_bytes())
STATIC = "mcp-static"
ALT = "loopback-port"
LAB_HOSTS = (*base.HOSTS, "b.iam.test", "client.iam.test")


def local():
    base.HOSTS = LAB_HOSTS
    local_resolver()


class Stack(FederationLab):
    def __init__(self, product):
        super().__init__("A1" if product == "A1x" else product)
        self.product = product
        self.run_id = "iamr-" + product.lower() + "-" + secrets.token_hex(5)
        self.labels[LABEL] = self.run_id
        self.observed["experimental"] = product == "A1x"
        self.results = {}
        self.mcp = STATIC
        self.enrol = secrets.token_hex(32)

    def gateway(self):
        super().gateway()
        proxy = self.stack["services"]["gateway"]
        proxy["networks"]["lab"]["aliases"].append("client.iam.test")
        # Internal Caddy serves exactly one static public metadata document.
        write(self.path / "client.json", META)
        proxy["volumes"].append(self.mount("client.json", "/srv/client.json"))
        file = self.path / "Caddyfile"
        write(
            file,
            file.read_text()
            + """
https://client.iam.test {
 tls /tls/leaf.pem /tls/leaf.key
 root * /srv
 file_server /client.json
}
""",
        )

    def configure(self):
        configure(self)
        if self.arm == "A1":
            admin_arm(self)
            setup_kc(self)
        else:
            configure_idp(self)
            for alias in ("alpha", "beta"):
                manager_scopes(self.path / "idp" / (alias + "-realm.json"))
            if self.arm == "A6":
                setup_rauthy(self)
        attach_control(self)
        for service in ["up", "app"] if self.arm == "A1" else ["up"]:
            self.stack["services"][service].setdefault("environment", {})[
                "JAVA_OPTS_APPEND"
            ] = "-XX:TieredStopAtLevel=1"

    def clients_ready(self, t):
        if self.arm == "A1":
            install_scopes(t)
            assign_kc(t)
            if self.product == "A1x":
                configure_cimd(t)
        else:
            result = prepare(t.s)
            require(result == "configured", result)
            if self.arm == "A6":
                assign_rauthy(t)
            else:
                t.manage = t.s.manage
                assign_logto(t)
        if self.arm == "A1":
            screen = Flow(t.s)
            r = self.call("GET", screen.url, timeout=60)
            self.observed["login_screen"] = r.status_code
            self.http.cookies.clear()
        self.observed["provisioned"] = True


def setup_kc(lab):
    realm = lab.path / "lab-realm.json"
    d = json.loads(realm.read_bytes())
    native = next(c for c in d["clients"] if c["clientId"] == "lab-native")
    alt = copy.deepcopy(native)
    alt.update(clientId=ALT, redirectUris=["http://127.0.0.1"])
    d["clients"].append(alt)
    c = kc_client(STATIC, None, [CB])
    c.update(
        defaultClientScopes=["basic"], optionalClientScopes=[], consentRequired=True
    )
    if lab.product == "A1x":
        lab.stack["services"]["app"]["command"].append(
            "--features=resource-indicators,cimd"
        )
        c["protocolMappers"] = []
        for name, uri in (("rs-a", A), ("rs-b", B)):
            d["clients"].append(
                dict(
                    clientId=name,
                    enabled=True,
                    protocol="openid-connect",
                    bearerOnly=True,
                    standardFlowEnabled=False,
                    attributes={"resource_url": uri},
                )
            )
            c["protocolMappers"].append(
                dict(
                    name=name,
                    protocol="openid-connect",
                    protocolMapper="oidc-audience-mapper",
                    config={
                        "included.client.audience": name,
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    },
                )
            )
    else:
        c["protocolMappers"] = native["protocolMappers"]
    d["clients"].append(c)
    for sc in lab.test_scopes:
        sc["attributes"].update(
            {"display.on.consent.screen": "true", "consent.screen.text": sc["name"]}
        )
    write(realm, d)


def assign_kc(t):
    ids = {c["clientId"]: c["id"] for c in kc(t, "GET", "clients").json()}
    for scope in kc(t, "GET", "client-scopes").json():
        if scope["name"] not in (READ, EXEC, ADMIN):
            continue
        for client in (STATIC, ALT):
            if client == ALT and scope["name"] != READ:
                continue
            r = kc(
                t,
                "PUT",
                "clients/" + ids[client] + "/optional-client-scopes/" + scope["id"],
            )
            require(r.ok, "mcp_scope")
    # Admin scope is an additional token condition. RS still enforces u2's D0 role.
    c = kc(t, "GET", "clients/" + ids[STATIC]).json()
    require(c["publicClient"] and c["redirectUris"] == [CB], "public_client")
    web = kc(t, "GET", "clients/" + ids["lab-web"]).json()
    t.lab.observed["confidential_registration"] = web.get("publicClient") is False
    t.lab.observed["resource_config"] = (
        "resource_url" if t.lab.product == "A1x" else "static_a_control"
    )


def setup_rauthy(lab):
    file = lab.path / "bootstrap" / "clients.json"
    items = json.loads(file.read_bytes())
    c = copy.deepcopy(next(c for c in items if c["id"] == lab.clients["native"]))
    c.update(id=STATIC, redirect_uris=[CB], scopes=c["scopes"] + [ADMIN])
    items.append(c)
    write(file, items)
    file = file.with_name("scopes.json")
    write(file, json.loads(file.read_bytes()) + [dict(name=ADMIN)])
    cfg = lab.path / "config.toml"
    write(
        cfg,
        cfg.read_text()
        + f"""
[dynamic_clients]
enable = true
reg_token = "{lab.enrol}"
allowed_scopes = ["openid","profile","email","research:read"]
allowed_resources = ["{A}"]
default_scopes = ["openid"]
default_token_lifetime = "5m"
[ephemeral_clients]
enable = true
allowed_scopes = ["openid","profile","email","research:read"]
allowed_resources = ["{A}"]
""",
    )


def assign_rauthy(t):
    lab = t.lab

    def call(method, path, data=None):
        return lab.call(
            method,
            lab.issuer + "clients/" + path,
            json=data,
            headers={"Authorization": "API-Key automation$" + lab.secrets["admin"]},
        )

    r = call("GET", STATIC)
    require(r.ok, "mcp_client_read")
    c = r.json()
    c.pop("id", None)
    c.update(allowed_resources=[A, B], default_aud=None)
    r = call("PUT", STATIC, c)
    require(r.ok, "mcp_client_update_" + status(r))
    c = call("GET", STATIC).json()
    require(
        set(c["allowed_resources"]) == {A, B} and not c.get("default_aud"),
        "mcp_readback",
    )
    lab.observed["confidential_registration"] = (
        call("GET", lab.clients["web"]).json().get("confidential")
    )
    lab.observed["resource_config"] = "allowed_resources"


def assign_logto(t):
    lab = t.lab

    def add(path, **body):
        r = t.s.manage("POST", path, body)
        require(r.ok, "management_" + path.split("/")[-1] + "_" + status(r))
        return token_json(r)

    app = add(
        "applications",
        name="Lab MCP",
        type="Native",
        oidcClientMetadata=dict(redirectUris=[CB], postLogoutRedirectUris=[]),
        customClientMetadata=dict(
            refreshTokenTtlInDays=1,
            rotateRefreshToken=True,
            alwaysIssueRefreshToken=True,
        ),
    )
    lab.mcp = app["id"]
    lab.observed["confidential_registration"] = (
        lab.created["web"].get("type") == "Traditional"
    )
    ref = add("resources", name="Second", indicator=B, accessTokenTtl=300)
    for who, label, api, permission in [
        ("u4", "SecondRead", ref["id"], READ),
        ("u2", "TenantAdmin", lab.created["rs"]["id"], ADMIN),
    ]:
        sid = add("resources/" + api + "/scopes", name=permission, description="Test")[
            "id"
        ]
        role = add("roles", name=label, type="User", description="Test", scopeIds=[sid])
        add("users/" + lab.created[who]["id"] + "/roles", roleIds=[role["id"]])
    lab.observed["resource_config"] = "separate_api_resources"
    for i in range(4):
        key = "life" + str(i)
        lab.users[key] = "Aa9!" + secrets.token_hex(19)
        u = add("users", username="lab" + key, password=lab.users[key])
        add("users/" + u["id"] + "/roles", roleIds=[lab.created["User"]["id"]])
    policy = {}
    for k, cid in [("native", lab.clients["native"]), ("mcp", lab.mcp)]:
        r = t.s.manage("GET", "applications/" + cid)
        require(r.ok, "logto_metadata")
        config = r.json().get("customClientMetadata", {})
        policy[k] = dict(
            rotate=config.get("rotateRefreshToken"),
            ttl_days=config.get("refreshTokenTtlInDays"),
        )
    lab.observed["rotation_config"] = policy


class Session(Suite):
    def context(self):
        ctx = super().context()

        def own(route):
            url = urlsplit(route.request.url)
            if (
                url.scheme == "https"
                and url.hostname == "client.iam.test"
                and url.port in (443, None)
            ):
                route.continue_()
            else:
                route.fallback()

        ctx.set_default_timeout(24000)
        ctx.route("**/*", own)
        return ctx

    def endpoint(self, flow):
        if flow.redirect == "http://127.0.0.1:8766":
            self.servers[8766].target = flow
            return flow.redirect + "/start"
        if flow.redirect == CB:
            self.servers[443].target = flow
            return CLIENT + "/start"
        return super().endpoint(flow)

    def request_grant(self, actor="u1", uri=A, more="", mode="static", deny=False):
        client = {
            "static": self.lab.mcp,
            "cimd": DOCUMENT,
            "dcr": getattr(self, "registered", None),
        }[mode]
        require(client, "no_public_client")
        require(uri in (A, B), "not_registered")
        extra = {"resource": uri, "client_id": client}
        scope = self.lab.scope + (" " + more if more else "")
        f = Flow(self, "native", redirect=CB, extra=extra, scope=scope)
        ctx = self.context()
        seen = False
        try:
            page = ctx.new_page()
            result = page.goto(
                self.endpoint(f), wait_until="domcontentloaded", timeout=45000
            )
            if mode != "static":
                self.lab.observed[mode + "_browser_http"] = (
                    result.status if result else None
                )
            if not f.callback:
                try:
                    self.signin(page, f, actor)
                except Exception:
                    if not f.callback:
                        text = page.locator("body").inner_text(timeout=2500).lower()
                        for marker, label in [
                            ("client not found", "unknown_client"),
                            ("invalid client", "invalid_client"),
                            ("invalid scope", "invalid_scope"),
                            ("invalid parameter", "invalid_parameter"),
                            ("invalid redirect", "invalid_redirect"),
                            ("client metadata", "metadata_screen"),
                        ]:
                            if marker in text:
                                raise Incomplete("authorization_" + label) from None
                        raise Incomplete("authorization_ui") from None
            if not f.callback:
                locator = page.locator(
                    'input[name="accept"],button[name="accept"],#kc-accept,button#accept'
                )
                if not locator.count():
                    try:
                        page.wait_for_url("**/done", timeout=1300)
                    except Exception:
                        pass
                if not f.callback and locator.count():
                    seen = True
                    if deny:
                        page.locator(
                            'input[name="cancel"],button[name="cancel"],#kc-decline,button#decline'
                        ).first.click()
                    else:
                        locator.first.click()
            if not f.callback:
                page.wait_for_url("**/done", timeout=5000)
            if deny:
                return {
                    "declined": seen
                    and f.callback.get("error") == "access_denied"
                    and "code" not in f.callback,
                    "consent": seen,
                }
            if f.callback.get("error"):
                err = f.callback["error"]
                raise Incomplete(
                    "authorization_"
                    + (
                        err
                        if err
                        in [
                            "invalid_target",
                            "invalid_scope",
                            "invalid_request",
                            "access_denied",
                            "unauthorized_client",
                            "invalid_client",
                        ]
                        else "error"
                    )
                )
            require(
                bound(f.params["resource"], uri, (A, B))
                and valid_exchange(False, False, CB, f.redirect, f.secret),
                "client_policy",
            )
            r = f.exchange(client_id=client, resource=uri)
            require(r.status_code == 200, "token_" + status(r))
            tokens = token_json(r)
            require(tokens.get("access_token"), "access_missing")
            require(tokens.get("id_token"), "oidc_missing")
            claims = self.verify(tokens["id_token"], client, f.nonce)
            return {"tokens": tokens, "identity": claims, "consent": seen}
        finally:
            ctx.close()


def dcr(t):
    md = t.s.md
    lab = t.lab
    url = md.get("registration_endpoint")
    require(url and url.startswith(AS + "/"), "registration_not_advertised")
    if lab.arm == "A1":
        r = kc(t, "POST", "clients-initial-access", {"count": 1, "expiration": 600})
        require(r.ok and token_json(r).get("token"), "initial_access_unavailable")
        initial = r.json()["token"]
    elif lab.arm == "A6":
        initial = lab.enrol
    else:
        raise Incomplete("registration_not_configured")
    payload = {
        k: v
        for k, v in META.items()
        if k not in ("client_id", "scope", "token_endpoint_auth_methods_supported")
    }
    payload["scope"] = "openid research:read"
    r = lab.call(
        "POST", url, json=payload, headers={"Authorization": "Bearer " + initial}
    )
    lab.observed["dcr_http"] = r.status_code
    require(r.status_code in (200, 201), "registration_" + status(r))
    entry = r.json()
    require(
        entry.get("token_endpoint_auth_method") == "none"
        and not entry.get("client_secret")
        and entry.get("redirect_uris") == [CB],
        "registration_readback",
    )
    t.s.registered = entry["client_id"]
    lab.observed["dcr_public"] = True


def attach_control(lab):
    """Separate public client for the fixture's own API, with no rights on A or B."""
    file = lab.path / "idp" / "alpha-realm.json"
    realm = json.loads(file.read_bytes())
    c = kc_client("fixture-client", None, [NATIVE])
    c["protocolMappers"] = [
        dict(
            name="fixture-aud",
            protocol="openid-connect",
            protocolMapper="oidc-audience-mapper",
            config={
                "included.custom.audience": "fixture-api",
                "access.token.claim": "true",
                "id.token.claim": "false",
            },
        )
    ]
    realm["clients"].append(c)
    write(file, realm)


def upstream_tokens(t):
    # Share only the browser and the localhost callback listeners. Separate keys and issuer.
    lab = copy.copy(t.lab)
    lab.issuer = UP + "/realms/alpha"
    lab.arm = "A1"
    lab.clients = {"native": "fixture-client"}
    lab.resource = False
    lab.scope = "openid"
    lab.users = {"ext-u1": t.lab.users["u1"]}
    md = lab.call("GET", lab.issuer + "/.well-known/openid-configuration").json()
    require(
        md["issuer"] == lab.issuer
        and all(
            md[k].startswith(lab.issuer + "/")
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")
        ),
        "fixture_origin",
    )
    up = Session(lab, md)
    up.servers = t.s.servers
    up.browser = t.s.browser
    up.keys = lab.call("GET", md["jwks_uri"]).json()["keys"]
    warmup = lab.call("GET", Flow(up).url, timeout=60)
    t.lab.observed["upstream_screen"] = warmup.status_code
    lab.http.cookies.clear()
    f = up.login(Flow(up), actor="ext-u1")
    d = token_json(f.exchange())
    user = up.verify(d["id_token"], "fixture-client", f.nonce)
    require(
        user["sub"] == up.verify(d["access_token"], "fixture-api")["sub"],
        "fixture_subject",
    )
    return d["access_token"], d["id_token"]


def configure_cimd(t):
    domain = ["client.iam.test"]
    profile = {
        "name": "trusted-document",
        "executors": [
            {
                "executor": "client-id-metadata-document",
                "configuration": {
                    "cimd-allow-http-scheme": False,
                    "cimd-allow-permitted-domains": domain,
                    "cimd-restrict-same-domain": True,
                    "cimd-resource-indicator-allow-list": [A],
                    "only-allow-confidential-client": False,
                    "cimd-required-properties": ["redirect_uris", "client_name"],
                },
            }
        ],
    }
    policy = {
        "name": "trusted-document",
        "enabled": True,
        "profiles": ["trusted-document"],
        "conditions": [
            {
                "condition": "client-id-uri",
                "configuration": {
                    "client-id-uri-scheme": ["https"],
                    "client-id-uri-allow-permitted-domains": domain,
                },
            }
        ],
    }
    obs = t.lab.observed["cimd_policy"] = {}
    for part, item in [("profiles", profile), ("policies", policy)]:
        route = "client-policies/" + part
        r = kc(t, "GET", route)
        if not r.ok:
            obs["read"] = r.status_code
            return
        items = r.json().get(part) or []
        updated = kc(t, "PUT", route, {part: items + [item]})
        obs[part] = updated.status_code
        if not updated.ok:
            return
        back = kc(t, "GET", route)
        obs[part + "_readback"] = bool(
            back.ok
            and any(x.get("name") == item["name"] for x in back.json().get(part, []))
        )
