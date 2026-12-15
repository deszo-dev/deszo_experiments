"""One stock Keycloak realm plus two independent synthetic upstream realms."""

# ruff: noqa: E402
import json
from pathlib import Path
import secrets
import sys
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT / d) for d in ("harness", "iam-02", "iam-02s")]
import lab
import providers
from checks import Flow, Suite, require, status, token_json
from playwright.sync_api import TimeoutError as BrowserTimeout
from identity import kc
from transport import B, CLIENT, READ

CFG = json.loads((HERE / "profile.json").read_bytes())
CLIENTS = CFG["clients"]
OFF = "offline_access"
DISCOVERY = "/.well-known/openid-configuration"


def isolate():
    lab.HOSTS = (*lab.HOSTS, "client.iam.test", "b.iam.test")
    lab.local_resolver()


def resource(alias):
    return CFG["resources"][CLIENTS[alias]["target"]]


class Stack(lab.Lab):
    def __init__(self, run_id):
        super().__init__("A1")
        self.run_id = run_id
        self.labels[lab.LABEL] = run_id

    def configure(self):
        providers.keycloak(self)
        realm = self.path / "lab-realm.json"
        d = json.loads(realm.read_bytes())
        d.update(CFG["realm"])
        for user in d["users"]:
            if user["username"] in CFG["offline_fixture_users"]:
                user["realmRoles"] = [OFF]
        d["attributes"] = {"CreateDefaultClientScopes": "true"}
        d["clientScopes"] = [s for s in d["clientScopes"] if s["name"] == READ]
        read = next(s for s in d["clientScopes"] if s["name"] == READ)
        read["attributes"].update(
            {"display.on.consent.screen": "true", "consent.screen.text": READ}
        )
        d["users"][-1]["clientRoles"]["realm-management"] = CFG["client_policy"][
            "admin_roles"
        ]
        d["clients"] = [c for c in d["clients"] if c["clientId"] == "lab-admin"]
        for path in (None, *sorted((self.path / "idp").glob("*-realm.json"))):
            realm_data = d if path is None else json.loads(path.read_bytes())
            operator = next(
                c for c in realm_data["clients"] if c["clientId"] == "lab-admin"
            )
            operator["defaultClientScopes"] = ["basic", "roles", "kc-admin-api"]
            operator["optionalClientScopes"] = []
            operator.pop("protocolMappers", None)
            if path is not None:
                lab.write(path, realm_data)
        for name in ("app", "up"):
            self.stack["services"][name]["environment"] = {
                "JAVA_OPTS_APPEND": "-XX:TieredStopAtLevel=1"
            }
        for key, url in CFG["resources"].items():
            d["clients"].append(
                dict(
                    clientId=key,
                    enabled=True,
                    protocol="openid-connect",
                    bearerOnly=True,
                    standardFlowEnabled=False,
                    attributes={"resource_url": url},
                )
            )
        for name, v in CLIENTS.items():
            self.clients[name] = v["id"]
            self.redirect[name] = v["callback"]
            c = providers.kc_client(
                v["id"],
                self.secrets["web"] if name == "web" else None,
                [v["registered"]],
            )
            c.update(
                fullScopeAllowed=False,
                defaultClientScopes=["basic"],
                optionalClientScopes=[READ],
                consentRequired=name in CFG["client_policy"]["consent_for"],
            )
            c["attributes"].update(
                {
                    "exclude.issuer.from.auth.response": "false",
                    "use.refresh.tokens": "true",
                    "access.token.lifespan": "300",
                    "client.session.idle.timeout": str(v["idle_s"]),
                    "client.session.max.lifespan": str(v["max_s"]),
                }
            )
            if v["mode"] == "offline":
                c["optionalClientScopes"].append(OFF)
                c["attributes"]["client.offline.session.idle.timeout"] = str(
                    CFG["realm"]["offlineSessionIdleTimeout"]
                )
            c["protocolMappers"] = [
                dict(
                    name="intended-service",
                    protocol="openid-connect",
                    protocolMapper="oidc-audience-mapper",
                    config={
                        "included.client.audience": v["target"],
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    },
                )
            ]
            d["clients"].append(c)
        lab.write(realm, d)
        # Standard discovery configuration, shared by the two native metadata providers.
        # The service must also demonstrate both advertised D0 client modes.
        app = self.stack["services"]["app"]
        lab.write(
            self.path / "methods.json",
            {
                "token_endpoint_auth_methods_supported": CFG["discovery_methods"],
                "scopes_supported": CFG["discovery_scopes"],
            },
        )
        target = "/opt/keycloak/conf/methods.json"
        app["volumes"].append(self.mount("methods.json", target))
        for provider in ("openid-configuration", "oauth-authorization-server"):
            app["command"].append(
                f"--spi-well-known--{provider}--openid-configuration-override={target}"
            )
        self.stack["services"]["app"]["command"].append(
            "--features=resource-indicators"
        )

    def gateway(self):
        super().gateway()
        for name, (cpu, mem) in CFG["limits"]["container_caps"].items():
            self.stack["services"][name].update(
                cpus=cpu, mem_limit=f"{mem}m", memswap_limit=f"{mem}m"
            )


class LoggedFlow(Flow):
    def accept(self, values, cookie):
        ok = super().accept(values, cookie)
        self.summary.update(
            callback_ok=ok,
            callback_code="code" in values,
            returned_issuer=values.get("iss") == self.suite.lab.issuer,
            returned_state=values.get("state") == self.state,
            callback_denial=values.get("error") == "access_denied",
        )
        return ok


class Browser(Suite):
    def context(self):
        ctx = super().context()

        def local(route):
            u = urlsplit(route.request.url)
            if (
                u.scheme == "https"
                and u.hostname in ("client.iam.test", "b.iam.test")
                and u.port in (None, 443)
            ):
                return route.continue_()
            return route.fallback()

        ctx.route("**/*", local)
        ctx.set_default_timeout(15000)
        return ctx

    def endpoint(self, flow):
        if flow.redirect in (CLIENT + "/cb", B[:-4] + "/cb"):
            self.servers[443].target = flow
            return flow.redirect.rsplit("/", 1)[0] + "/start"
        return super().endpoint(flow)

    def token(self, client, **data):
        data["client_id"] = self.lab.clients[client]
        if client == "web":
            data["client_secret"] = self.lab.secrets["web"]
        return self.lab.call("POST", self.md["token_endpoint"], data=data)

    def authorize(self, name, who, ctx, deny=False, alternate=False, broker=None):
        x = CLIENTS[name]
        uri = resource(name)
        scope = "openid " + READ + (" " + OFF if x["mode"] == "offline" else "")
        extra = {"resource": uri}
        if broker:
            extra["kc_idp_hint"] = broker
        if name != "web":
            extra["prompt"] = "consent"
        f = LoggedFlow(
            self,
            name,
            scope=scope,
            redirect=x["alternate" if alternate else "callback"],
            extra=extra,
        )
        diag = {"client": name, "deny": deny, "upstream": bool(broker)}
        self.lab.observed.setdefault("ui", []).append(diag)
        f.summary = diag
        page = ctx.new_page()

        def classify():
            host = urlsplit(page.url).hostname
            return {
                lab.AS.split("/")[2].split(":")[0]: "AS",
                "idp.iam.test": "upstream",
                "client.iam.test": "chat",
                "b.iam.test": "control",
                "web.iam.test": "web",
                "127.0.0.1": "native",
            }.get(host, "unknown")

        try:
            page_response = page.goto(
                self.endpoint(f), wait_until="domcontentloaded", timeout=45000
            )
            diag.update(
                landing=classify(), http=page_response.status if page_response else None
            )
            if not f.callback and page.locator("#username").count():
                diag["login"] = True
                actor = "ext-" + who if broker else who
                require(
                    urlsplit(page.url).hostname
                    == ("idp.iam.test" if broker else "as.iam.test"),
                    "unexpected_login_host",
                )
                page.locator("#username").fill(actor)
                page.locator("#password").fill(self.lab.users[who])
                page.locator("#kc-login").click()
                page.wait_for_load_state("domcontentloaded")
            diag["after_login"] = classify()
            if broker and not f.callback:
                review = page.locator(
                    "#kc-update-profile-form button[type=submit],#kc-update-profile-form input[type=submit]"
                )
                if review.count():
                    review.first.click()
                if broker == "beta" and not f.callback:
                    if any(
                        t in page.locator("body").inner_text().lower()
                        for t in (
                            "already exists",
                            "link account",
                            "link your account",
                            "existing account",
                        )
                    ):
                        return {"link_challenge": True}, None
            consent = False
            if not f.callback:
                button = page.locator(
                    'input[name="cancel"],button[name="cancel"],#kc-decline,button#decline'
                    if deny
                    else 'input[name="accept"],button[name="accept"],#kc-accept,button#accept'
                )
                if not button.count() and not f.callback:
                    try:
                        button.first.wait_for(state="visible", timeout=3500)
                    except BrowserTimeout:
                        pass
                if button.count():
                    consent = True
                    diag["consent_form"] = True
                    button.first.click()
            if not f.callback and "callback_ok" not in diag:
                page.wait_for_url("**/done", timeout=14000)
            require(f.callback, "callback_not_accepted")
            page.wait_for_url("**/done", timeout=15000)
            observation = dict(
                consent=consent,
                issuer=f.callback.get("iss") == self.lab.issuer,
                state=f.callback.get("state") == f.state,
                storage_empty=page.evaluate(
                    "localStorage.length===0 && sessionStorage.length===0"
                ),
                clean_redirect=urlsplit(page.url).query == "",
                s256=f.params["code_challenge_method"] == "S256",
                actual_port=urlsplit(f.redirect).port or 443,
                auth=x["auth"],
                mode=x["mode"],
            )
            require(observation["issuer"] and observation["state"], "callback_mismatch")
            if deny:
                observation["denied"] = (
                    consent
                    and f.callback.get("error") == "access_denied"
                    and "code" not in f.callback
                )
                return observation, None
            require("code" in f.callback, "callback_no_code")
            r = f.exchange(resource=uri)
            observation["exchange"] = status(r)
            from urllib.parse import parse_qs

            sent = parse_qs(r.request.body)
            observation["canonical_both"] = f.params.get(
                "resource"
            ) == uri and sent.get("resource") == [uri]
            observation["exact_redirect"] = sent.get("redirect_uri") == [f.redirect]
            observation["auth_consistent"] = ("client_secret" in sent) == (
                name == "web"
            ) and sent.get("client_id") == [x["id"]]
            diag["exchange"] = status(r)
            if not r.ok:
                diag["offline_not_allowed"] = (
                    token_json(r).get("error") == "not_allowed"
                )
            require(r.status_code == 200, "exchange_" + status(r))
            data = token_json(r)
            identity = self.verify(data["id_token"], x["id"], f.nonce)
            observation["id_nonce"] = True
            if name == "web":
                f.session = secrets.token_urlsafe(24)
                observed = page.goto(lab.WEB.rsplit("/", 1)[0] + "/session")
                observation["app_session"] = observed.status
                observation["protected_cookie"] = any(
                    c["name"] == "__Host-sid"
                    and c["secure"]
                    and c["httpOnly"]
                    and c["sameSite"] == "Lax"
                    for c in ctx.cookies()
                )
            return observation, (f, data, identity)
        except Exception:
            diag["stopped_at"] = classify()
            try:
                body = page.locator("body").inner_text(timeout=1000).lower()
                diag["screen"] = [
                    k
                    for k in (
                        "invalid client",
                        "invalid parameter",
                        "invalid scope",
                        "invalid redirect",
                        "not allowed",
                        "invalid user",
                        "already",
                        "unexpected",
                        "access denied",
                        "grant access",
                        "consent",
                        "offline",
                        "restart",
                        "expired",
                        "enable",
                        "not found",
                    )
                    if k in body
                ]
            except Exception:
                diag["screen_unavailable"] = True
            raise
        finally:
            page.close()


def query(session, path):
    r = kc(session, "GET", path)
    require(r.ok, "admin_read_" + status(r))
    return r.json()


def readback(session, out):
    md = session.md
    out["metadata"] = {
        "issuer": md["issuer"] == session.lab.issuer,
        "s256": "S256" in md.get("code_challenge_methods_supported", []),
        "online_scopes": sorted(md.get("scopes_supported", []))
        == sorted(CFG["discovery_scopes"]),
        "iss_response": md.get("authorization_response_iss_parameter_supported", False),
        "methods": sorted(md.get("token_endpoint_auth_methods_supported", [])),
        "cimd": bool(md.get("client_id_metadata_document_supported")),
        "registration_endpoint": bool(md.get("registration_endpoint")),
    }
    realm = query(session, "")
    out["realm"] = {k: realm.get(k) for k in CFG["realm"]}
    out["realm_match"] = out["realm"] == CFG["realm"]
    out["offline_assigned"] = {}
    for name in CFG["offline_fixture_users"]:
        users = query(session, "users?username=" + name + "&exact=true")
        require(len(users) == 1, "fixture_identity")
        roles = query(
            session, "users/" + users[0]["id"] + "/role-mappings/realm/composite"
        )
        out["offline_assigned"][name] = any(r["name"] == OFF for r in roles)
    data = {c["clientId"]: c for c in query(session, "clients")}
    out["clients"] = {}
    ids = {}
    for name, v in CLIENTS.items():
        c = data[v["id"]]
        ids[name] = c["id"]
        info = query(session, "clients/" + c["id"])
        attrs = info.get("attributes", {})
        optional = sorted(
            i["name"]
            for i in query(session, "clients/" + c["id"] + "/optional-client-scopes")
        )
        out["clients"][name] = dict(
            public=info["publicClient"],
            exact=info["redirectUris"] == [v["registered"]],
            code=info["standardFlowEnabled"],
            implicit=info["implicitFlowEnabled"],
            password=info["directAccessGrantsEnabled"],
            service=info.get("serviceAccountsEnabled", False),
            pkce=attrs.get("pkce.code.challenge.method"),
            consent=info.get("consentRequired", False),
            optional=optional,
            ttl=attrs.get("access.token.lifespan"),
            online_idle=attrs.get("client.session.idle.timeout"),
            online_max=attrs.get("client.session.max.lifespan"),
            offline_idle=attrs.get("client.offline.session.idle.timeout"),
            resource_url=data[v["target"]].get("attributes", {}).get("resource_url")
            == resource(name),
        )
        require(
            attrs.get("client.session.idle.timeout") == str(v["idle_s"])
            and attrs.get("client.session.max.lifespan") == str(v["max_s"])
            and OFF not in optional
            and info.get("publicClient") == (v["auth"] == "none"),
            "online_client_readback",
        )
    require(out["realm_match"], "realm_readback")
    session.local_users = {}
    for name in ("u1", "u2", "u3", "u4"):
        matches = query(session, "users?username=" + name + "&exact=true")
        require(len(matches) == 1, "fixture_readback")
        session.local_users[name] = matches[0]["id"]
    out["distinct_fixture_subjects"] = len(set(session.local_users.values()))
    return ids
