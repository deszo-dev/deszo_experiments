"""Fixed, synthetic D0 personas for supported admin operations. Never accept a target URL."""

import secrets
import time
import jwt

from checks import Flow, require
from provider_v1 import CFG, lab, providers
from transport import A, READ

# Same realm audience for all administrative decisions, including denial controls.
ADMIN = lab.AS + "/admin/realms/lab"
OP = {
    "users": ["manage-users"],
    "config": ["manage-clients"],
    "realm": ["manage-realm"],
    "inspect": [
        "view-realm",
        "view-users",
        "query-users",
        "view-clients",
        "view-events",
    ],
    "empty": [],
}
TEST_CALLBACK = CFG["clients"]["codex"]["alternate"]
PUBLIC = "d0-console-reader"
OUTSIDE = "d0-unlisted-read"


def setup(stack, keys=False):
    require(
        (
            stack.run_id.startswith("iamv1cr-keys-")
            if keys
            else stack.run_id.startswith(("iamv1cr-main-", "iamv1qr-a-"))
        )
        and stack.issuer == lab.AS + "/realms/lab",
        "fixture",
    )
    path = stack.path / "lab-realm.json"
    import json

    d = json.loads(path.read_bytes())
    stack.review_secrets = {}
    grants = {k: v for k, v in OP.items() if not keys or k in ("realm", "inspect")}
    for role, ops in grants.items():
        name = "d0-op-" + role
        secret = stack.review_secrets[role] = secrets.token_urlsafe(36)
        client = providers.kc_client(name, secret, [], True)
        client["defaultClientScopes"] = ["basic", "roles", "kc-admin-api"]
        client["optionalClientScopes"] = []
        d["clients"].append(client)
        d["users"].append(
            dict(
                username="service-account-" + name,
                enabled=True,
                serviceAccountClientId=name,
                clientRoles={"realm-management": ops} if ops else {},
            )
        )
    if not keys:
        for who, name in (("ordinary", PUBLIC), ("unlisted", OUTSIDE)):
            c = providers.kc_client(name, None, [TEST_CALLBACK])
            c.update(
                fullScopeAllowed=False,
                defaultClientScopes=["basic", "kc-admin-api"]
                if who == "ordinary"
                else ["basic"],
                optionalClientScopes=[] if who == "ordinary" else [READ],
            )
            if who == "unlisted":
                ref = next(
                    x
                    for x in d["clients"]
                    if x["clientId"] == CFG["clients"]["codex"]["id"]
                )
                c.update(
                    attributes=ref["attributes"],
                    protocolMappers=ref["protocolMappers"],
                    consentRequired=True,
                )
            d["clients"].append(c)
            stack.clients[who] = name
            stack.redirect[who] = TEST_CALLBACK
    lab.write(path, d)
    return dict(
        import_roles=grants,
        existing_operator_unchanged=True,
        business_clients_unchanged=True,
        extra_public=[]
        if keys
        else ["ordinary_admin_audience", "unlisted_read_control"],
        base="A1-ON",
        feature_args=[
            a
            for a in stack.stack["services"]["app"]["command"]
            if a.startswith("--features=")
        ],
    )


class Operators:
    def __init__(self, d):
        self.d = d
        self.cache = {}
        self.identities = {}
        self.controls = {}

    def login(self, who):
        d = self.d
        require(
            who in ("ordinary", "unlisted") and d.lab.clients[who] in (PUBLIC, OUTSIDE),
            "local_only",
        )
        outside = who == "unlisted"
        f = Flow(
            d.s,
            who,
            scope="openid " + READ if outside else "openid",
            extra={"resource": A if outside else None},
        )
        ctx = d.context()
        p = ctx.new_page()
        try:
            p.goto(d.s.endpoint(f))
            require(p.url.startswith(d.lab.issuer + "/"), "ordinary_origin")
            p.locator("#username").fill("u4")
            p.locator("#password").fill(d.lab.users["u4"])
            p.locator("#kc-login").click()
            if outside and not f.callback:
                button = p.locator(
                    'input[name="accept"],button[name="accept"],#kc-accept,button#accept'
                )
                button.first.click(timeout=9000)
            p.wait_for_url("**/done")
            require(f.callback.get("iss") == d.lab.issuer, "ordinary_iss")
            response = f.exchange(**({"resource": A} if outside else {}))
            require(response.status_code == 200, "public_control")
            pair = response.json()
            identity = d.s.verify(pair["id_token"], d.lab.clients[who], f.nonce)
            require(identity["sub"] == d.s.local_users["u4"], "ordinary_subject")
            return pair["access_token"]
        finally:
            p.close()

    def principal(self, role):
        if role in self.cache and self.cache[role][0] > time.time() + 15:
            return self.cache[role][1]
        d = self.d
        if role == "ordinary":
            raw = self.login(role)
            client = PUBLIC
        else:
            client = "d0-op-" + role
            result = d.lab.call(
                "POST",
                d.s.md["token_endpoint"],
                data={
                    "client_id": client,
                    "client_secret": d.lab.review_secrets[role],
                    "grant_type": "client_credentials",
                },
            )
            require(result.status_code == 200, "operator_login")
            raw = result.json()["access_token"]
        # Do not use the Gateway cache for admin validation, including during key diagnostics.
        keys = d.lab.call("GET", d.s.md["jwks_uri"]).json()["keys"]
        kid = jwt.get_unverified_header(raw)["kid"]
        pub = next(k for k in keys if k["kid"] == kid and k.get("alg") == "RS256")
        claims = jwt.decode(
            raw,
            jwt.PyJWK.from_dict(pub).key,
            algorithms=["RS256"],
            issuer=d.lab.issuer,
            audience=ADMIN,
            options={"require": ["exp", "iat", "sub", "azp"]},
        )
        rights = sorted(
            claims.get("resource_access", {})
            .get("realm-management", {})
            .get("roles", [])
        )
        self.controls[role] = dict(
            signed=True,
            admin_audience=True,
            api_scope="kc-admin-api" in claims.get("scope", "").split(),
            expected_client=claims["azp"] == client,
            roles=rights,
            assigned_subset=set(OP.get(role, [])) <= set(rights),
            machine=role != "ordinary",
        )
        info = self.controls[role]
        require(
            info["expected_client"] and info["assigned_subset"] and info["api_scope"],
            "operator_claims",
        )
        if "realm-admin" in rights or (role in ("ordinary", "empty") and rights):
            raise d.stop("operator_scope")
        self.cache[role] = (claims["exp"], raw)
        self.identities[role] = (client, claims["sub"])
        return raw

    def api(self, role, method, path, data=None, *, correlation=None):
        require(
            not path.startswith("/") and ".." not in path and "://" not in path,
            "relative_admin",
        )
        url = (
            lab.AS + "/admin/serverinfo"
            if path == "@info"
            else ADMIN + ("/" + path if path else "")
        )
        return self.d.lab.call(
            method,
            url,
            headers={
                "Authorization": "Bearer " + self.principal(role),
                **({"X-D0-Request": correlation} if correlation else {}),
            },
            json=data,
        )

    def get(self, path, role="inspect"):
        r = self.api(role, "GET", path)
        require(r.status_code == 200, "observer_http_" + str(r.status_code))
        return r.json()

    def runtime(self):
        d = self.d
        o = d.note("server_info")
        info = self.get("@info", "realm")
        flags = {f.get("name"): f.get("enabled") for f in info.get("features", [])}
        o.update(
            version=info.get("systemInfo", {}).get("version"),
            flags={
                k: flags.get(k)
                for k in [
                    "RESOURCE_INDICATORS",
                    "PERSISTENT_USER_SESSIONS",
                    "CIMD",
                    "CLUSTERLESS",
                ]
            },
        )
        spis = info.get("providers", {})
        details = {}
        for k, v in spis.items():
            if "session" not in k.lower():
                continue
            for impl, rep in v.get("providers", {}).items():
                for name, value in (rep.get("operationalInfo") or {}).items():
                    if name.lower() in (
                        "usecaches",
                        "sessionexpirationperiod",
                        "persistentusersessions",
                    ):
                        if (
                            str(value).lower() in ("true", "false")
                            or str(value).isdigit()
                        ):
                            details[k + "." + impl + "." + name] = str(value)
        o["session_info"] = details
        o["cache_local"] = "--cache=local" in d.lab.stack["services"]["app"]["command"]
        o["issuer_checked"] = d.s.md["issuer"] == d.lab.issuer
        require(
            o["version"] == "26.8.3" and o["flags"]["RESOURCE_INDICATORS"] is True,
            "runtime_flags",
        )
