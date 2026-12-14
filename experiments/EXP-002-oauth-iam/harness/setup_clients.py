"""Create only synthetic clients and policies via vendor-supported management APIs."""

from lab import ADMIN, AS, RS


def rauthy(s):
    lab = s.lab
    headers = {"Authorization": "API-Key automation$" + lab.secrets["admin"]}
    for name, cid in lab.clients.items():
        uri = lab.issuer + "clients/" + cid
        r = lab.call("GET", uri, headers=headers)
        if r.status_code != 200:
            return "get_client_" + str(r.status_code)
        client = r.json()
        client["default_aud"] = [RS]
        client.pop("id", None)
        r = lab.call("PUT", uri, json=client, headers=headers)
        if not r.ok:
            return "put_client_" + str(r.status_code)
        if RS not in (
            lab.call("GET", uri, headers=headers).json().get("default_aud") or []
        ):
            return "audience_not_applied"
    return "configured"


def authplane(s):
    lab = s.lab
    headers = {"Authorization": "Bearer " + lab.secrets["admin"]}
    uri = ADMIN + "/admin/"
    scopes = ["research:read", "research:execute"]
    res = dict(
        slug="research",
        display_name="Research",
        backend_kind="mint",
        uri=RS,
        scopes=[dict(name=scope, description="Synthetic lab") for scope in scopes],
    )
    r = lab.call("POST", uri + "resources", headers=headers, json=res)
    if r.status_code != 201:
        return "create_resource_" + str(r.status_code)
    for key in lab.clients:
        machine = key == "svc"
        client = dict(
            client_name="Test " + key,
            redirect_uris=[] if machine else [lab.redirect[key]],
            grant_types=["client_credentials"]
            if machine
            else ["authorization_code", "refresh_token"],
            response_types=[] if machine else ["code"],
            scope="research:read" if machine else " ".join(scopes),
            token_endpoint_auth_method="none"
            if key == "native"
            else "client_secret_post",
        )
        r = lab.call("POST", uri + "clients", json=client, headers=headers)
        if r.status_code != 201:
            return "create_" + key + "_" + str(r.status_code)
        lab.clients[key] = r.json()["client_id"]
        if key != "native":
            lab.secrets[key] = r.json()["client_secret"]
    return "configured"


def prepare(s):
    if s.lab.arm == "A5":
        return logto(s)
    if s.lab.arm == "A6":
        return rauthy(s)
    if s.lab.arm == "A9":
        return authplane(s)
    return "configured"


def logto(s):
    lab = s.lab
    if not hasattr(lab, "management"):
        ctx = s.context()
        try:
            page = ctx.new_page()
            page.goto(ADMIN, wait_until="domcontentloaded")
            page.get_by_text("Create account", exact=True).first.click(timeout=10000)
            page.locator("[name=identifier]").first.fill("laboperator")
            page.locator("button[type=submit]").first.click()
            page.locator("input[name=newPassword]").fill(lab.users["operator"])
            page.locator("input[name=confirmPassword]").fill(lab.users["operator"])
            page.locator("button[type=submit]").first.click()
            with page.expect_request(
                lambda r: r.url.startswith(AS + "/api/applications"), timeout=18000
            ) as q:
                page.get_by_text("Applications", exact=True).first.click(timeout=15000)
            # Only the newly issued management grant in this disposable browser context.
            lab.management = {"Authorization": q.value.header_value("authorization")}
        finally:
            ctx.close()

    def manage(method, path, body=None):
        return lab.call(method, AS + "/api/" + path, json=body, headers=lab.management)

    s.manage = manage

    def create(path, **props):
        r = manage("POST", path, props)
        if not r.ok:
            from checks import Incomplete

            raise Incomplete(
                "management_" + path.split("/")[0] + "_" + str(r.status_code)
            )
        return (
            r.json()
            if "json" in r.headers.get("content-type", "") and r.content
            else {}
        )

    if not hasattr(lab, "created"):
        lab.created = {}

    def once(key, *args, **kwargs):
        if key not in lab.created:
            lab.created[key] = create(*args, **kwargs)
        return lab.created[key]

    api = once("rs", "resources", name="Research", indicator=RS, accessTokenTtl=300)
    scopes = [
        once(
            name,
            "resources/" + api["id"] + "/scopes",
            name="research:" + name,
            description="Test",
        )["id"]
        for name in ["read", "execute"]
    ]
    for key, kind in [
        ("web", "Traditional"),
        ("native", "Native"),
        ("svc", "MachineToMachine"),
    ]:
        props = {}
        if key != "svc":
            props = dict(
                oidcClientMetadata=dict(
                    redirectUris=[lab.redirect[key]], postLogoutRedirectUris=[]
                ),
                customClientMetadata=dict(
                    refreshTokenTtlInDays=1,
                    rotateRefreshToken=True,
                    alwaysIssueRefreshToken=True,
                ),
            )
        app = once(key, "applications", name="Lab " + key, type=kind, **props)
        lab.clients[key] = app["id"]
        if key != "native":
            secret = once(
                key + "Secret",
                "applications/" + app["id"] + "/secrets",
                name="synthetic",
            )
            lab.secrets[key] = secret["value"]
    for kind in ("User", "MachineToMachine"):
        role = once(
            kind,
            "roles",
            type=kind,
            name="Research" + kind,
            description="Lab",
            scopeIds=scopes if kind == "User" else scopes[:1],
        )
        if kind == "User":
            for name in ("u1", "u2", "u3", "u4"):
                user = once(
                    name, "users", username="lab" + name, password=lab.users[name]
                )
                once(
                    name + "Role",
                    "users/" + user["id"] + "/roles",
                    roleIds=[role["id"]],
                )
        else:
            if "svcRole" not in lab.created and any(
                x.get("id") == lab.clients["svc"]
                for x in manage("GET", "roles/" + role["id"] + "/applications").json()
            ):
                lab.created["svcRole"] = {}
            once(
                "svcRole",
                "roles/" + role["id"] + "/applications",
                applicationIds=[lab.clients["svc"]],
            )
    return "configured"
