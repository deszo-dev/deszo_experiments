"""Keycloak local federation and administration controls, no external accounts."""

from urllib.parse import urlsplit
from checks import Flow, require, status
from lab import AS, UP, WEB


def kc(t, method, path, data=None, ordinary=False, up=None):
    base = UP if up else AS
    realm = up or "lab"
    if ordinary:
        raw = t.good["web"][1]["access_token"]
    else:
        # The administrative principal only has rights inside this disposable realm.
        token = base + "/realms/" + realm + "/protocol/openid-connect/token"
        r = t.lab.call(
            "POST",
            token,
            data={
                "client_id": "lab-admin",
                "client_secret": t.lab.secrets["admin"],
                "grant_type": "client_credentials",
            },
        )
        require(r.status_code == 200, "realm_admin_" + status(r))
        raw = r.json()["access_token"]
    return t.lab.call(
        method,
        base + "/admin/realms/" + realm + "/" + path,
        json=data,
        headers={"Authorization": "Bearer " + raw},
    )


def crud(t, k):
    entries = [
        (
            "clients",
            {
                "clientId": "temporary-client",
                "publicClient": True,
                "redirectUris": [WEB],
            },
            {"redirectUris": [WEB + "-changed"]},
            "redirectUris",
        ),
        (
            "users",
            {"username": "temporary-user", "enabled": True},
            {"enabled": False},
            "enabled",
        ),
        (
            "client-scopes",
            {"name": "temporary-scope", "protocol": "openid-connect"},
            {"description": "updated"},
            "description",
        ),
        (
            "roles",
            {"name": "temporary-role"},
            {"description": "updated"},
            "description",
        ),
    ]
    evidence = []
    for collection, payload, update, field in entries:
        denied = kc(t, "POST", collection, payload, ordinary=True)
        if denied.status_code not in [401, 403]:
            return t.record(
                k,
                False if denied.ok else "BLOCKED",
                api=collection,
                code=denied.status_code,
            )
        created = kc(t, "POST", collection, payload)
        require(
            created.status_code == 201, "create_" + collection + "_" + status(created)
        )
        ident = created.headers["Location"].rsplit("/", 1)[-1]
        path = collection + "/" + ident
        if collection == "roles":
            path = collection + "/" + payload["name"]
        read = kc(t, "GET", path)
        require(read.status_code == 200, "admin_read_" + collection)
        body = read.json()
        body.update(update)
        changed = kc(t, "PUT", path, body)
        good = kc(t, "GET", path)
        require(
            changed.ok and good.json().get(field) == update[field],
            "update_" + collection,
        )
        deleted = kc(t, "DELETE", path)
        require(
            deleted.ok and kc(t, "GET", path).status_code == 404, "delete_" + collection
        )
        evidence.append(
            [
                collection,
                denied.status_code,
                created.status_code,
                changed.status_code,
                deleted.status_code,
            ]
        )
    audit = kc(t, "GET", "admin-events?max=80")
    operations = (
        {row.get("operationType") for row in audit.json()} if audit.ok else set()
    )
    logged = {"CREATE", "UPDATE", "DELETE"} <= operations
    t.record(k, True if logged else "BLOCKED", crud=evidence, audited=logged)


def external(t, alias, actor):
    s = t.s
    f = Flow(s, "web", extra={"kc_idp_hint": alias})
    ctx = s.context()
    page = ctx.new_page()
    try:
        page.goto(s.endpoint(f), wait_until="domcontentloaded", timeout=17000)
        require(urlsplit(page.url).hostname == "idp.iam.test", "broker_not_reached")
        page.locator("#username").fill("ext-" + actor)
        page.locator("#password").fill(t.lab.users[actor])
        page.locator("#kc-login").click()
        if not f.callback:
            # A first broker login can request profile confirmation. Never confirm an account link here.
            submit = page.locator(
                "#kc-update-profile-form button[type=submit],#kc-update-profile-form input[type=submit]"
            )
            if submit.count():
                submit.first.click()
        if alias == "beta" and not f.callback:
            text = page.locator("body").inner_text().lower()
            if any(
                term in text
                for term in (
                    "already exists",
                    "link account",
                    "link your account",
                    "existing account",
                )
            ):
                return None
        page.wait_for_url("**/done", timeout=11000)
        response = f.exchange()
        require(response.ok, "federated_exchange_" + status(response))
        claims = s.verify(response.json()["id_token"], s.lab.clients["web"], f.nonce)
        return (claims["iss"], claims["sub"])
    finally:
        ctx.close()


def repeat(t, k):
    first = external(t, "alpha", "u1")
    require(first is not None, "first_login")
    t.broker = {first: "u1"}
    second = external(t, "alpha", "u1")
    t.record(
        k,
        t.broker.get(second) == "u1",
        first=True,
        stable=second == first,
        upstream="alpha",
    )


def collision(t, k):
    require(hasattr(t, "broker"), "first_federation_missing")
    second = external(t, "beta", "u3")
    if second in t.broker:
        return t.record(k, False, separate_identity=False)
    users = kc(t, "GET", "users?username=ext-u1&exact=true", up="alpha")
    require(users.ok and len(users.json()) == 1, "upstream_admin")
    u = users.json()[0]
    changed = kc(
        t,
        "PUT",
        "users/" + u["id"],
        {"email": "moved@example.test", "emailVerified": True},
        up="alpha",
    )
    require(changed.ok, "email_change")
    check = external(t, "alpha", "u1")
    t.record(
        k,
        check in t.broker,
        second="challenge" if second is None else "distinct",
        stable_after_change=check in t.broker,
    )


def sessions(t, k):
    actor = "u2"
    f = t.s.login(Flow(t.s, "web"), actor=actor)
    r = f.exchange()
    require(r.ok, "session_control")
    uid = t.s.verify(r.json()["id_token"], t.lab.clients["web"], f.nonce)["sub"]
    path = "users/" + uid
    before = kc(t, "GET", path + "/sessions")
    require(before.ok and len(before.json()) > 0, "no_session")
    logout = kc(t, "POST", path + "/logout")
    after = kc(t, "GET", path + "/sessions")
    renewal = t.s.token(
        "web", grant_type="refresh_token", refresh_token=r.json()["refresh_token"]
    )
    t.record(
        k,
        False if renewal.ok else "BLOCKED",
        logout=logout.status_code,
        cleared=after.ok and len(after.json()) == 0,
        renewal=status(renewal),
        reason="consent_and_reset_transitions_not_confirmed",
    )


def identity_cases(t):
    for k, fn in [
        ("I01", repeat),
        ("I02", collision),
        ("I05", sessions),
        ("I07", crud),
    ]:
        t.check(k, lambda name: fn(t, name))


def managed_catalog(t, k):
    """Check the approved manager's catalog and ordinary access for a new, temporary client."""
    lab = t.lab
    actor = t.good["web"][1]["access_token"]
    events = []
    if t.arm == "A5":
        api = AS + "/api/"
        items = [
            (
                "applications",
                {
                    "name": "Temporary",
                    "type": "Native",
                    "oidcClientMetadata": {
                        "redirectUris": [WEB],
                        "postLogoutRedirectUris": [],
                    },
                },
                {
                    "oidcClientMetadata": {
                        "redirectUris": [WEB + "-new"],
                        "postLogoutRedirectUris": [],
                    }
                },
            ),
            ("users", {"username": "temporary"}, {"name": "Edited"}),
            (
                "roles",
                {"name": "Temporary", "description": "Test"},
                {"description": "Edited"},
            ),
            (
                "resources/" + lab.created["rs"]["id"] + "/scopes",
                {"name": "temporary"},
                {"description": "Edited"},
            ),
        ]

        def manager(method, path, body=None):
            return t.s.manage(method, path, body)
    else:
        api = lab.issuer
        items = [
            (
                "clients",
                dict(
                    id="temporary",
                    name="Temporary",
                    redirect_uris=[WEB],
                    confidential=False,
                ),
                dict(redirect_uris=[WEB + "-new"]),
            ),
            (
                "users",
                dict(
                    email="temporary@example.test",
                    given_name="Lab",
                    family_name="Test",
                    roles=["user"],
                ),
                dict(given_name="Edited"),
            ),
            ("roles", dict(role="temporary"), dict(role="edited")),
            ("scopes", dict(name="temporary"), dict(name="edited")),
        ]

        def manager(method, path, body=None):
            return lab.call(
                method,
                api + path,
                json=body,
                headers={"Authorization": "API-Key automation$" + lab.secrets["admin"]},
            )

    for path, body, update in items:
        ordinary = lab.call(
            "POST", api + path, json=body, headers={"Authorization": "Bearer " + actor}
        )
        row = {"kind": path.split("/")[-1], "ordinary": ordinary.status_code}
        events.append(row)
        if ordinary.ok:
            return t.record(k, False, events=events, reason="ordinary_allowed")
        created = manager("POST", path, body)
        row["create"] = created.status_code
        if not created.ok:
            continue
        item = created.json()
        if not isinstance(item, dict) or not item.get("id"):
            continue
        uri = path + "/" + item["id"]
        original = manager("GET", uri)
        row["read"] = original.status_code
        if original.ok:
            data = original.json() if t.arm == "A6" else {}
            data.update(update)
            changed = manager("PUT" if t.arm == "A6" else "PATCH", uri, data)
            row["edit"] = changed.status_code
            if changed.ok:
                check = manager("GET", uri)
                if check.ok:
                    row["verified"] = all(
                        check.json().get(f) == v for f, v in update.items()
                    )
        row["delete"] = manager("DELETE", uri).status_code
    # A CRUD round trip alone says nothing about audit retention or the set of audit events.
    t.record(k, "BLOCKED", events=events, reason="admin_audit_or_crud_incomplete")
