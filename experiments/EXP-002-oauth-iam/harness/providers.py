"""Provider-specific bootstrap, using supported imports and admin APIs only."""

import base64
import secrets
from lab import AS, ADMIN, UP, WEB, RS, write


def user(lab, name, email=None):
    return dict(
        username=name,
        enabled=True,
        emailVerified=True,
        firstName="Test",
        lastName="Lab",
        email=email or name + "@example.test",
        credentials=[dict(type="password", value=lab.users[name], temporary=False)],
    )


def kc_client(cid, password, redirects, machine=False):
    return dict(
        clientId=cid,
        enabled=True,
        protocol="openid-connect",
        fullScopeAllowed=True,
        publicClient=password is None,
        **({"secret": password} if password else {}),
        standardFlowEnabled=not machine,
        implicitFlowEnabled=False,
        directAccessGrantsEnabled=False,
        serviceAccountsEnabled=machine,
        redirectUris=redirects,
        attributes={"pkce.code.challenge.method": "S256"} if not machine else {},
    )


def upstream(lab, redirect):
    lab.has_idp = True
    p = lab.path / "idp"
    p.mkdir()
    for idp, name in [("alpha", "u1"), ("beta", "u3")]:
        c = kc_client("broker", lab.secrets["up"], [redirect.format(alias=idp)])
        c["attributes"] = {}
        manager = kc_client("lab-admin", lab.secrets["admin"], [], True)
        service = dict(
            username="service-account-lab-admin",
            enabled=True,
            serviceAccountClientId="lab-admin",
            clientRoles={
                "realm-management": ["manage-users", "query-users", "view-users"]
            },
        )
        write(
            p / (idp + "-realm.json"),
            dict(
                realm=idp,
                enabled=True,
                sslRequired="all",
                users=[
                    {
                        **user(lab, name, "collision@example.test"),
                        "username": "ext-" + name,
                    },
                    service,
                ],
                clients=[c, manager],
            ),
        )
    lab.service(
        "up",
        "A1",
        1.35,
        1580,
        command=[
            "start",
            "--import-realm",
            "--db=dev-mem",
            "--cache=local",
            "--http-enabled=true",
            "--proxy-headers=xforwarded",
            "--hostname=" + UP,
        ],
        volumes=[lab.mount("idp", "/opt/keycloak/data/import")],
    )


def keycloak(lab):
    lab.issuer = AS + "/realms/lab"
    upstream(lab, lab.issuer + "/broker/{alias}/endpoint")
    identity = []
    for alias in ["alpha", "beta"]:
        base = UP + "/realms/" + alias
        proto = base + "/protocol/openid-connect/"
        cfg = dict(
            issuer=base,
            clientId="broker",
            clientSecret=lab.secrets["up"],
            authorizationUrl=proto + "auth",
            tokenUrl=proto + "token",
            userInfoUrl=proto + "userinfo",
            jwksUrl=proto + "certs",
            useJwksUrl="true",
            validateSignature="true",
            pkceEnabled="true",
            pkceMethod="S256",
            clientAuthMethod="client_secret_post",
            defaultScope="openid email profile",
        )
        identity.append(
            dict(
                alias=alias,
                providerId="oidc",
                enabled=True,
                trustEmail=True,
                firstBrokerLoginFlowAlias="first broker login",
                config=cfg,
            )
        )
    clients = []
    for who in ["native", "web", "svc", "admin"]:
        cid = lab.clients.get(who, "lab-admin")
        c = kc_client(
            cid,
            lab.secrets.get(who),
            [lab.redirect[who]] if who in lab.redirect else [],
            who in ("svc", "admin"),
        )
        if who != "admin":
            c.update(
                defaultClientScopes=["basic"],
                optionalClientScopes=["research:read"]
                + ([] if who == "svc" else ["research:execute"]),
            )
            c["protocolMappers"] = [
                dict(
                    name="lab-rs",
                    protocol="openid-connect",
                    protocolMapper="oidc-audience-mapper",
                    config={
                        "included.custom.audience": RS,
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    },
                )
            ]
        clients.append(c)
    roles = {"realm-management": ["realm-admin"]}
    users = [user(lab, u) for u in lab.users if u != "operator"]
    users.append(
        dict(
            username="service-account-lab-admin",
            enabled=True,
            serviceAccountClientId="lab-admin",
            clientRoles=roles,
        )
    )
    scopes = [
        dict(
            name=s,
            protocol="openid-connect",
            attributes={"include.in.token.scope": "true"},
        )
        for s in ["research:read", "research:execute", "research:admin"]
    ]
    scopes.append(
        dict(
            name="basic",
            protocol="openid-connect",
            protocolMappers=[
                dict(
                    name="subject",
                    protocol="openid-connect",
                    protocolMapper="oidc-sub-mapper",
                    config={
                        "access.token.claim": "true",
                        "id.token.claim": "true",
                        "introspection.token.claim": "true",
                    },
                )
            ],
        )
    )
    clients[-1]["defaultClientScopes"] = ["basic"]
    clients[-1]["protocolMappers"] = [
        dict(
            name="management-roles",
            protocol="openid-connect",
            protocolMapper="oidc-usermodel-client-role-mapper",
            config={
                "usermodel.clientRoleMapping.clientId": "realm-management",
                "claim.name": "resource_access.realm-management.roles",
                "multivalued": "true",
                "access.token.claim": "true",
                "jsonType.label": "String",
            },
        )
    ]
    realm = dict(
        realm="lab",
        enabled=True,
        sslRequired="all",
        registrationAllowed=False,
        accessTokenLifespan=300,
        accessCodeLifespan=60,
        ssoSessionMaxLifespan=86400,
        revokeRefreshToken=True,
        refreshTokenMaxReuse=0,
        users=users,
        clients=clients,
        clientScopes=scopes,
        identityProviders=identity,
        eventsEnabled=True,
        adminEventsEnabled=True,
    )
    write(lab.path / "lab-realm.json", realm)
    write(
        lab.path / "keycloak.conf",
        "db=postgres\ndb-url=jdbc:postgresql://db:5432/lab\ndb-username=lab\ndb-password="
        + lab.secrets["db"],
    )
    lab.service(
        "app",
        "A1",
        3,
        3104,
        depends_on=lab.postgres(),
        command=[
            "start",
            "--import-realm",
            "--cache=local",
            "--http-enabled=true",
            "--proxy-headers=xforwarded",
            "--hostname=" + AS,
            "--truststore-paths=/opt/keycloak/conf/ca.pem",
        ],
        volumes=[
            lab.mount("lab-realm.json", "/opt/keycloak/data/import/lab-realm.json"),
            lab.mount("ca.pem", "/opt/keycloak/conf/ca.pem"),
            lab.mount("keycloak.conf", "/opt/keycloak/conf/keycloak.conf"),
        ],
    )


def rauthy(lab):
    lab.issuer = AS + "/auth/v1/"
    lab.stack["networks"]["lab"]["ipam"] = {"config": [{"subnet": "172.30.231.0/28"}]}
    lab.scope = "openid profile email research:read"
    directory = lab.path / "bootstrap"
    directory.mkdir()
    import time

    write(
        directory / "api_keys.json",
        [
            dict(
                name="automation",
                exp=int(time.time()) + 2400,
                secret={"Plain": lab.secrets["admin"]},
                access=[
                    dict(group=g, access_rights=["read", "create", "update", "delete"])
                    for g in ("Clients", "Users", "Roles", "Scopes")
                ],
            )
        ],
    )
    write(
        directory / "users.json",
        [
            dict(
                email=u + "@example.test",
                given_name="Test",
                family_name="Lab",
                password={"Plain": lab.users[u]},
                roles=["user"],
                enabled=True,
                email_verified=True,
            )
            for u in ("u1", "u2", "u3", "u4")
        ],
    )
    scopes = ["research:read", "research:execute"]
    write(directory / "scopes.json", [{"name": s} for s in scopes])
    clients = []
    for name, cid in lab.clients.items():
        machine = name == "svc"
        enabled = (
            ["client_credentials"]
            if machine
            else ["authorization_code", "refresh_token"]
        )
        scopes = (
            ["research:read"]
            if machine
            else ["openid", "profile", "email", "research:read", "research:execute"]
        )
        c = dict(
            id=cid,
            enabled=True,
            redirect_uris=[lab.redirect.get(name, WEB)],
            flows_enabled=enabled,
            access_token_alg="RS256",
            id_token_alg="RS256",
            auth_code_lifetime=60,
            access_token_lifetime=300,
            scopes=scopes,
            default_scopes=["research:read"] if machine else ["openid"],
            force_mfa=False,
        )
        if name in lab.secrets:
            c["secret"] = {"Plain": lab.secrets[name]}
        if not machine:
            c["challenges"] = ["S256"]
        clients.append(c)
    write(directory / "clients.json", clients)
    config = f"""[bootstrap]
admin_email = "operator@example.test"
password_plain = "{lab.users["operator"]}"
bootstrap_dir = "/app/bootstrap"
[cluster]
node_id = 1
secret_raft = "{secrets.token_hex(24)}"
secret_api = "{secrets.token_hex(24)}"
[encryption]
keys = ["lab/{base64.b64encode(secrets.token_bytes(32)).decode()}"]
key_active = "lab"
[lifetimes]
refresh_token_lifetime = "1d"
refresh_token_grace_time = "0s"
[server]
scheme = "http"
pub_url = "as.iam.test:19443"
proxy_mode = true
trusted_proxies = ["172.30.231.0/28"]
http_workers = 2
[webauthn]
rp_id = "as.iam.test"
rp_origin = "{AS}"
"""
    write(lab.path / "config.toml", config)
    lab.service(
        "app",
        "A6",
        3.74,
        3840,
        volumes=[
            lab.volume("data", "/app/data"),
            lab.mount("bootstrap", "/app/bootstrap"),
            lab.mount("config.toml", "/app/config.toml"),
        ],
    )


def configure(lab):
    {"A1": keycloak, "A6": rauthy, "A5": logto, "A7": casdoor, "A9": authplane}[
        lab.arm
    ](lab)
    lab.discovery = lab.issuer.rstrip("/") + "/.well-known/openid-configuration"


def logto(lab):
    lab.issuer = AS + "/oidc"
    lab.app_port = 3001
    lab.admin_port = 3002
    lab.resource = True
    lab.scope = "openid offline_access research:read"
    write(lab.path / "db.uri", "postgres://lab:" + lab.secrets["db"] + "@db:5432/lab")
    lab.service(
        "app",
        "A5",
        3,
        3104,
        depends_on=lab.postgres(),
        entrypoint=[
            "sh",
            "-ec",
            "export DB_URL=$$(cat /run/db.uri); npm run cli db seed -- --swe --dapc && exec npm start",
        ],
        volumes=[lab.mount("db.uri", "/run/db.uri")],
        environment={
            "ENDPOINT": AS,
            "ADMIN_ENDPOINT": ADMIN,
            "TRUST_PROXY_HEADER": "1",
        },
    )


def casdoor(lab):
    lab.app_port = 8000
    lab.resource = True
    root = lab.path / "conf"
    root.mkdir()
    cfg = f"""appname = casdoor
httpport = 8000
runmode = prod
copyrequestbody = true
driverName = postgres
dataSourceName = "user=lab password={lab.secrets["db"]} host=db port=5432 sslmode=disable dbname=lab"
dbName = lab
showSql = false
isDemoMode = false
origin = "{AS}"
originFrontend = "{AS}"
initAdminPassword = "{lab.users["operator"]}"
radiusSecret = "{secrets.token_hex(32)}"
defaultLanguage = en
defaultApplication = app-built-in
initDataFile = "/conf/init_data.json"
initDataNewOnly = true
frontendBaseDir = "../cc_0"
logConfig = {{"adapter":"console","level":3}}"""
    write(root / "app.conf", cfg)
    apps = []
    for name, cid in lab.clients.items():
        machine = name == "svc"
        app = dict(
            owner="admin",
            name=cid,
            displayName=cid,
            organization="fixture",
            cert="lab-signing",
            clientId=cid,
            clientSecret=lab.secrets.get(name, ""),
            enableSignUp=False,
            enablePassword=True,
            signinMethods=[
                {"name": "Password", "displayName": "Password", "rule": "All"}
            ],
            tokenFormat="JWT",
            expireInHours=1,
            refreshExpireInHours=24,
            enableCodeSignin=False,
            redirectUris=[] if machine else [lab.redirect[name]],
            grantTypes=["client_credentials"]
            if machine
            else ["authorization_code", "refresh_token"],
        )
        apps.append(app)
    users = [
        dict(
            owner="fixture",
            name=u,
            displayName="Synthetic " + u,
            type="normal-user",
            password=lab.users[u],
            email=u + "@example.test",
            isAdmin=False,
        )
        for u in ("u1", "u2", "u3", "u4")
    ]
    org = dict(
        owner="admin",
        name="fixture",
        displayName="Fixture",
        passwordType="bcrypt",
        languages=["en"],
        defaultApplication="lab-native",
    )
    cert = dict(
        owner="admin",
        name="lab-signing",
        displayName="Lab",
        scope="JWT",
        type="x509",
        cryptoAlgorithm="RS256",
        bitSize=2048,
        expireInYears=1,
    )
    write(
        root / "init_data.json",
        {"organizations": [org], "certs": [cert], "applications": apps, "users": users},
    )
    lab.service(
        "app",
        "A7",
        3,
        3104,
        depends_on=lab.postgres(),
        environment={"RUNNING_IN_DOCKER": "true"},
        volumes=[lab.mount("conf", "/conf")],
    )


def authplane(lab):
    lab.app_port = 9000
    lab.admin_port = 9001
    lab.resource = True
    lab.scope = "research:read"
    upstream(lab, AS + "/oidc/callback")
    lab.stack["services"]["up"]["command"] = [
        x.replace("dev-mem", "dev-file") for x in lab.stack["services"]["up"]["command"]
    ]
    lab.stack["services"]["up"]["volumes"].append(
        lab.volume("updata", "/opt/keycloak/data")
    )
    config = f"""server:
  issuer: "{AS}"
admin:
  api_key: "{lab.secrets["admin"]}"
session:
  secure: true
  secret: "{lab.secrets["session"]}"
storage:
  driver: sqlite
  sqlite:
    path: /data/authserver.db
signing:
  key_path: /data/keys
dcr:
  mode: admin_only
  default_token_expiry: 5m
  default_refresh_expiry: 24h
client_credentials:
  enabled: true
  token_expiry: 5m
oidc:
  enabled: true
  issuer: "{UP}/realms/alpha"
  client_id: broker
  client_secret: "{lab.secrets["up"]}"
  redirect_uri: "{AS}/oidc/callback"
  display_name: Laboratory
  scopes: [openid, email, profile]
  include_groups_scope: false
  show_local_login: false
"""
    write(lab.path / "auth.yaml", config)
    lab.service(
        "app",
        "A9",
        2.25,
        2160,
        command=["serve", "--config", "/etc/authserver/config.yaml"],
        environment={"SSL_CERT_FILE": "/etc/authserver/ca.pem"},
        volumes=[
            lab.mount("auth.yaml", "/etc/authserver/config.yaml"),
            lab.mount("ca.pem", "/etc/authserver/ca.pem"),
            lab.volume("data", "/data"),
        ],
    )
