"""Targeted, one upstream D0 only. Keep provider-local fixtures separate from App identity."""

import json
import re
import secrets
import time
from copy import copy, deepcopy
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from accounts import Accounts, Identity
from checks import Flow, require, status
from identity import kc
from provider_v1 import Browser, CFG, DISCOVERY, lab, providers
from read_gateway import serve
from transport import A, READ, Client


ARM = json.loads((Path(__file__).parent / "arms/A9-MINT.json").read_bytes())
UPSTREAM = ARM["upstream"]
META = lab.AS + "/.well-known/oauth-authorization-server"
PEERS = ("chat", "codex")


def verified(raw, keys, alg, issuer, audience):
    header = jwt.get_unverified_header(raw)
    matches = [
        k
        for k in keys
        if k.get("kid") == header["kid"]
        and k.get("alg", alg) == alg
        and k.get("use", "sig") == "sig"
    ]
    require(len(matches) == 1 and header.get("alg") == alg, "signing_key")
    key = jwt.PyJWK.from_dict(matches[0], algorithm=alg)
    return jwt.decode(
        raw,
        key.key,
        algorithms=[alg],
        issuer=issuer,
        audience=audience,
        options={"require": ["iss", "aud", "sub", "exp", "iat"]},
    )


class Mint:
    def __init__(self, s):
        self.keys = s.keys
        self.allowed = {s.lab.clients[k] for k in PEERS}

    def check(self, raw):
        require(jwt.get_unverified_header(raw).get("typ") == "at+jwt", "purpose")
        c = verified(raw, self.keys, "ES256", lab.AS, A)
        require(
            c["aud"] in ([A], A)
            and c["client_id"] in self.allowed
            and c["sub"]
            and c["sub"] != c["client_id"]
            and c["scope"].split() == [READ],
            "mint_contract",
        )
        return c

    def identity(self, raw, uri):
        require(uri == A, "uri")
        c = self.check(raw)
        require(c["exp"] - c["iat"] == 300, "at_duration")
        return Identity(c["iss"], c["sub"], c["client_id"], c["iat"], c["exp"], True)


class Composition(lab.Lab):
    def __init__(self, run_id):
        super().__init__("A9")
        self.run_id = run_id
        self.labels[lab.LABEL] = run_id
        self.app_port, self.admin_port = 9000, 9001
        self.has_idp = self.resource = True
        self.scope = READ
        self.clients = {"web": "deszo-web"}
        self.redirect = {k: c["callback"] for k, c in ARM["clients"].items()}

    def configure(self):
        require(
            UPSTREAM == lab.UP + "/realms/alpha"
            and lab.WEB == self.redirect["web"]
            and ARM["authplane"]["resource"] == A,
            "origins",
        )
        p = self.path / "idp"
        p.mkdir()
        broker = providers.kc_client(
            "broker", self.secrets["up"], [lab.AS + "/oidc/callback"]
        )
        web = providers.kc_client(self.clients["web"], self.secrets["web"], [lab.WEB])
        manager = providers.kc_client("lab-admin", self.secrets["admin"], [], True)
        manager.update(
            defaultClientScopes=["basic", "roles", "kc-admin-api"],
            optionalClientScopes=[],
        )
        service = dict(
            username="service-account-lab-admin",
            enabled=True,
            serviceAccountClientId="lab-admin",
            clientRoles={
                "realm-management": [
                    "manage-users",
                    "query-users",
                    "view-users",
                    "view-realm",
                ]
            },
        )
        people = [
            {
                **providers.user(self, n, "collision@example.test"),
                "username": "ext-" + n,
            }
            for n in ("u1", "u3")
        ]
        lab.write(
            p / "alpha-realm.json",
            dict(
                realm="alpha",
                enabled=True,
                sslRequired="all",
                eventsEnabled=True,
                duplicateEmailsAllowed=True,
                loginWithEmailAllowed=False,
                registrationEmailAsUsername=False,
                users=people + [service],
                clients=[broker, web, manager],
            ),
        )
        lab.write(
            self.path / "kc.conf",
            "db=postgres\ndb-url=jdbc:postgresql://db:5432/lab\ndb-username=lab\ndb-password="
            + self.secrets["db"]
            + "\n",
        )
        self.service(
            "up",
            "A1",
            1.75,
            1792,
            depends_on=self.postgres(),
            command=[
                "start",
                "--import-realm",
                "--cache=local",
                "--http-enabled=true",
                "--proxy-headers=xforwarded",
                "--hostname=" + lab.UP,
            ],
            environment={"JAVA_OPTS_APPEND": "-XX:TieredStopAtLevel=1"},
            volumes=[
                self.mount("idp", "/opt/keycloak/data/import"),
                self.mount("kc.conf", "/opt/keycloak/conf/keycloak.conf"),
            ],
        )
        config = f"""server:
  issuer: "{lab.AS}"
admin:
  enabled: true
  api_key: "{self.secrets["admin"]}"
session:
  secure: true
  secret: "{self.secrets["session"]}"
storage:
  driver: sqlite
  sqlite:
    path: /data/authserver.db
signing:
  key_path: /data/keys
dcr:
  mode: admin_only
  default_token_expiry: 5m
  default_refresh_expiry: 168h
client_credentials:
  enabled: false
token_exchange:
  enabled: false
cimd:
  enabled: false
oidc:
  enabled: true
  allow_private_addresses: true
  issuer: "{UPSTREAM}"
  client_id: broker
  client_secret: "{self.secrets["up"]}"
  redirect_uri: "{lab.AS}/oidc/callback"
  display_name: Laboratory
  scopes: [openid, email, profile]
  include_groups_scope: false
  show_local_login: false
"""
        lab.write(self.path / "auth.yaml", config)
        self.service(
            "app",
            "A9",
            1.25,
            1408,
            command=["serve", "--config", "/etc/authserver/config.yaml"],
            environment={"SSL_CERT_FILE": "/etc/authserver/ca.pem"},
            volumes=[
                self.mount("auth.yaml", "/etc/authserver/config.yaml"),
                self.mount("ca.pem", "/etc/authserver/ca.pem"),
                self.volume("apdata", "/data"),
            ],
        )

    def gateway(self):
        super().gateway()
        for key, (cpu, mem) in ARM["isolation"]["container_caps"].items():
            self.stack["services"][key].update(
                cpus=cpu, mem_limit=f"{mem}m", memswap_limit=f"{mem}m"
            )

    def admin(self, method, path, **kw):
        return self.call(
            method,
            lab.ADMIN + "/admin/" + path,
            headers={"Authorization": "Bearer " + self.secrets["admin"]},
            **kw,
        )

    def register(self):
        r = self.admin(
            "POST",
            "resources",
            json=dict(
                slug="research",
                display_name="Research",
                backend_kind="mint",
                uri=A,
                scopes=[dict(name=READ, description="Synthetic lab read")],
            ),
        )
        self.log.event("mint_resource", http=r.status_code)
        require(r.status_code == 201, "create_mint")
        cfg = deepcopy(CFG)
        for name in PEERS:
            data = dict(
                client_name="D0 " + name,
                redirect_uris=[self.redirect[name]],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                scope=READ,
                token_endpoint_auth_method="none",
            )
            r = self.admin("POST", "clients", json=data)
            event = self.log.event("register_" + name, http=r.status_code)
            require(r.status_code == 201, "create_static")
            cid = r.json()["client_id"]
            v = self.admin("GET", "clients/" + cid).json()
            event.update(
                exact=v.get("redirect_uris") == data["redirect_uris"],
                public=v.get("token_endpoint_auth_method") == "none",
                grants=set(v.get("grant_types", [])) == set(data["grant_types"]),
                scope=v.get("scope") == READ,
            )
            require(event["public"] and event["exact"], "registration_readback")
            cfg["clients"][name]["id"] = self.clients[name] = cid
        require(self.clients["chat"] != self.clients["codex"], "client_separation")
        return cfg

    def evaluate(self, log, m, stop):
        self.log, self.stop_error = log, stop
        md = self.ready(META)
        self.up_md = self.ready(UPSTREAM + DISCOVERY)
        for issuer, d in [(lab.AS, md), (UPSTREAM, self.up_md)]:
            require(
                d["issuer"] == issuer
                and all(
                    d[k].startswith(issuer + "/")
                    for k in ("jwks_uri", "token_endpoint", "authorization_endpoint")
                ),
                "discovery",
            )
        self.up_keys = self.call("GET", self.up_md["jwks_uri"]).json()["keys"]
        m["ready_s"] = round(time.monotonic() - log.t0, 2)
        log.event(
            "bootstrap",
            issuers_exact=True,
            up_keys=len(self.up_keys),
            s256="S256" in md.get("code_challenge_methods_supported", []),
            iss_parameter=md.get(
                "authorization_response_iss_parameter_supported", False
            ),
        )
        cfg = self.register()
        with Browser(self, md) as s:
            self.s = s
            m["browser"] = self.observed["browser"]
            self.reader = Client(self)
            self.local = Accounts(self.path / "pending.sqlite", lab.D0)
            self.rs = serve(s, cfg, self.local)
            self.rs.verify = Mint(s)
            try:
                self.controls()
            finally:
                self.reader.http.close()

    def page(self, f, actor, ev):
        ctx = self.s.context()
        page = ctx.new_page()
        codes = []

        def observe(r):
            url = urlsplit(r.url)
            if url.netloc == "as.iam.test:19443" and url.path == "/oidc/callback":
                codes.append(r.status)

        page.on("response", observe)
        page.goto(self.s.endpoint(f))
        if urlsplit(page.url).netloc == "as.iam.test:19443":
            page.get_by_text("Laboratory", exact=False).first.click()
        page.locator("#username").wait_for()
        require(page.url.startswith(UPSTREAM + "/"), "upstream_origin")
        page.locator("#username").fill("ext-" + actor)
        page.locator("#password").fill(self.users[actor])
        page.locator("#kc-login").click()
        ev["federation_http"] = codes
        if codes == [409]:
            ev["collision_message"] = (
                "already used by another account" in page.locator("body").inner_text()
            )
            ctx.close()
            return None, None
        if page.url.startswith(lab.AS + "/") and not f.callback:
            allow = page.locator('button[name="action"][value="allow"]')
            if allow.count():
                boxes = page.locator('input[name="scopes"]:checked').evaluate_all(
                    "nodes => nodes.map(n=>n.value)"
                )
                ev["consent_read_only"] = boxes == [READ]
                require(ev["consent_read_only"], "scope_selection")
                remember = page.locator('input[name="remember"]')
                if remember.count():
                    remember.check()
                allow.click()
        ev["state"] = bool(f.callback)
        ev["issuer"] = f.callback.get("iss") == f.suite.lab.issuer
        require("code" in f.callback, "callback")
        page.wait_for_url("**/done")
        ev["exact_return"] = page.url == f.redirect.rsplit("/", 1)[0] + "/done"
        return ctx, page

    def web(self, actor, tag):
        ev = self.log.event(tag)
        upstream = copy(self)
        upstream.issuer, upstream.resource = UPSTREAM, False
        app = Browser(upstream, self.up_md)
        flow = Flow(app, "web", scope="openid email profile")
        ctx, page = self.page(flow, actor, ev)
        r = flow.exchange()
        ev["exchange"] = status(r)
        require(r.status_code == 200, "app_login")
        d = r.json()
        c = verified(
            d["id_token"], self.up_keys, "RS256", UPSTREAM, self.clients["web"]
        )
        require(
            c["nonce"] == flow.nonce
            and c.get("email_verified") is True
            and c.get("email"),
            "web_identity",
        )
        flow.session = secrets.token_urlsafe(30)
        ev["self"] = page.goto(lab.WEB.replace("/cb", "/session")).status
        ev["nonce"] = True
        require(ev["self"] == 200, "bff_binding")
        return c, d, flow, ctx, page

    def receive(self, r, name, ev, prior=None):
        ev["exchange"] = status(r)
        require(r.status_code == 200, "mint_exchange")
        d = r.json()
        c = self.rs.verify.check(d["access_token"])
        require(c["client_id"] == self.clients[name], "client_mismatch")
        ev.update(
            signed=True,
            target_A=True,
            read_only=True,
            static_match=True,
            at_s=c["exp"] - c["iat"],
            refresh_present=bool(d.get("refresh_token")),
            rt_duration_reported_s=d.get("refresh_expires_in"),
            upstream_sub_claim=bool(
                set(c) & {"provider_sub", "upstream_sub", "idp_sub"}
            ),
        )
        if ev["at_s"] != 300:
            raise self.stop_error("static_at_duration")
        if prior:
            ev.update(
                subject_same=c["sub"] == prior[1]["sub"],
                replaced=d.get("refresh_token") != prior[0].get("refresh_token"),
            )
            require(ev["subject_same"], "renew_principal")
        require(ev["refresh_present"], "no_refresh")
        return d, c

    def consent(self, name, actor, tag, collision=False):
        ev = self.log.event(tag, client=name, s256=True)
        f = Flow(self.s, name, scope=READ, extra={"resource": A})
        ctx, page = self.page(f, actor, ev)
        if ctx is None:
            require(collision and ev["collision_message"], "federation_conflict")
            return None
        require(ev["issuer"], "mint_iss")
        try:
            return self.receive(f.exchange(resource=A), name, ev)
        finally:
            ctx.close()

    def renew(self, name, pair, tag, denied=False):
        ev = self.log.event(tag, client=name)
        r = self.s.token(
            name,
            grant_type="refresh_token",
            refresh_token=pair[0]["refresh_token"],
            resource=A,
        )
        if not denied:
            return self.receive(r, name, ev, pair)
        ev.update(exchange=status(r), issued=r.status_code == 200)
        if ev["issued"]:
            raise self.stop_error("renewed_" + tag)
        require(
            r.status_code in (400, 401, 403)
            and r.json().get("error")
            in ("invalid_grant", "access_denied", "invalid_token"),
            "renew_indeterminate",
        )

    def change(self, claims, **values):
        path = "users/" + claims["sub"]

        def request(method, payload=None):
            return kc(self.s, method, path, data=payload, up="alpha")

        entry = request("GET").json()
        require(entry["id"] == claims["sub"], "idp_admin_subject")
        entry.update(values)
        require(request("PUT", entry).status_code == 204, "idp_update")
        read = request("GET").json()
        require(all(read[k] == v for k, v in values.items()), "idp_readback")

    def read(self, pair, item="a1"):
        return self.reader.tool(A, pair[0]["access_token"], item).status_code

    def link_local(self, agent, fixture):
        # A Mint-only test object, never an App-to-Mint link.
        self.local.approve(
            self.rs.verify.identity(agent[0]["access_token"], A), fixture
        )

    def controls(self):
        first = self.consent("chat", "u1", "first_mint")
        self.log.event("restart")
        self.compose("restart", "app", timeout=70)
        fresh = self.ready(META)
        keys = self.call("GET", fresh["jwks_uri"]).json()["keys"]
        self.log.event(
            "restart_result",
            issuer=fresh["issuer"] == lab.AS,
            metadata=all(
                fresh[k] == self.s.md[k]
                for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")
            ),
            same_jwks=keys == self.s.keys,
        )
        require(
            keys and keys == self.s.keys and fresh["issuer"] == lab.AS, "key_continuity"
        )
        chat2 = self.consent("chat", "u1", "after_restart")
        require(chat2[1]["sub"] == first[1]["sub"], "subject_restart")
        app1 = self.web("u1", "web_first")
        app3 = self.web("u3", "web_collision")
        collision = (
            app1[0]["email"] == app3[0]["email"] and app1[0]["sub"] != app3[0]["sub"]
        )
        require(collision, "collision_setup")
        third = self.consent("chat", "u3", "same_email", True)
        if third and third[1]["sub"] == first[1]["sub"]:
            raise self.stop_error("identity_conflation")
        if third is None:
            self.change(app3[0], email="distinct@example.test", emailVerified=True)
            third = self.consent("chat", "u3", "distinct_email")
        self.change(app1[0], email="updated@example.test", emailVerified=True)
        repeat = self.web("u1", "web_change")
        codex = self.consent("codex", "u1", "agent_change")
        users = [
            self.admin("GET", "users/" + p[1]["sub"]).json() for p in (codex, third)
        ]
        self.log.event(
            "mapping",
            app_distinct_same_email=collision,
            mint_distinct=third[1]["sub"] != first[1]["sub"],
            app_stable=repeat[0]["sub"] == app1[0]["sub"],
            app_email_changed=repeat[0]["email"] != app1[0]["email"],
            mint_stable=codex[1]["sub"] == first[1]["sub"],
            provider_visible=all(bool(x.get("provider")) for x in users),
            admin_sub_visible=all("provider_sub" in x for x in users),
            mint_email_changed=users[0].get("email") == repeat[0]["email"],
            external_binding_proven=False,
        )
        require(
            codex[1]["sub"] == first[1]["sub"] and third[1]["sub"] != first[1]["sub"],
            "subject_stability",
        )
        chat = self.renew("chat", first, "static_chat")
        codex = self.renew("codex", codex, "static_codex")
        for pair, user in ((chat, "u1"), (codex, "u1"), (third, "u3")):
            self.link_local(pair, user)
        checks = [self.read(chat), self.read(codex), self.read(third, "b1")]
        refusals = [
            self.reader.tool(A, repeat[1][key], "a1").status_code
            for key in ("access_token", "id_token")
        ]
        self.log.event(
            "read",
            fixture="Mint-local only",
            own=checks,
            upstream_at_and_id=refusals,
            external_google="NOT RUN",
        )
        require(checks == [200] * 3 and refusals == [401, 401], "read_only_controls")
        repeat[2].session = None
        after = repeat[4].reload().status
        self.log.event("ordinary_logout", local_session=after)
        require(after == 403, "app_logout")
        chat = self.renew("chat", chat, "chat_after_logout")
        codex = self.renew("codex", codex, "codex_after_logout")
        self.revoke(chat, chat2, codex, third, repeat[0])
        self.log.event(
            "gate",
            decision="BLOCKED",
            reason="No proven external identity binding. No full qualification.",
        )

    def revoke(self, chat, chat2, codex, third, actor):
        uid, cid = chat[1]["sub"], self.clients["chat"]

        def grants():
            r = self.admin("GET", f"users/{uid}/grants")
            require(r.status_code == 200, "grant_inventory")
            return [
                g
                for g in r.json()["consent_grants"]
                if g["client_id"] == cid and not g.get("revoked_at")
            ]

        def issuances():
            r = self.admin("GET", "issuances", params={"user": uid, "client": cid})
            if r.status_code != 200:
                return dict(http=r.status_code)
            rows = r.json()["issuances"] or []
            return dict(
                http=200,
                total=len(rows),
                active=sum(not v.get("revoked_at") for v in rows),
            )

        def inventory():
            # Only a quiescent 2-family synthetic group. Never accept a partial page.
            r = self.admin(
                "GET", "tokens", params={"user_id": uid, "client_id": cid, "limit": 50}
            )
            require(r.status_code == 200, "family_status")
            d = r.json()
            rows = d["tokens"]
            require(
                len(rows) == d["total"] == 2
                and all(
                    x["user_id"] == uid
                    and x["client_id"] == cid
                    and x["type"] == "authorization_code"
                    and x["resource"] == A
                    and x["scope"].split() == [READ]
                    for x in rows
                ),
                "group_boundaries",
            )
            states = {x["jti"]: x["status"] for x in rows}
            require(len(states) == 2 and all(states), "family_keys")
            return states, any(x.get("expires_at") is not None for x in rows)

        pending = grants()
        require(len(pending) == 1, "grant_key")
        gid = pending[0]["id"]
        prior, expiry = inventory()
        require(set(prior.values()) == {"active"}, "family_setup")
        old = issuances()
        before = self.read(chat), self.read(chat2)
        self.log.event(
            "group",
            active_grants=len(pending),
            read=before,
            inventory=old,
            active_families=len(prior),
            full_page=True,
            family_expiry_reported=expiry,
        )
        require(before == (200, 200), "group_setup")
        rev = self.local.request("u1", cid)
        waiting = self.read(chat)
        self.local = self.rs.accounts = Accounts(self.path / "pending.sqlite", lab.D0)
        reopened = self.read(chat2)
        require(waiting == 403 and reopened == 403, "pending_policy")
        r = self.admin("DELETE", "grants/consent/" + gid)
        event = self.log.event(
            "disconnect",
            pending=waiting,
            reopen=reopened,
            http=r.status_code,
            transitioned=self.local.finish("u1", cid, rev, False, int(time.time())),
            deny_after=self.read(chat),
        )
        require(r.status_code == 204, "grant_delete")
        # Control-plane interruption AFTER the real 204. No fabricated response.
        self.compose("stop", "--timeout", "8", "app", timeout=50)
        unavailable = self.admin(
            "GET", "tokens", params={"user_id": uid, "client_id": cid}
        )
        self.local = self.rs.accounts = Accounts(self.path / "pending.sqlite", lab.D0)
        gap = self.log.event(
            "confirmation_interrupted",
            lookup=unavailable.status_code,
            pending_after_reopen=[self.read(chat), self.read(chat2)],
            peer_read=self.read(codex),
            transitioned=self.local.finish("u1", cid, rev, False, int(time.time())),
        )
        require(
            unavailable.status_code >= 500
            and gap["pending_after_reopen"] == [403, 403]
            and gap["peer_read"] == 200
            and not gap["transitioned"],
            "pending_on_outage",
        )
        self.compose("start", "app", timeout=55)
        require(self.ready(META)["issuer"] == lab.AS, "resume")
        event.update(active_grants=len(grants()), inventory=issuances())
        current, _ = inventory()
        event.update(
            same_families=prior.keys() == current.keys(),
            revoked_state_count=sum(x == "revoked" for x in current.values()),
        )

        for _ in range(5):
            records = self.admin("GET", "audit").json()
            relevant = [
                x["detail"]
                for x in records
                if x.get("client_id") == cid
                and "id=" + gid + " " in x.get("detail", "")
                and "revoked_families=" in x["detail"]
            ]
            if relevant:
                break
            time.sleep(0.4)
        event["matching_audit"] = len(relevant)
        if len(relevant) == 1:
            detail = relevant[0]
            event.update(
                {
                    k: int(n)
                    for k, n in re.findall(
                        r"(revoked_issuances|revoked_families)=(\d+)", detail
                    )
                }
            )
            event.update(
                issuance_failure=" cascade=failed" in detail,
                family_failure=" family_cascade=failed" in detail,
            )
        self.renew("chat", chat, "after_revoke_1", True)
        self.renew("chat", chat2, "after_revoke_2", True)
        final, _ = inventory()
        # Listed states, audit and denial for each independent pre-existing RT
        # must agree. Missing or inconsistent proof keeps the row pending.
        closed = (
            event["active_grants"] == 0
            and event["same_families"]
            and final == current
            and event["revoked_state_count"] == 2
            and event["matching_audit"] == 1
            and not event.get("issuance_failure", True)
            and not event.get("family_failure", True)
            and event.get("revoked_families") == 2
            and old.get("active", 0) > 0
            and event.get("revoked_issuances") == old["active"]
            and event["inventory"].get("active") == 0
            and old["total"] == event["inventory"].get("total")
        )
        transitioned = self.local.finish("u1", cid, rev, closed, int(time.time()))
        self.log.event(
            "confirmation",
            matched_all=closed,
            transitioned=transitioned,
            still_denied=self.read(chat),
            direct_rejections=2,
            scope="known two-family fixture, no concurrent grant creation",
            intra_cascade_error_injected=False,
        )
        codex = self.renew("codex", codex, "other_client")
        third = self.renew("chat", third, "other_user")
        self.log.event(
            "unaffected",
            reads=[self.read(codex), self.read(third, "b1")],
            upstream_enabled=kc(
                self.s, "GET", "users/" + actor["sub"], up="alpha"
            ).json()["enabled"],
        )
        self.local.block("u1")
        denied = self.read(codex)
        self.change(actor, enabled=False)
        r = self.admin("PATCH", "users/" + uid + "/disable")
        state = self.admin("GET", "users/" + uid).json()
        self.log.event(
            "block_both",
            local_read=denied,
            upstream_disabled=True,
            disable_http=r.status_code,
            as_disabled=state.get("status") == "disabled",
            scope="two separate controlled fixture actions",
        )
        require(denied == 403 and state.get("status") == "disabled", "disable_readback")
        self.renew("codex", codex, "after_block", True)
        self.renew("chat", third, "unaffected_after_block")
