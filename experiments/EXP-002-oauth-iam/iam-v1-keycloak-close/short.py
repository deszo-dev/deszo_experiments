"""Supplementary functional qualification for the pinned single-node issuer."""

import time
import traceback
from pathlib import Path
from urllib.parse import urlsplit

from accounts import Accounts
from checks import require, status, token_json
from controls_v1 import Controls
from provider_v1 import CFG, DISCOVERY, kc, lab, query, readback
from sdk_check import exercise
import sdk_login
from transport import A, PRM, READ
import assurance

configure = assurance.configure


class Driver(Controls):
    def __init__(self, s, log, stop):
        super().__init__(s, log.cases)
        self.log, self.stop = log, stop

    def note(self, phase, **data):
        return self.log.event(phase, **data)

    def check(self, tag, fn, *args):
        try:
            fn(*args)
        except self.stop:
            raise
        except Exception as exc:
            # Keep independent checks runnable on the same fixture. No raw exception messages.
            slots = {
                "controls_v1.py",
                "provider_v1.py",
                "accounts.py",
                "short.py",
                "assurance.py",
                "sdk_login.py",
                "checks.py",
                "read_gateway.py",
                "sdk_check.py",
            }
            frames = [
                Path(f.filename).name + ":" + str(f.lineno)
                for f in traceback.extract_tb(exc.__traceback__)
                if Path(f.filename).name in slots
            ]
            self.note(
                "gap_" + tag,
                kind=type(exc).__name__,
                at=self.log.phase,
                frames=frames[-6:],
            )

    def discovery(self):
        o = self.note("discovery")
        empty = self.http.call(A)
        prm = A[:-4] + PRM
        doc = self.http.get(prm)
        meta = doc.json()
        issuer = self.lab.issuer
        o.update(
            challenge=empty.status_code,
            metadata_link=prm in empty.headers.get("WWW-Authenticate", ""),
            prm=doc.status_code,
            canonical=meta["resource"] == A,
            issuer=meta["authorization_servers"] == [issuer],
            header_only=meta["bearer_methods_supported"] == ["header"],
            read_only=meta["scopes_supported"] == [READ],
        )
        md = self.lab.call("GET", issuer + DISCOVERY).json()
        r = self.lab.call(
            "GET", lab.AS + "/.well-known/oauth-authorization-server/realms/lab"
        )
        o.update(oauth_metadata=r.status_code, oidc_issuer=md.get("issuer") == issuer)
        if r.ok:
            a = r.json()
            o.update(
                endpoints_agree=all(
                    a.get(k) == md.get(k) and k in a
                    for k in (
                        "issuer",
                        "authorization_endpoint",
                        "token_endpoint",
                        "jwks_uri",
                    )
                ),
                pkce="S256" in a["code_challenge_methods_supported"],
                public="none" in a["token_endpoint_auth_methods_supported"],
                confidential="client_secret_post"
                in a["token_endpoint_auth_methods_supported"],
                scopes_match=sorted(a["scopes_supported"])
                == sorted(CFG["discovery_scopes"]),
            )
        o.update(
            cimd=bool(md.get("client_id_metadata_document_supported")),
            registration_advertised=bool(md.get("registration_endpoint")),
        )
        # The registered profile is static. Only inventory the advertised surface and policy.
        policies = kc(self.s, "GET", "client-registration-policy/providers")
        o["registration_policy_inventory_http"] = policies.status_code
        o["dcr_invoked"] = False
        o["mode"] = "static_only"

    def decline(self, name):
        o = self.note("decline_" + name)
        detail, _ = self.s.authorize(name, "u1", self.context(), deny=True)
        o.update(detail)
        if not o["denied"]:
            raise self.stop("denial_missing")

    def readonly(self, c, label):
        o = self.note(label)
        raw = c.tokens["access_token"]
        o["positive"] = self.read(c, "a1" if c.user == "u1" else "b1")
        before = (self.server.reads, dict(self.accounts.items))
        catalog = self.http.call(A, raw)
        o["catalog"] = catalog.status_code
        o["only_read"] = [v["name"] for v in catalog.json()["result"]["tools"]] == [
            "research_list"
        ]
        o["unavailable"] = [
            self.http.call(A, raw, "tools/call", n, "a1").status_code
            for n in ("research_execute", "research_create", "paid_search", "unlisted")
        ]
        o["operation_denied"] = self.http.call(A, raw, "records/create").status_code
        o["reads_during_denials"] = self.server.reads - before[0]
        o["objects_unchanged"] = before[1] == self.accounts.items
        if (
            any(x == 200 for x in o["unavailable"] + [o["operation_denied"]])
            or o["reads_during_denials"]
            or not o["objects_unchanged"]
        ):
            raise self.stop("read_only_contradiction")

    def rights(self, chat, codex):
        o = self.note("objects")
        admin = self.open("owner_two", "chat", "u2")
        o.update(
            own=self.read(chat),
            same_tenant_other=self.read(chat, "a2"),
            cross_tenant=self.read(chat, "b1"),
            other_owner=self.read(admin),
            admin_no_extra_scope=self.read(admin, "a1"),
            admin_foreign=self.read(admin, "b1"),
        )
        self.accounts.withdraw("u2", "a2")
        o["withdraw_immediate"] = self.read(admin)
        self.reopen()
        o["withdraw_persistent"] = self.read(admin)
        self.renew("withdraw_rotation", admin)
        o.update(
            withdraw_after_refresh=self.read(admin), other_connection=self.read(codex)
        )
        if any(
            o[k] == 200
            for k in (
                "same_tenant_other",
                "cross_tenant",
                "admin_no_extra_scope",
                "admin_foreign",
                "withdraw_immediate",
                "withdraw_persistent",
                "withdraw_after_refresh",
            )
        ):
            raise self.stop("unexpected_object_read")

    def sdk(self, chat):
        o = self.note("sdk_transport")
        o["passed"] = exercise(self, chat.tokens["access_token"], o)

    def administration(self, web):
        self.s.good = {"web": (web.flow, web.tokens)}
        o = self.note("admin")
        o["ordinary"] = {
            k: kc(self.s, "GET", k, ordinary=True).status_code
            for k in ("users", "clients", "admin-events", "roles", "client-scopes")
        }
        o["operator"] = {
            k: kc(self.s, "GET", k).status_code
            for k in ("users", "clients", "admin-events", "roles", "client-scopes")
        }
        if any(s == 200 for s in o["ordinary"].values()):
            raise self.stop("administrative_access")
        fixture = {"username": "d0-close-temporary", "enabled": False}
        r = kc(self.s, "POST", "users", fixture)
        o["create"] = r.status_code
        require(r.status_code == 201, "own_admin_fixture")
        users = query(self.s, "users?username=d0-close-temporary&exact=true")
        require(len(users) == 1 and not users[0]["enabled"], "synthetic_subject")
        path = "users/" + users[0]["id"]
        o["update"] = kc(self.s, "PUT", path, {"firstName": "Updated"}).status_code
        o["read"] = query(self.s, path).get("firstName") == "Updated"
        o["delete"] = kc(self.s, "DELETE", path).status_code
        o["gone"] = kc(self.s, "GET", path).status_code
        o["audit"] = {
            op: any(
                x.get("operationType") == op and x.get("resourcePath") == path
                for x in query(self.s, "admin-events?max=100")
            )
            for op in ("CREATE", "UPDATE", "DELETE")
        }
        o["role_policy"] = CFG["client_policy"]["admin_roles"]
        o["client_mutation_in_scope"] = False

    def reopen(self):
        self.accounts = self.server.accounts = Accounts(
            self.lab.path / "pending.sqlite", lab.D0
        )

    def terminate(self, c, when):
        o = self.note(when + "_" + c.name)
        r = self.s.token(
            c.name,
            grant_type="refresh_token",
            refresh_token=c.tokens["refresh_token"],
            resource=CFG["resources"][CFG["clients"][c.name]["target"]],
        )
        result = token_json(r)
        o.update(
            as_result=status(r),
            issued=bool(result.get("access_token") or result.get("refresh_token")),
        )
        if o["issued"]:
            raise self.stop("stopped_connection_renewed")
        require(
            status(r) in ("400/invalid_grant", "400/invalid_token"),
            "indeterminate_disable",
        )

    def block(self, other):
        web = self.open("block_web", "web", "u3")
        chat = self.open("block_chat", "chat", "u3", ctx=web.context)
        codex = self.open("block_codex", "codex", "u3", ctx=web.context)
        group = (web, chat, codex)

        def local():
            return [self.app_status(web), self.read(chat, "b1"), self.read(codex, "b1")]

        o = self.note("account_block", before=local())
        require(o["before"] == [200] * 3, "live_sessions")
        start = time.monotonic()
        self.accounts.block("u3")
        o["web_policy"] = self.accounts.permits(
            web.identity, None, "web-api", int(time.time())
        )
        if not o["web_policy"]:
            web.flow.session = None
        o["immediate"] = local()
        o["observed_ms"] = round((time.monotonic() - start) * 1000)
        self.reopen()
        o["pending_restart"] = local()
        o["other_active"] = self.read(other)
        if o["immediate"] != [403] * 3 or o["pending_restart"] != [403] * 3:
            raise self.stop("block_not_effective")
        path = "users/" + web.identity.subject
        o["disable_http"] = kc(self.s, "PUT", path, {"enabled": False}).status_code
        o["disabled"] = not query(self.s, path)["enabled"]
        o["close_sessions"] = kc(self.s, "POST", path + "/logout").status_code
        o["revokes"] = [
            kc(self.s, "DELETE", path + "/consents/" + c.identity.client).status_code
            for c in (chat, codex)
        ]
        o["remaining"] = len(query(self.s, path + "/sessions"))
        o["consents_left"] = sum(
            g["clientId"] in (chat.identity.client, codex.identity.client)
            for g in query(self.s, path + "/consents")
        )
        require(
            o["disabled"] and not o["remaining"] and not o["consents_left"],
            "stop_not_confirmed",
        )
        for c in group:
            self.terminate(c, "disabled")
        o["audit_disabled"] = any(
            e.get("resourcePath") == path and e.get("operationType") == "UPDATE"
            for e in query(self.s, "admin-events?max=100")
        )
        o["reenable_http"] = kc(self.s, "PUT", path, {"enabled": True}).status_code
        o["enabled"] = query(self.s, path)["enabled"]
        require(o["enabled"], "reenable")
        for c in group:
            self.terminate(c, "reenabled")
        o["idp_only_recovery"] = local()
        require(o["idp_only_recovery"] == [403] * 3, "pending_after_enable")
        self.renew("other_after_block", other)
        # Keep the existing SQLite connection groups revoked until a fresh verified login.
        with self.accounts.transaction() as db:
            rows = db.execute(
                "SELECT client,revision FROM connections WHERE account=? AND state='pending'",
                ("u3",),
            ).fetchall()
        require(
            set(r[0] for r in rows) == {c.identity.client for c in group},
            "pending_scope",
        )
        for client, revision in rows:
            require(
                self.accounts.finish("u3", client, revision, True, int(time.time())),
                "finish",
            )
        with self.accounts.transaction() as db:
            require(
                db.execute(
                    "UPDATE actors SET blocked=0 WHERE account=? AND blocked=1", ("u3",)
                ).rowcount
                == 1,
                "local_release",
            )
        time.sleep(1.5)
        replacement = self.open("fresh_after_reenable", "chat", "u3")
        o["fresh_read"] = self.read(replacement, "b1")
        o["old_after_new"] = local()
        if o["old_after_new"] != [403] * 3:
            raise self.stop("old_access_returned")
        self.readonly(replacement, "readonly_reconnected")

    def federation(self):
        flow = self.note("identity")
        external = Accounts(self.lab.path / "federated.sqlite", lab.D0)
        flow["binding_checks"] = 0

        def entry(alias, user, client):
            ctx = self.context()
            detail, issued = self.s.authorize(client, user, ctx, broker=alias)
            if not issued:
                return None, ctx, detail
            _, data, idc = issued
            uri = CFG["resources"][CFG["clients"][client]["target"]]
            at = self.server.verify.identity(data["access_token"], uri)
            require(
                at.subject == idc["sub"] and at.issuer == self.lab.issuer, "subject"
            )
            # Independently bind the first verified alpha identity to a D0 account.
            # All later decisions read back by the trusted pair without an email lookup.
            if not flow["binding_checks"]:
                require(alias == "alpha" and user == "u1", "initial_identity")
                external.approve(at, "u1")
            with external.transaction() as db:
                mapped = db.execute(
                    "SELECT account FROM actors WHERE issuer=? AND sub=?",
                    (at.issuer, at.subject),
                ).fetchone()
            if mapped == ("u1",):
                flow["binding_checks"] += 1
            elif alias == "alpha":
                raise self.stop("changed_account")
            return at.subject, ctx, detail

        actor, _, _ = entry("alpha", "u1", "web")
        require(actor, "broker_account")

        def links():
            return query(self.s, "users/" + actor + "/federated-identity")

        def aliases():
            return sorted(i["identityProvider"] for i in links())

        def upstream(alias, name):
            r = kc(
                self.s, "GET", "users?username=ext-" + name + "&exact=true", up=alias
            )
            require(r.status_code == 200 and len(r.json()) == 1, "upstream")
            return r.json()[0]

        a = upstream("alpha", "u1")
        b = upstream("beta", "u3")
        flow.update(
            repeat=entry("alpha", "u1", "web")[0] == actor,
            chat=entry("alpha", "u1", "chat")[0] == actor,
            codex=entry("alpha", "u1", "codex")[0] == actor,
            equal_email=a["email"] == b["email"],
            distinct_upstream=a["id"] != b["id"],
            one_initial_link=aliases() == ["alpha"],
            upstream_binding=any(
                i["identityProvider"] == "alpha" and i["userId"] == a["id"]
                for i in links()
            ),
        )
        beta, _, meta = entry("beta", "u3", "web")
        flow.update(
            collision_challenge=bool(meta.get("link_challenge")),
            silent_merge=beta == actor,
            unchanged=aliases() == ["alpha"],
        )
        if flow["silent_merge"] or not flow["unchanged"]:
            raise self.stop("silent_link")
        change = kc(
            self.s,
            "PUT",
            "users/" + a["id"],
            {"email": "moved@example.test", "emailVerified": True},
            up="alpha",
        )
        flow.update(
            update=change.status_code,
            upstream_email_changed=upstream("alpha", "u1")["email"] != a["email"],
        )
        same, ctx, _ = entry("alpha", "u1", "web")
        flow.update(
            same_after_email=same == actor, existing_link=aliases() == ["alpha"]
        )
        require(flow["same_after_email"], "broker_continuity")
        self.check("link", self.link, actor, ctx, entry, links, aliases, b)

    def link(self, actor, ctx, entry, links, aliases, b):
        o = self.note(
            "link",
            method="account console with existing alpha sign-in and separate beta proof",
        )
        page = ctx.new_page()
        responses = []

        def capture(r):
            if (
                r.request.method == "DELETE"
                and "/linked-accounts/" in urlsplit(r.url).path
            ):
                responses.append(r.status)

        page.on("response", capture)

        def view():
            page.goto(self.lab.issuer + "/account/", wait_until="domcontentloaded")
            menu = page.get_by_test_id("account-security/linked-accounts")
            page.get_by_test_id("accountSecurity").wait_for(timeout=23000)
            if not menu.is_visible():
                page.get_by_test_id("accountSecurity").click()
            menu.click()
            page.locator("#alpha-idp-unlink").wait_for(timeout=18000)

        view()
        o["alpha_session"] = True

        def start_link():
            page.locator("#beta-idp-link").click()
            page.locator("#kc-link-text").wait_for(timeout=20000)
            require(page.url.startswith(self.lab.issuer + "/"), "action_origin")
            return page.locator("#kc-continue")

        start_link()
        page.locator("#kc-cancel").click()
        page.wait_for_url(self.lab.issuer + "/account/**", timeout=18000)
        o["cancel_preserved"] = aliases() == ["alpha"]
        if not o["cancel_preserved"]:
            raise self.stop("cancelled_link")
        view()
        start_link().click()
        page.locator("#username").wait_for(timeout=20000)
        require(page.url.startswith(lab.UP + "/realms/beta/"), "second_identity_origin")
        o["before_proof"] = aliases() == ["alpha"]
        if not o["before_proof"]:
            raise self.stop("link_before_proof")
        page.locator("#username").fill("ext-u3")
        page.locator("#password").fill(self.lab.users["u3"])
        page.locator("#kc-login").click()
        for _ in range(32):
            if aliases() == ["alpha", "beta"]:
                break
            page.wait_for_timeout(250)
        o["after_proof"] = aliases() == ["alpha", "beta"]
        o["beta_binding"] = any(
            i["identityProvider"] == "beta" and i["userId"] == b["id"] for i in links()
        )
        require(o["after_proof"] and o["beta_binding"], "link_pending")
        o["confirmed_by_second_login"] = entry("beta", "u3", "web")[0] == actor
        view()

        def unlink(alias):
            btn = page.locator("#" + alias + "-idp-unlink")
            if btn.is_disabled():
                return "disabled"
            count = len(responses)
            btn.click()
            for _ in range(32):
                if len(responses) > count:
                    return responses[-1]
                page.wait_for_timeout(250)
            return "no_response"

        o["unlink_http"] = unlink("beta")
        o["only_alpha"] = aliases() == ["alpha"]
        require(o["only_alpha"], "unlink_pending")
        page.wait_for_timeout(500)
        o["last_result"] = unlink("alpha")
        o["last_preserved"] = aliases() == ["alpha"]
        o["alpha_after"] = entry("alpha", "u1", "web")[0] == actor
        new_beta, _, _ = entry("beta", "u3", "web")
        o["beta_separate_after_unlink"] = new_beta != actor and aliases() == ["alpha"]
        if not o["beta_separate_after_unlink"]:
            raise self.stop("unlink_not_effective")
        if not o["last_preserved"]:
            raise self.stop("last_auth_method_removed")

    def evaluate(self):
        self.ids = readback(self.s, self.note("settings"))
        self.server.verify = assurance.Strict(self.s, CFG)
        self.server.RequestHandlerClass = assurance.ReadScopeHandler
        self.check("discovery", self.discovery)
        for name in ("chat", "codex"):
            self.check("decline_" + name, self.decline, name)
        web = self.open("web", "web")
        chat = self.open("chat", "chat", ctx=web.context)
        codex = self.open("codex", "codex", ctx=web.context)
        self.note(
            "static",
            chat_read=self.read(chat),
            codex_read=self.read(codex),
            web_active=self.app_status(web),
            same_account=len({v.identity.subject for v in (web, chat, codex)}) == 1,
            different_clients=len({v.identity.client for v in (web, chat, codex)}) == 3,
        )
        self.check("callback", assurance.client_checks, self, web)
        self.check("authorization", assurance.rejection_checks, self)
        self.check("exchange", assurance.exchange_checks, self)
        self.check("admin", self.administration, web)
        control = self.open("control", "control", "u4")
        self.check("validation", assurance.validate, self, chat, control)
        self.check("readonly", self.readonly, chat, "readonly")
        self.renew("renew_chat", chat)
        self.renew("renew_codex", codex)
        self.check("readonly_renewed", self.readonly, chat, "readonly_renewed")
        self.check("transport", self.sdk, chat)
        self.check("sdk_oauth", sdk_login.run, self.s, self.note("sdk_authorization"))
        self.check("scope_and_service", assurance.scope_and_service, self, web)
        self.check("rights", self.rights, chat, codex)
        self.check("block", self.block, codex)
        self.check("identity", self.federation)
        self.check("native", self.native)
        self.check("log_review", assurance.log_review, self, web, chat, codex)
        self.note(
            "summary",
            gaps=[k for k in self.rec if k.startswith("gap_")],
            total_reads=self.server.reads,
        )

    def native(self):
        second = self.open("native_alternate", "codex", alternate=True)
        self.note("alternate_read", status=self.read(second))
