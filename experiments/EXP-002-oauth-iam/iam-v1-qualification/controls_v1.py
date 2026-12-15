"""Ordered D0 observations. Access credentials never leave the in-memory client or ephemeral browser."""

import time
from dataclasses import dataclass
from urllib.parse import parse_qs
from jwt import InvalidAudienceError

from provider_v1 import (
    CFG,
    DISCOVERY,
    kc,
    lab,
    query,
    readback,
    require,
    resource,
    status,
)
from accounts import Accounts
from read_gateway import serve
from transport import Client, PRM, A, B
from sdk_check import exercise
import sdk_login


@dataclass(repr=False)
class ClientSession:
    name: str
    user: str
    flow: object
    tokens: dict
    identity: object
    context: object


class Controls:
    def __init__(self, s, record):
        self.s = s
        self.lab = s.lab
        self.rec = record
        self.accounts = Accounts(self.lab.path / "pending.sqlite", lab.D0)
        self.server = serve(s, CFG, self.accounts)
        self.http = Client(self.lab)
        self.groups = {}
        self.ctx = []
        self.phase = "start"

    def note(self, phase, **data):
        self.phase = phase
        self.rec[phase] = data
        print("D0", phase, flush=True)
        return data

    def cleanup(self):
        self.http.http.close()
        for ctx in self.ctx:
            ctx.close()

    def context(self):
        ctx = self.s.context()
        self.ctx.append(ctx)
        return ctx

    def open(self, tag, name, user="u1", ctx=None, alternate=False):
        o = self.note(tag)
        ctx = ctx or self.context()
        detail, issued = self.s.authorize(name, user, ctx, alternate=alternate)
        o.update(detail)
        flow, data, idc = issued
        principal = self.server.verify.identity(data["access_token"], resource(name))
        o.update(
            same_subject=idc["sub"] == principal.subject,
            fixture_subject=self.s.local_users[user] == principal.subject,
            at_s=principal.expires - principal.issued,
            refresh_available=bool(data.get("refresh_token")),
            rt_remaining_s=data.get("refresh_expires_in"),
            target_exact=True,
            read=principal.read,
            offline_scope="offline_access" in data.get("scope", "").split(),
        )
        require(
            o["same_subject"] and o["fixture_subject"] and principal.read, "binding"
        )
        prev = self.groups.setdefault(user, principal.subject)
        require(prev == principal.subject, "subject_changed")
        self.accounts.approve(principal, user)
        return ClientSession(name, user, flow, data, principal, ctx)

    def renew(self, tag, c):
        o = self.note(tag)
        rt = c.tokens.pop("refresh_token")
        r = self.s.token(
            c.name,
            grant_type="refresh_token",
            refresh_token=rt,
            resource=resource(c.name),
        )
        o["http"] = status(r)
        require(r.status_code == 200, "renew_" + status(r))
        data = r.json()
        form = parse_qs(r.request.body)
        scopes = set(data.get("scope", "").split())
        o.update(
            granted_scopes_equal=scopes == set(c.tokens["scope"].split()),
            read_only_scopes=scopes.issubset({"openid", "research:read"})
            and "research:read" in scopes,
            sent_original_resource=form.get("resource") == [resource(c.name)],
            sent_same_client=form.get("client_id") == [c.identity.client],
            replaced=bool(data.get("refresh_token")) and data["refresh_token"] != rt,
            rt_remaining_s=data.get("refresh_expires_in"),
        )
        try:
            ident = self.server.verify.identity(data["access_token"], resource(c.name))
        except InvalidAudienceError:
            o["rejected"] = "InvalidAudienceError"
            o.update(
                self.server.verify.audit_audience(
                    data["access_token"], CFG, resource(c.name)
                )
            )
            raise
        o.update(
            target_exact=True,
            same_subject=ident.subject == c.identity.subject,
            read=ident.read,
            same_client=ident.client == c.identity.client,
            at_s=ident.expires - ident.issued,
            iat_step_s=ident.issued - c.identity.issued,
            offline_scope="offline_access" in data.get("scope", "").split(),
        )
        require(o["same_subject"] and o["same_client"] and ident.read, "renew_binding")
        require(o["replaced"], "unchanged_refresh")
        c.tokens = data
        c.identity = ident
        if c.name != "web":
            o["own_read"] = self.read(c)
        return o

    def read(self, c, item=None):
        target = item or {"u1": "a1", "u2": "a2", "u4": "b2"}[c.user]
        r = self.http.tool(resource(c.name), c.tokens["access_token"], target)
        if r.status_code == 200:
            require(
                r.json()["result"]["content"] == [{"type": "text", "text": target}],
                "unexpected_item",
            )
        else:
            require(target.encode() not in r.content, "denial_exposed_data")
        return r.status_code

    def inspect_group(self, c):
        root = "users/" + c.identity.subject
        cid = self.ids[c.name]
        offline = query(self.s, root + "/offline-sessions/" + cid)
        online = query(self.s, root + "/sessions")
        return dict(
            offline=len(offline),
            online=sum(
                cid in x.get("clients", {})
                or c.identity.client in x.get("clients", {}).values()
                for x in online
            ),
            consent=any(
                g["clientId"] == c.identity.client
                for g in query(self.s, root + "/consents")
            ),
        )

    def app_status(self, web):
        page = web.context.new_page()
        try:
            return page.goto(lab.WEB.rsplit("/", 1)[0] + "/self").status
        finally:
            page.close()

    def disconnect(self, twin, peer, other, web):
        first, second = twin
        name = first.name
        o = self.note("disconnect_" + name)
        o["before"] = self.inspect_group(first)
        o["before_reads"] = [self.read(c) for c in twin]
        o["fresh_remaining_s"] = first.identity.expires - int(time.time())
        key = (first.user, first.identity.client)
        t_intent = time.monotonic()
        seq = self.accounts.request(*key)
        o["pending_reads"] = [self.read(c) for c in twin]
        self.phase = "admin_delete_" + name
        t = time.monotonic()
        r = kc(
            self.s,
            "DELETE",
            "users/" + first.identity.subject + "/consents/" + first.identity.client,
        )
        o["request_to_response_ms"] = round((time.monotonic() - t) * 1000)
        o["response"] = r.status_code
        o["after"] = self.inspect_group(first)
        ack = r.status_code == 204 and o["after"] == dict(
            offline=0, online=0, consent=False
        )
        o["request_to_readback_ms"] = round((time.monotonic() - t) * 1000)
        o["intent_to_readback_ms"] = round((time.monotonic() - t_intent) * 1000)
        changed = self.accounts.finish(*key, seq, ack, int(time.time()))
        o["administrative_ack"] = changed
        o["old_rt_retested"] = False
        o["post_ack_reads"] = [self.read(c) for c in twin]
        o["readback_to_denial_ms"] = (
            round((time.monotonic() - t) * 1000) - o["request_to_readback_ms"]
        )
        require(changed, "administrative_confirmation_missing")
        o["app_status"] = self.app_status(web)
        for session in twin:
            session.tokens.pop("refresh_token", None)
        self.renew("other_client_after_" + name, peer)
        self.renew("other_user_after_" + name, other)
        time.sleep(1.25)
        new = self.open("reconnect_" + name, name)
        o["new_read"] = self.read(new)
        o["original_at_still_denied"] = [self.read(c) for c in twin]
        self.renew("reconnected_renew_" + name, new)
        return new

    def federation(self):
        o = self.note("federation")

        def login(alias, user, which):
            info, issued = self.s.authorize(which, user, self.context(), broker=alias)
            if issued is None:
                require(info.get("link_challenge"), "external_link")
                return None
            _, data, idc = issued
            who = self.server.verify.identity(data["access_token"], resource(which))
            require(who.subject == idc["sub"], "broker_mismatch")
            return who.issuer, who.subject

        first = login("alpha", "u1", "web")
        require(first, "no_federation")
        o["first"] = True
        o["repeat"] = first == login("alpha", "u1", "web")
        o["same_subject_other_client"] = first == login("alpha", "u1", "control")
        beta = login("beta", "u3", "web")
        o["collision"] = (
            "challenge" if beta is None else ("distinct" if beta != first else "merged")
        )
        require(first != beta, "silent_link")
        users = kc(self.s, "GET", "users?username=ext-u1&exact=true", up="alpha")
        require(users.ok and len(users.json()) == 1, "upstream_lookup")
        changed = kc(
            self.s,
            "PUT",
            "users/" + users.json()[0]["id"],
            {"email": "moved@example.test", "emailVerified": True},
            up="alpha",
        )
        o["update"] = changed.status_code
        require(changed.ok, "upstream_change")
        o["same_after_email"] = login("alpha", "u1", "web") == first

    def evaluate(self):
        self.ids = readback(self.s, self.note("settings"))
        # Local static reference discovery. Only follow the preselected pinned issuer.
        info = self.note("discovery")
        unauth = self.http.call(A)
        prm = A[:-4] + PRM
        doc = self.http.get(prm)
        info.update(
            challenge=unauth.status_code,
            metadata_link=prm in unauth.headers.get("WWW-Authenticate", ""),
            prm=doc.status_code,
            canonical=doc.json()["resource"] == A,
            issuer=doc.json()["authorization_servers"] == [self.lab.issuer],
        )
        require(info["canonical"] and info["issuer"], "prm")
        metadata = self.lab.call("GET", self.lab.issuer + DISCOVERY)
        info["issuer_matches"] = metadata.json()["issuer"] == self.lab.issuer
        root, realm = self.lab.issuer.split("/realms/")
        asinfo = self.lab.call(
            "GET", root + "/.well-known/oauth-authorization-server/realms/" + realm
        )
        info["oauth_metadata"] = asinfo.status_code
        if asinfo.ok:
            info["agree"] = all(
                asinfo.json().get(k) == metadata.json().get(k) and k in asinfo.json()
                for k in (
                    "issuer",
                    "authorization_endpoint",
                    "token_endpoint",
                    "jwks_uri",
                )
            )
            info["oauth_s256"] = "S256" in asinfo.json().get(
                "code_challenge_methods_supported", []
            )
            info["oauth_public"] = "none" in asinfo.json().get(
                "token_endpoint_auth_methods_supported", []
            )
            info["oauth_online_scopes"] = sorted(
                asinfo.json().get("scopes_supported", [])
            ) == sorted(CFG["discovery_scopes"])
        require(info["issuer_matches"], "issuer")
        for name in ("chat", "codex"):
            result = self.note("decline_" + name)
            try:
                detail, _ = self.s.authorize(name, "u1", self.context(), deny=True)
            except Exception as exc:
                result["observation_missing"] = type(exc).__name__
                continue
            result.update(detail)
            require(result["denied"], "consent_decline_not_seen")
        web = self.open("web", "web")
        chat = self.open("chat", "chat", ctx=web.context)
        codex = self.open("codex", "codex", ctx=web.context)
        grant = self.note("initial_reads")
        grant.update(chat=self.read(chat), codex=self.read(codex))
        time.sleep(2)
        self.renew("rotate_chat", chat)
        self.renew("rotate_codex", codex)
        self.renew("rotate_web", web)
        time.sleep(2)
        self.renew("rotate_chat_again", chat)
        self.renew("rotate_codex_again", codex)
        self.note("second_context")
        alt = self.open("other_sso_chat", "chat")
        cli = self.open("other_sso_codex", "codex", alternate=True)
        second_user = self.open("other_user_chat", "chat", "u2")
        second_cli = self.open("other_user_codex", "codex", "u2")
        self.renew("fresh_before_disconnect_chat", chat)
        chat = self.disconnect((chat, alt), codex, second_user, web)
        self.renew("fresh_before_disconnect_codex", codex)
        codex = self.disconnect((codex, cli), chat, second_cli, web)
        # End only the local App session. No global issuer logout.
        app = self.note("app_logout")
        app["before"] = self.app_status(web)
        web.flow.session = None
        web.tokens.clear()
        app["after"] = self.app_status(web)
        self.renew("chat_after_logout", chat)
        self.renew("codex_after_logout", codex)
        control = self.open("legal_b", "control", "u4")
        self.renew("legal_b_refresh", control)
        cross = self.note("token_purpose")
        for key, raw, target in [
            ("a_for_b", chat.tokens["access_token"], B),
            ("b_for_a", control.tokens["access_token"], A),
            ("own_id_for_a", chat.tokens["id_token"], A),
        ]:
            try:
                self.server.verify.identity(raw, target)
                cross[key] = "accepted"
            except Exception as e:
                cross[key] = type(e).__name__
        o = self.note("read_only")
        before = (self.server.reads, dict(self.accounts.items))
        o.update(
            other_owner=self.read(chat, "a2"),
            other_tenant=self.read(chat, "b1"),
            unknown_tool=self.http.call(
                A, chat.tokens["access_token"], "tools/call", "unknown", "a1"
            ).status_code,
            write_tool=self.http.call(
                A, chat.tokens["access_token"], "tools/call", "research_execute", "a1"
            ).status_code,
            other_operation=self.http.call(
                A, chat.tokens["access_token"], "records/create"
            ).status_code,
        )
        o["rejected_read_delta"] = self.server.reads - before[0]
        o.update(
            unchanged=before == (self.server.reads, self.accounts.items),
            other_member=self.read(second_user),
            admin_without_scope_same_tenant=self.read(second_user, "a1"),
            admin_other_tenant=self.read(second_user, "b1"),
        )
        sdk = self.note("sdk")
        try:
            sdk["transport_ok"] = exercise(self, chat.tokens["access_token"], sdk)
        except Exception as exc:
            sdk["error_class"] = type(exc).__name__
        oauth = self.note("sdk_authorization")
        try:
            sdk_login.run(self.s, oauth)
        except Exception as exc:
            oauth["error_class"] = type(exc).__name__
            import traceback
            from pathlib import Path

            for _ in range(6):
                causes = getattr(exc, "exceptions", ())
                exc = causes[0] if causes else exc.__cause__ or exc.__context__
                if exc is None:
                    break
                oauth.setdefault("causes", []).append(
                    [
                        type(exc).__name__,
                        [
                            Path(f.filename).name + ":" + str(f.lineno)
                            for f in traceback.extract_tb(exc.__traceback__)[-3:]
                        ],
                    ]
                )
        try:
            self.federation()
        except Exception as exc:
            self.rec["federation"]["error_class"] = type(exc).__name__
        # Isolate a rights withdrawal from a subsequent full account block.
        auth = self.note("withdraw")
        auth["before"] = self.read(second_user)
        self.accounts.withdraw("u2", "a2")
        auth["after"] = self.read(second_user)
        auth["other"] = self.read(chat)
        other = self.open("alternate_user", "chat", "u3")
        current = self.open("new_web", "web")
        state = self.note("local_block")
        state["before"] = [self.read(chat), self.read(codex), self.app_status(current)]
        self.accounts.block("u1")
        state["agents"] = [self.read(chat), self.read(codex)]
        state["web_policy"] = self.accounts.permits(
            current.identity, None, "web-api", int(time.time())
        )
        state["other_group"] = self.read(other, "b1")
        current.flow.session = None
        state["web_session"] = self.app_status(current)
        state["b_unaffected"] = self.read(control)
        user = "users/" + current.identity.subject
        res = kc(self.s, "PUT", user, {"enabled": False})
        state["disable_response"] = res.status_code
        state["disabled"] = query(self.s, user).get("enabled") is False
        audit = query(self.s, "admin-events?max=100")
        state["audit_event"] = any(
            ev.get("resourcePath") == user and ev.get("operationType") == "UPDATE"
            for ev in audit
        )
        state["provider_cleanup_pending"] = True
        self.note("complete", reads=self.server.reads)
