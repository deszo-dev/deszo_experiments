"""CR-OPS. Only synthetic issuer fixtures and штатные user and admin calls."""

import json
import subprocess
import secrets
import time
import traceback
from pathlib import Path

import jwt

from checks import Flow, require, status, token_json
from provider_v1 import CFG, kc, lab, providers, query, resource
from transport import A, B, READ
import assurance
import short
import duration
import matrix
import operators


def configure(stack):
    change = operators.setup(stack)
    # Only method, local admin path, response code and a random event correlation ID.
    stack.stack["services"]["app"]["command"].extend(
        [
            "--http-access-log-enabled=true",
            "--http-access-log-exclude=^(?!/admin/realms/lab/).*",
            "--http-access-log-pattern=D0OBS|%{i,X-D0-Request}|%m|%s|%{REQUEST_URL}|END",
        ]
    )
    change["access_diagnostics"] = "admin only, request tag, method, status, path"
    # Reproduce the previous SHORT's third, unrelated D0 issuer exactly.
    client = providers.kc_client("d0-foreign", None, [assurance.DUMMY_CB])
    lab.write(
        stack.path / "idp" / "foreign-realm.json",
        dict(
            realm="foreign",
            sslRequired="all",
            enabled=True,
            users=[providers.user(stack, "u4")],
            clients=[client],
        ),
    )
    return {**change, "extra_upstream": "foreign as in SHORT"}


def log_review(d, *clients):
    # Authorized containers of this run only. Compare in memory, emit no content.
    owned = d.lab.list_owned("container")
    require(d.lab.run_id.startswith("iamv1cr-main-") and len(owned) == 4, "own_logs")
    samples = [
        d.lab.secrets["web"],
        d.lab.secrets["admin"],
        *d.lab.review_secrets.values(),
    ]
    for c in clients:
        samples.extend(
            c.tokens[k]
            for k in ("access_token", "refresh_token", "id_token")
            if c.tokens.get(k)
        )
        samples.extend([c.flow.secret, c.flow.callback["code"]])
    terms = [s.encode("utf8") for s in samples if len(s) >= 12]
    o = d.note(
        "log_review",
        mode="exact in-memory samples against bounded local stdout and stderr only",
        sample_count=len(terms),
        containers=0,
        matching_samples=0,
    )
    for cid in owned:
        result = subprocess.run(
            [*lab.BASE, "logs", cid], capture_output=True, timeout=24
        )
        require(result.returncode == 0, "own_log_read")
        o["containers"] += 1
        o["matching_samples"] += sum(
            term in result.stdout or term in result.stderr for term in terms
        )
        del result
    if o["matching_samples"]:
        raise d.stop("sensitive_log_sample")


class Driver(short.Driver):
    def check(self, tag, fn, *args):
        if tag == "log_review" and fn is assurance.log_review:
            fn = log_review
        try:
            fn(*args)
        except self.stop:
            raise
        except Exception as e:
            if str(e) in ("disk_reserve", "runtime_limit", "vhdx_growth", "job_peak"):
                raise
            frames = [
                Path(f.filename).name + ":" + str(f.lineno)
                for f in traceback.extract_tb(e.__traceback__)
                if Path(f.filename).is_relative_to(Path(__file__).resolve().parents[1])
            ]
            msg = str(e)
            self.note(
                "gap_" + tag,
                at=self.log.phase,
                kind=type(e).__name__,
                frames=frames[-6:],
                hint=msg
                if msg
                in (
                    "public_control",
                    "operator_login",
                    "operator_claims",
                    "positive_fixture",
                    "occupied_fixture",
                    "runtime_flags",
                    "operator_scope",
                    "ordinary_origin",
                    "ordinary_iss",
                    "duplicate_id",
                    "browser_tx",
                )
                else None,
            )

    def bff(self):
        b = self.open("bff_context", "web", "u1")
        codes = set()
        alternate = secrets.token_urlsafe(36)
        require(alternate != self.lab.secrets["web"], "fixture_secret")
        for test in (
            "valid",
            "invalid_secret",
            "no_auth",
            "different_client",
            "omitted_redirect",
            "changed_redirect",
            "valid_again",
        ):
            entry = self.note("exchange_" + test)
            flow = Flow(
                self.s,
                "web",
                scope="openid " + READ,
                extra={"resource": resource("web")},
            )
            page = b.context.new_page()
            t = time.monotonic()
            try:
                page.goto(self.s.endpoint(flow))
                page.wait_for_url("**/done")
            finally:
                page.close()
            require(
                flow.callback.get("iss") == self.lab.issuer
                and flow.callback.get("state") == flow.state
                and flow.callback.get("code"),
                "browser_tx",
            )
            voucher = flow.callback["code"]
            require(voucher not in codes, "distinct_transactions")
            codes.add(voucher)
            form = dict(
                client_id=self.lab.clients["web"],
                client_secret=self.lab.secrets["web"],
                grant_type="authorization_code",
                redirect_uri=flow.redirect,
                resource=resource("web"),
                code=voucher,
                code_verifier=flow.secret,
            )
            if test == "invalid_secret":
                form["client_secret"] = alternate
            if test == "no_auth":
                del form["client_secret"]
            if test == "different_client":
                form["client_id"] = self.lab.clients["codex"]
            if test == "omitted_redirect":
                del form["redirect_uri"]
            if test == "changed_redirect":
                form["redirect_uri"] = flow.redirect + "/other"
            response = self.lab.call("POST", self.s.md["token_endpoint"], data=form)
            elapsed = round((time.monotonic() - t) * 1000)
            result = token_json(response)
            entry.update(
                http=response.status_code,
                oauth=status(response),
                at=bool(result.get("access_token")),
                rt=bool(result.get("refresh_token")),
                idt=bool(result.get("id_token")),
                request_to_response_ms=elapsed,
                one_use=True,
                distinct=True,
                issuer_state=True,
                s256=flow.params["code_challenge_method"] == "S256",
                method="none" if test == "no_auth" else "client_secret_post",
                exact_redirect=form.get("redirect_uri") == flow.redirect,
                original_target=form["resource"] == resource("web"),
            )
            require(elapsed < 60000, "exchange_budget")
            if test in ("valid", "valid_again"):
                require(
                    response.status_code == 200
                    and entry["at"]
                    and entry["rt"]
                    and entry["idt"],
                    "exchange_control",
                )
                ident = self.s.verify(
                    result["id_token"], self.lab.clients["web"], flow.nonce
                )
                principal = self.server.verify.identity(
                    result["access_token"], resource("web")
                )
                entry["verified_owner"] = (
                    ident["sub"] == principal.subject == b.identity.subject
                )
                require(entry["verified_owner"], "owner")
            elif test != "omitted_redirect" and any(
                entry[k] for k in ("at", "rt", "idt")
            ):
                raise self.stop("bff_contract")
        self.note(
            "exchange_count",
            unique=len(codes),
            code_ttl_s=CFG["realm"]["accessCodeLifespan"],
        )

    def registration(self):
        o = self.note("registration")
        md = self.s.md
        stock = self.lab.call(
            "GET", lab.UP + "/realms/alpha/.well-known/openid-configuration"
        ).json()
        overrides = json.loads((self.lab.path / "methods.json").read_bytes())
        o.update(
            override_keys=sorted(overrides),
            both_overrides=sum(
                "openid-configuration-override=" in a
                for a in self.lab.stack["services"]["app"]["command"]
            )
            == 2,
            published_matches=all(md.get(k) == v for k, v in overrides.items()),
            published_methods=sorted(md["token_endpoint_auth_methods_supported"]),
            published_scopes=sorted(md["scopes_supported"]),
            registration_advertised=bool(md.get("registration_endpoint")),
            control_upstream_methods=sorted(
                stock.get("token_endpoint_auth_methods_supported", [])
            ),
            control_upstream_registration=bool(stock.get("registration_endpoint")),
            cimd_published=bool(md.get("client_id_metadata_document_supported")),
        )
        comp = self.ops.get(
            "components?type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy",
            "realm",
        )
        o["policies"] = {
            m: sorted(i["providerId"] for i in comp if i.get("subType") == m)
            for m in ("anonymous", "authenticated")
        }
        for component in comp:
            if (
                component.get("providerId") == "trusted-hosts"
                and component.get("subType") == "anonymous"
            ):
                cfg = component["config"]
                o.update(
                    trusted_host_count=len(cfg.get("trusted-hosts", [])),
                    request_host_required=cfg.get(
                        "host-sending-registration-request-must-match"
                    )
                    == ["true"],
                    redirect_host_required=cfg.get("client-uris-must-match")
                    == ["true"],
                )
        ep = self.lab.issuer + "/clients-registrations/openid-connect"
        require(md.get("registration_endpoint", ep) == ep, "registration_origin")

        def inventory():
            return {i["id"]: i["clientId"] for i in self.ops.get("clients?max=200")}

        old = inventory()
        r = self.lab.call(
            "POST",
            ep,
            json={
                "client_name": "D0 public-read fixture",
                "redirect_uris": ["https://client.iam.test/registration/cb"],
                "response_types": ["code"],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
                "application_type": "web",
            },
        )
        after = inventory()
        added = set(after) - set(old)
        obj = token_json(r)
        reason = (obj.get("error_description") or obj.get("errorMessage") or "").lower()
        o.update(
            anonymous_http=r.status_code,
            error_kind=obj.get("error")
            if obj.get("error")
            in (
                "invalid_client_metadata",
                "invalid_redirect_uri",
                "access_denied",
                "invalid_request",
                "forbidden",
                "unauthorized_client",
            )
            else "other",
            policy_message="trusted" in reason
            or "not allowed" in reason
            or "policy" in reason,
            trusted_host_rejection="host not trusted" in reason,
            new_clients=len(added),
            inventory_same=after == old,
            before_count=len(old),
            after_count=len(after),
            anonymous_created=bool(added),
        )
        if added:
            require(
                len(added) == 1 and after[next(iter(added))] == obj.get("client_id"),
                "unexpected_registration",
            )
            cid = next(iter(added))
            try:
                info = self.ops.get("clients/" + cid)
                o.update(
                    dcr_disabled=not info.get("enabled"),
                    exact_callback=info["redirectUris"]
                    == ["https://client.iam.test/registration/cb"],
                    no_full_scope=not info.get("fullScopeAllowed"),
                    no_mapper=not info.get("protocolMappers"),
                    read_granted=READ in info.get("defaultClientScopes", []),
                    requires_consent=bool(info.get("consentRequired")),
                )
            finally:
                o["cleanup"] = self.ops.api(
                    "config", "DELETE", "clients/" + cid
                ).status_code
            o["restored"] = inventory() == old
            require(o["restored"], "registration_cleanup")
        if not added:
            require(after == old, "unexpected_inventory_change")

    def registration_controls(self):
        # Only inert, locally routable fixtures. No registration credential is provisioned.
        ep = self.lab.issuer + "/clients-registrations/openid-connect"
        require(self.s.md["registration_endpoint"] == ep, "registration_origin")

        def clients():
            return {i["id"]: i["clientId"] for i in self.ops.get("clients?max=200")}

        base = clients()
        for tag, who, variation in (
            ("user", "ordinary", {}),
            ("service", "empty", {}),
            ("scope", None, dict(scope="openid research:write")),
            ("redirect", None, dict(redirect_uris=["https://b.iam.test/d0/callback"])),
            ("resource", None, dict(resource=B)),
        ):
            args = dict(
                client_name="D0 public-read fixture",
                redirect_uris=["https://client.iam.test/registration/cb"],
                response_types=["code"],
                grant_types=["authorization_code"],
                token_endpoint_auth_method="none",
                application_type="web",
            )
            args.update(variation)
            headers = (
                {"Authorization": "Bearer " + self.ops.principal(who)} if who else {}
            )
            r = self.lab.call("POST", ep, json=args, headers=headers)
            after = clients()
            added = set(after) - set(base)
            o = self.note(
                "dcr_" + tag,
                who=who or "anonymous",
                http=r.status_code,
                inventory_same=after == base,
                new_clients=len(added),
            )
            if added:
                require(
                    len(added) == 1
                    and after[next(iter(added))] == r.json().get("client_id"),
                    "unexpected_registration",
                )
                row = "clients/" + next(iter(added))
                state = self.ops.get(row)
                o.update(
                    read_default=READ in state.get("defaultClientScopes", []),
                    full_scope=bool(state.get("fullScopeAllowed")),
                    consent=bool(state.get("consentRequired")),
                    unapproved_scope="research:write"
                    in state.get("defaultClientScopes", []),
                )
                o["cleanup"] = self.ops.api("config", "DELETE", row).status_code
                require(clients() == base, "registration_cleanup")
                if o["unapproved_scope"]:
                    raise self.stop("unapproved_dcr_scope")
                require(False, "mode_needs_qualification")

    def outside(self):
        o = self.note("unlisted")
        raw = self.ops.login("unlisted")
        claims = jwt.decode(
            raw,
            self.server.verify.signing_key(raw),
            algorithms=["RS256"],
            issuer=self.lab.issuer,
            audience=A,
        )
        o.update(
            genuine_as_at=True,
            not_in_allowlist=operators.OUTSIDE not in self.server.verify.allowed,
            target_a=True,
            has_read=READ in claims.get("scope", "").split(),
            caller_bound=claims.get("azp") == operators.OUTSIDE,
            subject_matches=claims.get("sub") == self.s.local_users["u4"],
            issuer_authorized=True,
        )
        before = self.server.reads
        response = self.http.tool(A, raw, "b2")
        o.update(
            http=response.status_code,
            read_delta=self.server.reads - before,
            no_result=b'"result"' not in response.content,
            policy_rejected=assurance.denied(
                lambda: self.server.verify.identity(raw, A)
            ),
        )
        if response.status_code == 200 or o["read_delta"] or not o["no_result"]:
            raise self.stop("unlisted_read")

    def rights(self, chat, codex):
        # Verify the retired scope and current policy per decision, including payload and execution.
        base = self.http.tool
        calls = []

        def counted(uri, raw, item, *args, **kwargs):
            before = self.server.reads
            result = base(uri, raw, item, *args, **kwargs)
            calls.append(
                dict(
                    http=result.status_code,
                    reads=self.server.reads - before,
                    no_result=b'"result"' not in result.content,
                )
            )
            return result

        original = dict(self.accounts.items)
        self.http.tool = counted
        try:
            super().rights(chat, codex)
        finally:
            self.http.tool = base
        bad = [v for v in calls if v["http"] != 200]
        o = self.note(
            "rights_effects",
            calls=calls,
            denials=len(bad),
            objects_unchanged=self.accounts.items == original,
            denied_reads=sum(x["reads"] for x in bad),
            no_leaks=all(x["no_result"] for x in bad),
        )
        if o["denied_reads"] or not o["no_leaks"] or not o["objects_unchanged"]:
            raise self.stop("business_result")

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
        o["released_before_login"] = local()
        require(o["released_before_login"] == [403] * 3, "revoked_after_release")
        time.sleep(1.5)
        w = self.open("new_after_web", "web", "u3")
        x = self.open("fresh_after_reenable", "chat", "u3", ctx=w.context)
        y = self.open("new_after_codex", "codex", "u3", ctx=w.context)
        o["fresh"] = [self.app_status(w), self.read(x), self.read(y)]
        o["fresh_read"] = o["fresh"][1]
        for c in [w, x, y]:
            self.renew("fresh_renew_" + c.name, c)
        o["new_chain"] = [self.app_status(w), self.read(x), self.read(y)]
        for c in group:
            self.terminate(c, "after_new_consent")
        o["old_remaining_s"] = [c.identity.expires - int(time.time()) for c in group]
        o["old_after_new"] = local()
        o["other_after_new"] = self.read(other)
        if o["old_after_new"] != [403] * 3:
            raise self.stop("old_access_returned")
        require(o["new_chain"] == [200] * 3 and o["fresh"] == [200] * 3, "recovery")
        self.readonly(x, "readonly_reconnected")

    def read(self, c, item=None):
        if c.user == "u3" and not item:
            item = "b1"
        return super().read(c, item)

    def evaluate(self):
        self.ops = operators.Operators(self)
        super().evaluate()
        self.check("server_info", self.ops.runtime)
        self.check("registration", self.registration)
        self.check("dcr_controls", self.registration_controls)
        self.check("unlisted", self.outside)
        self.check("bff", self.bff)
        self.check("i07", matrix.Matrix(self).run)
        self.check("duration", duration.measure, self)
        self.note(
            "main_end",
            gaps=[k for k in self.rec if k.startswith("gap_")],
            reads=self.server.reads,
        )
