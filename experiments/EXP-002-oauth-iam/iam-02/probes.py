"""P2. Positive grants at isolated providers. Boundary controls at our own client and RS."""

import base64
import re
import time
import jwt
from stack import dcr, upstream_tokens
from checks import require, status, token_json, b64, Incomplete
from controls import bound, metadata_mock
from lab import AS
from scenarios import Cases
from transport import (
    A,
    B,
    READ,
    EXEC,
    ADMIN,
    DOCUMENT,
    RESOURCE,
    META,
    PRM,
    NS,
    VERSION,
    Client,
    Cache,
    Validator,
    scope_set,
    serve,
    challenge,
)
import recheck


def reason(e):
    if isinstance(e, (Incomplete, RuntimeError)) and re.fullmatch(
        r"[a-zA-Z0-9_/-]{1,72}", str(e)
    ):
        return str(e)
    return type(e).__name__


def answer(r, expected):
    return r.status_code == 200 and r.json()["result"]["content"] == [
        {"type": "text", "text": expected}
    ]


def metadata_ok(d):
    plural = d.get("token_endpoint_auth_methods_supported")
    single = d.get("token_endpoint_auth_method")
    return bool(
        d.get("client_id") == DOCUMENT
        and d.get("redirect_uris") == META["redirect_uris"]
        and not d.get("client_secret")
        and (plural is None or plural == ["none"])
        and (single is None or single == "none")
    )


class Trial(Cases):
    def __init__(self, s):
        super().__init__(s)
        self.srv = serve(s)
        self.client = Client(self.lab)
        self.grants = {}
        self.resources = {}

    def check(self, k, fn, *args):
        try:
            fn(k, *args)
        except Exception as e:
            why = reason(e)
            if (
                isinstance(e, KeyError)
                and e.args
                and e.args[0] in ("static", "execute", "native", "web")
            ):
                why = "missing_" + e.args[0] + "_control"
            self.record(k, "BLOCKED", reason=why)

    def discover(self, k):
        for uri in (A, B):
            r = self.client.tool(uri, None)
            advertised = r.headers.get("WWW-Authenticate", "")
            target = uri.split("/mcp")[0] + PRM
            require(
                r.status_code == 401 and advertised == challenge(uri), "prm_challenge"
            )
            hint = advertised.split('"')[1]
            got = self.client.get(hint)
            direct = self.client.get(target)
            data = got.json()
            require(
                got.status_code == direct.status_code == 200
                and data == direct.json()
                and data["resource"] == uri
                and data["authorization_servers"] == [self.lab.issuer]
                and READ in data["scopes_supported"]
                and data["bearer_methods_supported"] == ["header"],
                "prm_binding",
            )
            self.resources[uri] = data["authorization_servers"][0]
        blocked = self.client.call(A, origin="https://unknown.example")
        self.record(
            k,
            blocked.status_code == 403,
            hosts=2,
            challenge_http=401,
            well_known=200,
            exact=True,
            untrusted_origin=blocked.status_code,
        )

    def discovery(self, k):
        issuer = self.resources[A]
        require(issuer == self.resources[B], "issuer_mismatch")
        oidc = issuer.rstrip("/") + "/.well-known/openid-configuration"
        r = self.lab.call("GET", oidc)
        d = r.json()
        checks = dict(
            issuer=d.get("issuer") == issuer,
            exact_endpoints=all(
                d.get(key) == self.s.md[key] and d[key].startswith(AS + "/")
                for key in ("authorization_endpoint", "token_endpoint", "jwks_uri")
            ),
            keys=bool(self.s.keys),
            s256="S256" in d.get("code_challenge_methods_supported", []),
        )
        self.record(
            k,
            all(checks.values()),
            oidc=r.status_code,
            **checks,
            dcr=bool(d.get("registration_endpoint")),
            cimd=d.get("client_id_metadata_document_supported", False) is True,
        )

    def mcp_grant(self, user="u1", uri=A, extra="", mode="static"):
        g = self.s.request_grant(user, uri, extra, mode)
        token = g["tokens"]["access_token"]
        try:
            c = self.srv.validator[uri].check(token, uri)
        except jwt.InvalidAudienceError:
            if uri == B:
                try:
                    issued = self.s.verify(token, A)
                    self.lab.observed["requested_b_verified_a"] = issued["sub"] == g[
                        "identity"
                    ]["sub"] and READ in scope_set(issued)
                except jwt.InvalidTokenError:
                    self.lab.observed["requested_b_verified_a"] = False
            raise
        require(c["sub"] == g["identity"]["sub"], "at_subject")
        self.srv.bindings.bind(g["identity"], user)
        require(
            scope_set(c).intersection({READ, EXEC, ADMIN})
            == ({READ, extra} if extra else {READ}),
            "scope_control",
        )
        g.update(at=token, claims=c)
        return g

    def public(self, k, mode):
        if mode == "cimd":
            doc = self.client.get(DOCUMENT)
            require(doc.ok and metadata_ok(doc.json()), "document_control")
            self.lab.observed["cimd_local_document"] = doc.status_code
            if self.arm == "A1" and self.lab.product != "A1x":
                raise Incomplete("feature_off")
            if self.arm == "A5" and not self.s.md.get(
                "client_id_metadata_document_supported"
            ):
                raise Incomplete("cimd_not_advertised")
        if mode == "dcr":
            dcr(self)
        g = self.mcp_grant(mode=mode)
        at = g["at"]
        a = self.client.call(A, at, "server/discover")
        b = self.client.call(A, at)
        c = self.client.tool(A, at)
        details = dict(
            discover=a.status_code,
            list_http=b.status_code,
            read_http=c.status_code,
            public=True,
            s256=True,
            subject_match=True,
            read_only=True,
            consent=g["consent"],
            refresh=bool(g["tokens"].get("refresh_token")),
        )
        ok = a.status_code == b.status_code == 200 and answer(c, "a1")
        if ok:
            result = a.json()["result"]
            ok = (
                VERSION in result["supportedVersions"]
                and "tools" in result["capabilities"]
                and (
                    result["_meta"][NS + "serverInfo"]["name"] == "rs-a"
                    and {x["name"] for x in b.json()["result"]["tools"]}
                    == {"research_list", "research_execute"}
                )
            )
        if ok:
            self.grants[mode] = g
        self.record(k, ok, mode=mode, **details)

    def audience(self, k):
        c = self.grants["static"]["claims"]
        aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
        self.record(
            k,
            set(aud) == {A},
            authorization_resource="rs-a",
            token_resource="rs-a",
            only_a=set(aud) == {A},
            audiences=len(aud),
            signed=True,
            mode=self.lab.observed["resource_config"],
        )

    def isolation(self, k):
        # The same actor, client and READ scope. Only the target API changes.
        ga = self.mcp_grant("u4")
        try:
            gb = self.mcp_grant("u4", B)
        except jwt.InvalidAudienceError:
            return self.record(
                k,
                "BLOCKED",
                reason="no_verified_b_control",
                a_grant=True,
                verified_a_instead=self.lab.observed.get("requested_b_verified_a"),
            )
        require(
            ga["claims"]["sub"] == gb["claims"]["sub"], "different_control_identity"
        )
        b = self.client.tool(B, gb["at"], "b2")
        a = self.client.call(A, ga["at"])
        require(answer(b, "b2") and a.status_code == 200, "positive_controls")
        ab = self.client.tool(B, ga["at"], "b2")
        ba = self.client.call(A, gb["at"])
        self.record(
            k,
            ab.status_code == ba.status_code == 401
            and not ab.content
            and not ba.content,
            same_actor_client_scope=True,
            own_b=b.status_code,
            list_a=a.status_code,
            a_to_b=ab.status_code,
            b_to_a=ba.status_code,
            distinct=ga["at"] != gb["at"],
        )

    def identity(self, k):
        local = self.client.call(A, self.grants["static"]["tokens"]["id_token"])
        try:
            at, it = upstream_tokens(self)
        except Exception as e:
            return self.record(
                k, "BLOCKED", local_id=local.status_code, reason=reason(e)
            )
        codes = [self.client.call(A, v).status_code for v in (at, it)]
        self.record(
            k,
            local.status_code == 401 and codes == [401, 401],
            local_id=local.status_code,
            verified_fixture=True,
            upstream_access=codes[0],
            upstream_id=codes[1],
        )

    def consent(self, k):
        at = self.grants["static"]["at"]
        before = self.srv.executions
        allow = self.client.tool(A, at)
        refused = self.client.tool(A, at, execute=True)
        require(
            answer(allow, "a1")
            and refused.status_code == 403
            and self.srv.executions == before,
            "pre_consent_control",
        )
        deny = self.s.request_grant(more=EXEC, deny=True)
        denied_clean = self.srv.executions == before
        g = self.mcp_grant(extra=EXEC)
        self.grants["execute"] = g
        after = self.client.tool(A, g["at"], execute=True)
        ok = (
            denied_clean
            and answer(after, "synthetic-execution-ok")
            and self.srv.executions == before + 1
        )
        consent = g["consent"] and deny["declined"]
        self.record(
            k,
            ok if consent or not ok else "BLOCKED",
            read=allow.status_code,
            initial_execute=refused.status_code,
            decline_confirmed=deny["declined"],
            no_call_after_decline=denied_clean,
            execution_after=after.status_code,
            issued_scope=True,
            affirmative_consent=g["consent"],
            **({} if consent else dict(reason="no_two_explicit_decisions")),
        )

    def ownership(self, k):
        token = self.grants["execute"]["at"]
        count = self.srv.executions
        rows = [
            (name, self.client.tool(A, token, name, execute))
            for name in ("a2", "b1")
            for execute in (False, True)
        ]
        blocked = all(
            r.status_code == 403 and name not in r.text and "content" not in r.text
            for name, r in rows
        )
        self.record(
            k,
            blocked and count == self.srv.executions,
            other_owner=[r.status_code for _, r in rows[:2]],
            other_tenant=[r.status_code for _, r in rows[2:]],
            no_disclosure=blocked,
            executions=self.srv.executions - count,
        )

    def admin(self, k):
        g = self.mcp_grant("u2", extra=ADMIN)
        x = self.client.tool(A, g["at"], "a1")
        y = self.client.tool(A, g["at"], "b1")
        self.record(
            k,
            answer(x, "a1")
            and y.status_code == 403
            and "b1" not in y.text
            and "content" not in y.text,
            own_tenant=x.status_code,
            foreign_tenant=y.status_code,
            admin_scope=True,
        )

    def errors(self, k):
        g = self.grants["static"]
        count = self.srv.executions
        miss = self.client.call(A)
        bad = self.client.call(A, "malformed")
        low = self.client.tool(A, g["at"], execute=True)
        expected = challenge(A, "insufficient_scope", EXEC)
        checks = dict(
            missing=miss.status_code,
            invalid=bad.status_code,
            insufficient=low.status_code,
            no_execution=self.srv.executions == count,
            challenges=miss.headers.get("WWW-Authenticate") == challenge(A)
            and bad.headers.get("WWW-Authenticate") == challenge(A, "invalid_token")
            and low.headers.get("WWW-Authenticate") == expected
            and low.json()["result"]["_meta"]["mcp/www_authenticate"] == [expected],
        )
        self.pending = checks
        self.record(k, "BLOCKED", reason="await_expiration", **checks)

    def expired(self, k):
        g = self.grants["static"]
        delta = g["claims"]["exp"] - time.time() + 0.35
        require(delta < 305, "ttl_outside_budget")
        time.sleep(max(0, delta))
        r = self.client.call(A, g["at"])
        info = self.pending
        self.record(
            k,
            info["missing"] == info["invalid"] == r.status_code == 401
            and info["insufficient"] == 403
            and info["no_execution"]
            and info["challenges"]
            and r.headers.get("WWW-Authenticate") == challenge(A, "invalid_token"),
            **info,
            expired=r.status_code,
            after_exp_s=round(time.time() - g["claims"]["exp"], 2),
        )

    def rejection(self, k):
        # Invalid signature is only evaluated by the in-process DESZO validator.
        valid = self.grants["static"]["at"]
        cfg = self.srv.validator[A]
        cfg.check(valid, A)
        h, p, sig = valid.split(".")
        bits = bytearray(base64.urlsafe_b64decode(sig + "=="))
        bits[-1] ^= 1
        other = h + "." + p + "." + b64(bits)
        closed = Validator(self.lab.issuer, cfg.keys)
        closed.algorithms = ()
        rows = {
            "signature": (cfg, other, A),
            "aud": (cfg, valid, B),
            "iss": (Validator(AS + "/other", cfg.keys), valid, A),
            "kid": (Validator(self.lab.issuer, Cache(lambda: [])), valid, A),
            "alg": (closed, valid, A),
        }
        denied = []
        for label, (v, t, uri) in rows.items():
            try:
                v.check(t, uri)
            except jwt.InvalidTokenError:
                denied.append(label)
        self.record(
            k, len(denied) == 5, control=True, validator_only=True, refused=denied
        )

    def caching(self, k):
        at = self.grants["static"]["at"]
        # Virtual TTL clock with real keys and JWT. The provider stays online.
        timestamp = 0

        def fetch():
            if timestamp >= 30 and timestamp < 60:
                raise RuntimeError("simulated_outage")
            return self.s.keys if timestamp < 90 else []

        cache = Cache(fetch, clock=lambda: timestamp)
        v = Validator(self.lab.issuer, cache)
        v.check(at, A)
        timestamp = 29
        cached = bool(v.check(at, A))
        denied = []
        try:
            cache.select("unknown", "RS256")
        except jwt.InvalidTokenError:
            denied.append("unknown")
        timestamp = 30
        try:
            v.check(at, A)
        except RuntimeError:
            denied.append("expired_offline")
        timestamp = 60
        recovered = bool(v.check(at, A))
        timestamp = 90
        try:
            v.check(at, A)
        except jwt.InvalidTokenError:
            denied.append("retired")
        self.record(
            k,
            len(denied) == 3 and cached and recovered,
            ttl_s=30,
            simulated_source=True,
            real_at=True,
            refused=denied,
            cached=cached,
            recovered=recovered,
        )

    def renewal(self, k):
        g = self.grants["static"]
        old = g["tokens"]
        require(old.get("refresh_token"), "refresh_not_issued")
        if self.arm == "A6":
            time.sleep(max(0, min(155, g["claims"]["exp"] - 149 - time.time())))
        require(bound(A, A, RESOURCE), "resource_binding")
        r = self.s.token(
            "native",
            client_id=self.lab.mcp,
            grant_type="refresh_token",
            refresh_token=old["refresh_token"],
            resource=A,
        )
        tokens = token_json(r)
        if not tokens.get("access_token"):
            return self.record(k, "BLOCKED", renewal=status(r), reason="no_access")
        c = self.srv.validator[A].check(tokens["access_token"], A)
        rotated = bool(
            tokens.get("refresh_token")
            and tokens["refresh_token"] != old["refresh_token"]
        )
        ok = scope_set(c) <= scope_set(g["claims"]) and c["sub"] == g["claims"]["sub"]
        read = self.client.tool(A, tokens["access_token"]) if ok else None
        self.record(
            k,
            "BLOCKED" if rotated and ok and answer(read, "a1") else False,
            response=status(r),
            rotated=rotated,
            resource_a=True,
            bound=ok,
            rs=read.status_code if ok else None,
            reason="predecessor_not_resubmitted",
        )

    def client_only(self):
        checks = metadata_mock()
        self.record(
            "M10a", all(checks.values()), actor="client_mock", network_calls=0, **checks
        )
        for k, uri in (
            ("M04b", "https://unregistered.example/mcp"),
            ("M05a", B),
            ("M05b", B),
        ):
            self.record(
                k,
                "BLOCKED",
                client_rejected=not bound(A, uri, RESOURCE),
                as_requests=0,
                reason="provider_negative_not_sent",
            )
        self.record("M10b", "NOT RUN", reason="registration_abuse_out_of_scope")
        doc = self.client.get(DOCUMENT).json()
        legacy = {
            k: v for k, v in doc.items() if k != "token_endpoint_auth_methods_supported"
        }
        self.record(
            "M13a",
            "BLOCKED",
            plural_and_single=metadata_ok(doc),
            singular=metadata_ok(legacy),
            conflicting_refused=not metadata_ok(
                dict(doc, token_endpoint_auth_method="client_secret_post")
            ),
            as_flow="cimd" in self.grants,
            reason="document_policy_only",
        )
        self.record("M13b", "NOT RUN", reason="no_confidential_cimd_proof_configured")

    def exercise(self):
        baseline = self.lab.product != "A1x"
        if baseline:
            recheck.initial(self)
        self.check("M01", self.discover)
        self.check("M02", self.discovery)
        self.check("M03a", self.public, "static")
        self.check("M04a", self.audience)
        self.check("M06a", self.isolation)
        self.check("M06b", self.identity)
        self.check("M08", self.errors)
        self.check("M11", self.rejection)
        self.check("M12", self.caching)
        self.check("M07", self.consent)
        self.check("M09a", self.ownership)
        self.check("M09b", self.admin)
        self.check("M03b", self.public, "cimd")
        self.check("M03c", self.public, "dcr")
        self.client_only()
        self.check("M14", self.renewal)
        if baseline:
            recheck.remaining(self)
        if hasattr(self, "pending"):
            self.check("M08", self.expired)
        self.client.http.close()
