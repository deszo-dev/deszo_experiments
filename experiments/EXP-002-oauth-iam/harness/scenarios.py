"""P0/P1 assertions. Cases only run against fresh local clients in the isolated stack."""

import base64
from concurrent.futures import ThreadPoolExecutor
import secrets
import threading
import time
import traceback

import jwt
from checks import Flow, Endpoint, Incomplete, status, require, token_json, fields, b64
from lab import AS, NATIVE, WEB, RS, now
from resource import start_rs, rs
from setup_clients import prepare

READ = "research:read"
EXEC = "research:execute"


def denied(r):
    return r.status_code in (400, 401, 403) and not token_json(r).get("access_token")


def scopes(d):
    values = d.get("scope", [])
    return set(values.split() if isinstance(values, str) else values)


def paired(send):
    barrier = threading.Barrier(2)

    def request(_):
        barrier.wait(timeout=4)
        return send()

    with ThreadPoolExecutor(max_workers=2) as workers:
        return list(workers.map(request, [0, 1]))


class Cases:
    def __init__(self, s):
        self.s = s
        self.lab = s.lab
        self.arm = self.lab.arm
        self.lab.results = {}
        self.s.actors = {}
        self.good = {}
        self.expiries = []
        self.prepared = {}

    def record(self, k, ok, **obs):
        verdict = ("PASS" if ok else "FAIL") if isinstance(ok, bool) else ok
        self.lab.results[k] = {"verdict": verdict, "utc": now(), **obs}
        print(k, verdict, obs, flush=True)

    def check(self, k, fn, *args):
        try:
            fn(k, *args)
        except Exception as e:
            why = str(e) if isinstance(e, Incomplete) else type(e).__name__
            self.record(k, "BLOCKED", reason=why)
            print(
                "location",
                [
                    (frame.name, frame.lineno)
                    for frame in traceback.extract_tb(e.__traceback__)[-4:]
                ],
                flush=True,
            )

    def start(self):
        start_rs(self.s, Endpoint)
        code = prepare(self.s)
        self.lab.observed["client_setup"] = code
        require(code == "configured", code)
        for k, role in [("O01", "native"), ("O02", "web")]:
            self.check(k, self.positive, role)
        self.check("O09a", self.machine)
        self.check("O09b", self.no_machine)
        if "web" in self.good:
            self.check("O07a", self.callback)
            self.check("O07b", self.callback)
            self.check("I04", self.id_token)
            self.check("O06a", self.redirects)
        if self.arm in ("A5", "A6") and "web" in self.good:
            from identity import managed_catalog

            self.check("I07", lambda k: managed_catalog(self, k))
        if "native" in self.good:
            if self.arm == "A6":
                for case in ["O10a", "O10b", "O11", "O12", "O13a", "O13b"]:
                    try:
                        self.prepared[case] = self.s.fresh(
                            scope=self.lab.scope
                            + (" " + EXEC if case == "O10a" else "")
                        )[1]
                    except Exception:
                        break
            self.check("O06b", self.loopback)
            self.check("I06", self.browser)
            self.check("O16", self.query)
            self.check("O03a", self.verifier)
            self.check("O03b", self.challenge)
            self.check("O04", self.code_once)
            self.check("O05", self.client_binding)
            self.check("O08", self.legacy_grant)
            self.check("O14", self.issuer)
            self.check("O15a", self.compat)
            self.check("O15b", self.compat)
            self.check("O10a", self.refresh_scope)
            self.check("O10b", self.refresh_scope)
            self.check("O11", self.rotation)
            self.check("O12", self.concurrent)
            self.check("O13a", self.revoke)
            self.check("O13b", self.disable)
        if self.arm == "A1" and "web" in self.good:
            from identity import identity_cases

            identity_cases(self)
        self.finish_expiry()
        for k in ("I01", "I02", "I03", "I05", "I07"):
            if k not in self.lab.results:
                self.record(
                    k,
                    "NOT RUN",
                    reason={
                        "I01": "federation_not_configured",
                        "I02": "federation_not_configured",
                        "I03": "second_link_not_configured",
                        "I05": "session_lifecycle_not_exercised",
                        "I07": "admin_crud_not_exercised",
                    }[k],
                )

    def positive(self, k, client):
        f, d = self.s.fresh(client)
        self.good[client] = (f, d)
        a = self.s.verify(d["access_token"], RS)
        if "id_token" in d:
            identity = self.s.verify(d["id_token"], self.lab.clients[client], f.nonce)
            require(identity["sub"] == a["sub"], "subject_difference")
        self.s.actors[(a["iss"], ("user", a["sub"]))] = "u1"
        resource = rs(self.s, d["access_token"], "a1")
        obs = dict(
            exchange=200,
            rs=resource,
            ttl_s=a["exp"] - a["iat"],
            read=READ in scopes(a),
            oidc="id_token" in d,
            refresh="refresh_token" in d,
            iss_returned="iss" in f.callback,
        )
        ok = resource == 200 and READ in scopes(a)
        if client == "web":
            without = self.s.login(Flow(self.s, "web")).exchange(client_secret=None)
            omitted = self.s.login(Flow(self.s, "web")).exchange(code_verifier=None)
            obs.update(missing_secret=status(without), missing_verifier=status(omitted))
            ok = ok and denied(without) and denied(omitted)
        self.record(k, ok, **obs)

    def machine(self, k):
        r = self.s.token(
            "svc",
            grant_type="client_credentials",
            scope=READ,
            resource=RS if self.lab.resource else None,
        )
        if r.status_code != 200 or not token_json(r).get("access_token"):
            return self.record(
                k, "BLOCKED", exchange=status(r), reason="machine_grant_unconfirmed"
            )
        t = token_json(r)["access_token"]
        a = self.s.verify(t, RS, machine=True)
        require("native" in self.good, "human_control_missing")
        human = self.s.verify(self.good["native"][1]["access_token"], RS)
        ref = (
            ("user", a["sub"]) if a.get("sub") else ("client", self.lab.clients["svc"])
        )
        principal = (a["iss"], ref)
        distinct = principal not in self.s.actors and a.get("sub") != human["sub"]
        if distinct:
            self.s.actors[principal] = "service:svc"
        ok = rs(self.s, t, "service1")
        no = rs(self.s, t, "a1")
        self.record(
            k,
            distinct and ok == 200 and no == 403 and EXEC not in scopes(a),
            exchange=200,
            distinct=distinct,
            own=ok,
            user_object=no,
            subject_present=bool(a.get("sub")),
        )

    def no_machine(self, k):
        r = self.s.token(
            "native",
            grant_type="client_credentials",
            scope=READ,
            resource=RS if self.lab.resource else None,
        )
        self.record(k, denied(r), response=status(r))

    def callback(self, k):
        # Real callback listener with fresh, unconsumed transactions. No AS credentials involved.
        s = self.s
        f = Flow(s, "web")
        s.endpoint(f)
        v = {"state": f.state, "iss": self.lab.issuer, "error": "access_denied"}
        cookie = {"Cookie": "__Host-tx=" + f.binding}
        variants = (
            [
                ({**v, "state": "unknown"}, cookie),
                ({key: x for key, x in v.items() if key != "state"}, cookie),
                ({**v, "iss": "https://idp.iam.test:19443/realms/beta"}, cookie),
            ]
            if k == "O07a"
            else [(v, {})]
        )
        codes = [
            self.lab.call("GET", WEB, params=p, headers=h).status_code
            for p, h in variants
        ]
        success = self.lab.call("GET", WEB, params=v, headers=cookie).status_code
        self.record(
            k,
            all(n == 403 for n in codes) and success == 303,
            actor="client",
            reject=codes,
            control=success,
        )

    def id_token(self, k):
        f, d = self.good["web"]
        require("id_token" in d, "no_web_id_token")
        signed = d["id_token"]
        client = self.lab.clients["web"]
        a = self.s.verify(signed, client, f.nonce)
        head, payload, signature = signed.split(".")
        raw = bytearray(base64.urlsafe_b64decode(signature + "=="))
        raw[-1] ^= 1
        invalid = head + "." + payload + "." + b64(raw)
        rejected = []
        for label, tok, aud, nonce, params in [
            ("signature", invalid, client, f.nonce, {}),
            ("issuer", signed, client, f.nonce, {"issuer": AS + "/other"}),
            ("audience", signed, "another-client", f.nonce, {}),
            ("nonce", signed, client, "unrelated", {}),
            ("expiry", signed, client, f.nonce, {"clock": a["exp"]}),
        ]:
            try:
                self.s.verify(tok, aud, nonce, **params)
            except jwt.InvalidTokenError:
                rejected.append(label)
        self.record(
            k, len(rejected) == 5, actor="client", valid=True, rejected=rejected
        )

    def browser(self, k):
        require("web" in self.good, "missing_web_control")
        f, d = self.good["web"]
        clean = all(flow.clean_storage for flow, _ in self.good.values())
        no_values = all(
            not any(
                t in flow.callback
                for t in ("access_token", "refresh_token", "client_secret")
            )
            for flow, _ in self.good.values()
        )
        self.record(
            k,
            clean and f.secure_cookie and f.checked_session and no_values
            if f.session
            else "BLOCKED",
            authenticated_session=f.checked_session,
            actor="client",
            transaction_cookie=f.secure_cookie,
            clean_callback=no_values,
            clean_app_storage=clean,
        )

    def query(self, k):
        require("web" in self.good, "missing_web_control")
        f, d = self.good["web"]
        require(rs(self.s, d["access_token"], "a1") == 200, "rs_control")
        refusal = rs(self.s, d["access_token"], "a1", query=True)
        cap = d.get("refresh_expires_in")
        self.record(
            k,
            refusal == 401 and f.clean_storage and 0 < cap <= 86400
            if cap
            else "BLOCKED",
            query=refusal,
            storage_clean=f.clean_storage,
            reported_rt_seconds=cap,
            cap_source="token_response" if cap else "not_disclosed",
        )

    def verifier(self, k):
        values = [
            self.s.login(Flow(self.s)).exchange(code_verifier=value)
            for value in [None, secrets.token_urlsafe(48)]
        ]
        self.record(k, all(map(denied, values)), responses=list(map(status, values)))

    def authorize_only(self, **options):
        flow = Flow(self.s, **options)
        r = self.lab.call("GET", flow.url)
        location = r.headers.get("Location", "")
        p = fields(location)
        refused = r.status_code in (400, 403) or ("error" in p and "code" not in p)
        return r, refused, location

    def challenge(self, k):
        obs = []
        for extra in [
            dict(code_challenge_method=None, code_challenge=None),
            dict(code_challenge_method="plain"),
        ]:
            r, rejected, location = self.authorize_only(extra=extra)
            obs.append((r.status_code, rejected))
        downgrade = self.s.login(Flow(self.s))
        r = downgrade.exchange(code_verifier=downgrade.params["code_challenge"])
        self.record(
            k,
            (
                "FAIL"
                if not denied(r)
                else True
                if all(v for _, v in obs)
                else "BLOCKED"
            ),
            requests=obs,
            wrong_proof=status(r),
        )

    def code_once(self, k):
        f = self.s.login(Flow(self.s))
        attempts = paired(f.exchange) + [f.exchange()]
        ok = sum(bool(token_json(r).get("access_token")) for r in attempts)
        outcome = ok == 1 and denied(attempts[-1]) and sum(map(denied, attempts)) == 2
        self.record(
            k,
            "BLOCKED" if ok == 0 else outcome,
            successes=ok,
            statuses=sorted(map(status, attempts)),
        )

    def client_binding(self, k):
        require("web" in self.good, "web_control")
        first = self.s.login(Flow(self.s, "web")).exchange(
            client_secret=secrets.token_hex(32)
        )
        second = self.s.login(Flow(self.s)).exchange(
            client_id=self.lab.clients["web"], client_secret=self.lab.secrets["web"]
        )
        self.record(
            k,
            denied(first) and denied(second),
            foreign_client=status(second),
            invalid_secret=status(first),
        )

    def redirects(self, k):
        rows = []
        for url in [AS + "/cb", WEB + "/other", WEB + "?extra=1", WEB + "-extra"]:
            r, refused, location = self.authorize_only(client="web", redirect=url)
            rows.append((r.status_code, refused, location.startswith(url)))
        ok = all(denial and not forwarded for _, denial, forwarded in rows)
        self.record(
            k,
            "FAIL" if any(v[2] for v in rows) else True if ok else "BLOCKED",
            checks=rows,
        )

    def loopback(self, k):
        r, rejected, location = self.authorize_only(
            redirect="http://web.iam.test:8765/cb"
        )
        alternative = NATIVE.replace("8765", "8766")
        switch, blocked, _ = self.authorize_only(redirect=alternative)
        if blocked and rejected:
            return self.record(
                k, False, other_host=r.status_code, port_change=switch.status_code
            )
        different = self.s.login(Flow(self.s, redirect=alternative))
        result = different.exchange()
        self.record(
            k,
            rejected
            and not location.startswith("http://web.iam.test")
            and bool(token_json(result).get("access_token")),
            other_host=r.status_code,
            port_change=status(result),
        )

    def legacy_grant(self, k):
        r, refused, _ = self.authorize_only(extra={"response_type": "token"})
        grant = self.s.token(
            "native",
            grant_type="password",
            username="u1",
            password=self.lab.users["u1"],
        )
        banned = token_json(grant).get("error") in (
            "unauthorized_client",
            "unsupported_grant_type",
        )
        outcome = refused and denied(grant) and banned
        self.record(
            k,
            "FAIL"
            if token_json(grant).get("access_token")
            else True
            if outcome
            else "BLOCKED",
            implicit=r.status_code,
            implicit_rejected=refused,
            password_grant=status(grant),
        )

    def issuer(self, k):
        success = self.good["native"][0].callback.get("iss") == self.lab.issuer
        r, _, loc = self.authorize_only(extra={"prompt": "none"})
        v = fields(loc)
        if not v.get("error") or not loc.startswith(NATIVE + "?"):
            return self.record(
                k, "BLOCKED", success_issuer=success, error_response=r.status_code
            )
        match = v.get("iss") == self.lab.issuer
        self.record(k, success and match, success_issuer=success, error_issuer=match)

    def compat(self, k):
        if k == "O15a":
            r = self.s.login(Flow(self.s)).exchange(legacy=False)
            self.record(k, bool(token_json(r).get("access_token")), response=status(r))
        else:
            r = self.s.login(Flow(self.s)).exchange(redirect_uri=NATIVE + "/other")
            self.record(k, denied(r), regular=200, mismatch=status(r))

    def rt(self, data, scope=None):
        require("refresh_token" in data, "refresh_not_issued")
        return self.s.token(
            "native",
            grant_type="refresh_token",
            refresh_token=data["refresh_token"],
            resource=RS if self.lab.resource else None,
            scope=scope,
        )

    def grant(self, k):
        if k in self.prepared:
            data = self.prepared[k]
        else:
            scope = self.lab.scope + (" " + EXEC if k == "O10a" else "")
            _, data = self.s.fresh(scope=scope)
        require(data.get("refresh_token"), "refresh_not_issued")
        if self.arm == "A6":
            # Respect the provider's not-before window without disabling early use protection.
            bound = self.s.verify(data["access_token"], RS)["exp"] - 150 + 1
            time.sleep(max(0, min(155, bound - time.time())))
        return data

    def refresh_scope(self, k):
        d = self.grant(k)
        old = self.s.verify(d["access_token"], RS)
        narrow = k == "O10a"
        extra = "research:admin"
        require(
            READ in scopes(old) and ((EXEC in scopes(old)) == narrow), "baseline_scope"
        )
        request = READ if narrow else self.lab.scope + " " + extra
        r = self.rt(d, request)
        if denied(r):
            return self.record(
                k,
                not narrow
                and token_json(r).get("error") in ("invalid_scope", "invalid_request"),
                response=status(r),
            )
        require("access_token" in token_json(r), "refresh_incomplete")
        new = self.s.verify(r.json()["access_token"], RS)
        removed = EXEC not in scopes(new)
        safe = (
            extra not in scopes(new)
            and scopes(new) <= scopes(old)
            and new["sub"] == old["sub"]
        )
        self.record(
            k,
            safe and READ in scopes(new) and removed,
            response=status(r),
            no_admin=extra not in scopes(new),
            execute_removed=removed,
        )

    def rotation(self, k):
        d = self.grant(k)
        first = self.rt(d)
        new = token_json(first)
        require(new.get("access_token"), "refresh_control_" + status(first))
        rotated = (
            bool(new.get("refresh_token"))
            and new["refresh_token"] != d["refresh_token"]
        )
        old = self.rt(d)
        self.record(
            k,
            rotated and denied(old),
            refresh=status(first),
            changed=rotated,
            predecessor=status(old),
        )

    def concurrent(self, k):
        d = self.grant(k)
        original = self.s.verify(d["access_token"], RS)
        requests = paired(lambda: self.rt(d))
        again = self.rt(d)
        fresh = [
            token_json(r)
            for r in requests + [again]
            if token_json(r).get("access_token")
        ]
        require(fresh, "no_successful_refresh")
        same_subject = True
        for item in fresh:
            c = self.s.verify(item["access_token"], RS)
            same_subject &= c["sub"] == original["sub"] and scopes(c) <= scopes(
                original
            )
        bounded = len(fresh) == 1 and denied(again) and sum(map(denied, requests)) == 1
        self.record(
            k,
            False if not same_subject else True if bounded else "BLOCKED",
            within_grant=same_subject,
            pair=sorted(map(status, requests)),
            lost_reply_retry=status(again),
            issued=len(fresh),
        )

    def control(self, d):
        t = d["access_token"]
        require(rs(self.s, t, "a1") == 200, "no_valid_reference_access")
        return self.s.verify(t, RS)

    def revoke(self, k):
        require("revocation_endpoint" in self.s.md, "no_revocation_endpoint")
        d = self.grant(k)
        a = self.control(d)
        r = self.lab.call(
            "POST",
            self.s.md["revocation_endpoint"],
            data=dict(
                token=d["refresh_token"],
                client_id=self.lab.clients["native"],
                token_type_hint="refresh_token",
            ),
        )
        require(r.status_code in (200, 204), "revoke_" + status(r))
        self.residual(k, d, a)

    def disable(self, k):
        require(self.arm in ("A1", "A6", "A5"), "disable_adapter_missing")
        d = self.grant(k)
        a = self.control(d)
        if self.arm == "A1":
            from identity import kc

            r = kc(self, "PUT", "users/" + a["sub"], {"enabled": False})
        elif self.arm == "A6":
            uri = self.lab.issuer + "users/" + a["sub"]
            h = {"Authorization": "API-Key automation$" + self.lab.secrets["admin"]}
            profile = self.lab.call("GET", uri, headers=h)
            require(profile.status_code == 200, "user_admin_get")
            doc = profile.json()
            doc["enabled"] = False
            r = self.lab.call("PUT", uri, headers=h, json=doc)
        else:
            require(hasattr(self, "manage"), "user_admin_not_ready")
            r = self.manage(
                "PATCH", "users/" + a["sub"] + "/is-suspended", {"isSuspended": True}
            )
        require(r.status_code in (200, 204), "disable_" + status(r))
        self.residual(k, d, a)

    def residual(self, k, d, a):
        base = time.time()
        refresh = self.rt(d)
        immediate = rs(self.s, d["access_token"], "a1")
        obs = dict(
            renew=status(refresh),
            access_at_zero=immediate,
            remaining_to_exp_s=round(a["exp"] - base, 2),
        )
        if not denied(refresh):
            return self.record(
                k,
                False if token_json(refresh).get("access_token") else "BLOCKED",
                **obs,
            )
        if immediate not in (200, 401, 403):
            return self.record(k, "BLOCKED", **obs)
        # RS only checks a verified, unexpired offline JWT. Sample before and after its deadline.
        self.expiries.append((min(a["exp"] + 0.25, base + 300.25), k, d, base, obs))

    def finish_expiry(self):
        for end, k, d, base, obs in sorted(self.expiries):
            time.sleep(max(0, end - time.time() - 1.6))
            before = rs(self.s, d["access_token"], "a1")
            last = round(time.time() - base, 2)
            time.sleep(max(0, end - time.time()))
            after = rs(self.s, d["access_token"], "a1")
            elapsed = round(time.time() - base, 2)
            renew = self.rt(d)
            self.record(
                k,
                after == 401
                and denied(renew)
                and (before != 200 or obs["remaining_to_exp_s"] <= 300),
                **obs,
                prior_probe=[last, before],
                final_probe=[elapsed, after],
                renew_after=status(renew),
            )
