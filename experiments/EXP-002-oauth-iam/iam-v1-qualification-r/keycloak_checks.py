"""Functional checks for the in-process, one-use D0 client against the frozen local realm only."""

from concurrent.futures import ThreadPoolExecutor
import time
from urllib.parse import parse_qs
from checks import Flow, require, status, token_json
from controls_v1 import Controls, readback, kc
from provider_v1 import resource, CFG
from transport import A, B, READ, Cache
from accounts import Accounts
from provider_v1 import lab

UNKNOWN = "https://unregistered.iam.test/mcp"  # a resource identifier, never a network destination


class Decision(Controls):
    def __init__(self, s, log, stop):
        require(
            s.lab.issuer == "https://as.iam.test:19443/realms/lab"
            and s.lab.run_id.startswith("iamv1qr-a-")
            and s.lab.started,
            "local_fixture",
        )
        super().__init__(s, log.cases)
        self.log = log
        self.stop = stop

    def note(self, phase, **data):
        self.phase = phase
        return self.log.event(phase, **data)

    def fail(self, obs, reason):
        obs.update(result="FAIL", invariant=reason)
        raise self.stop(reason)

    def refresh(self, c, rt, **options):
        form = dict(
            grant_type="refresh_token", refresh_token=rt, resource=resource(c.name)
        )
        form.update(options)
        return self.s.token(c.name, **form)

    def retired(self, c, rt, tag):
        o = self.note(tag)
        r = self.refresh(c, rt)
        data = token_json(r)
        o.update(
            as_result=status(r),
            access_issued=bool(data.get("access_token")),
            refresh_issued=bool(data.get("refresh_token")),
        )
        if o["access_issued"] or o["refresh_issued"]:
            if o["access_issued"]:
                p = self.server.verify.identity(data["access_token"], resource(c.name))
                o.update(
                    signed_target=True,
                    same_subject=p.subject == c.identity.subject,
                    same_client=p.client == c.identity.client,
                    still_read=p.read,
                )
                if o["same_subject"] and o["same_client"]:
                    self.fail(o, "terminated_authorization_renewed")
            require(False, "inconclusive_issuance")
        require(
            r.status_code == 400
            and data.get("error") in ("invalid_grant", "invalid_token"),
            "unclassified_denial",
        )
        o["denied"] = True

    def lifecycle(self, name):
        # No external inputs or saved tokens. One replacement, one stale local request,
        # then a check of the current session using the original client's own credentials.
        c = self.open("login_" + name, name, user="u2")
        original = c.tokens["refresh_token"]
        self.renew("rotate_" + name, c)
        t = time.monotonic()
        self.retired(c, original, "previous_" + name)
        self.rec["previous_" + name]["response_elapsed_ms"] = round(
            (time.monotonic() - t) * 1000
        )
        self.retired(c, c.tokens.pop("refresh_token"), "family_" + name)

    def duplicate_delivery(self):
        c = self.open("double_login", "codex", user="u2")
        o = self.note("double_submit")
        handle = c.tokens.pop("refresh_token")

        def submit(_):
            begin = time.monotonic_ns()
            r = self.refresh(c, handle)
            return begin, time.monotonic_ns(), r

        # Two ordinary duplicate deliveries from a single synthetic public client, once.
        with ThreadPoolExecutor(max_workers=2) as pool:
            events = list(pool.map(submit, range(2)))
        o["overlap_ms"] = round(
            (min(x[1] for x in events) - max(x[0] for x in events)) / 1e6, 3
        )
        o["as_results"] = [status(r) for _, _, r in events]
        ok = [token_json(r) for _, _, r in events if r.status_code == 200]
        o["fresh_count"] = len(ok)
        for d in ok:
            claim = self.server.verify.identity(d["access_token"], A)
            require(
                claim.client == c.identity.client
                and claim.subject == c.identity.subject
                and claim.read,
                "pair_binding",
            )
        if len(ok) > 1 and len({x.get("refresh_token") for x in ok}) > 1:
            self.fail(o, "multiple_refresh_successors")
        require(
            len(ok) == 1
            and ok[0].get("refresh_token")
            and ok[0]["refresh_token"] != handle,
            "duplicate_outcome",
        )
        require(
            any(
                x in ("400/invalid_grant", "400/invalid_token") for x in o["as_results"]
            ),
            "duplicate_not_classified",
        )
        self.retired(c, ok[0]["refresh_token"], "double_family")
        # O12. Only the transport witness sees the undelivered successor. One
        # retransmission of the original request before asking for new consent.
        # No synthetic token or response is supplied back to the client.
        old = self.open("loss_login", "chat", user="u2")
        lost = self.note("lost_response")
        initial = old.tokens.pop("refresh_token")
        result = self.refresh(old, initial)
        lost.update(as_result=status(result), response_discarded=True)
        require(result.ok and token_json(result).get("refresh_token"), "loss_control")
        witness = token_json(result)["refresh_token"]
        require(witness != initial, "loss_rotation")
        del result
        self.retired(old, initial, "lost_retry")
        self.retired(old, witness, "lost_family")
        del witness, initial
        replacement = self.open("fresh_consent", "chat", user="u2")
        lost.update(
            recovery_read=self.read(replacement),
            fresh_subject_same=old.identity.subject == replacement.identity.subject,
            undelivered_successor_rejected_after_retry=True,
        )
        self.note(
            "V08_limit",
            scope="Transport witness checked the undelivered successor only after one retransmission. No silent expiry claim without detection.",
        )

    def resource_request(self, c, target):
        f = Flow(self.s, c.name, scope="openid " + READ, extra={"resource": target})
        page = c.context.new_page()
        try:
            page.goto(self.s.endpoint(f), wait_until="domcontentloaded", timeout=16000)
            button = page.locator(
                'input[name="accept"],button[name="accept"],#kc-accept,button#accept'
            )
            if not f.callback and button.count():
                button.first.click()
            if not f.callback:
                page.wait_for_url("**/done", timeout=8000)
            require(f.callback.get("state") == f.state, "authorization_control_state")
            return f
        finally:
            page.close()

    def resource_controls(self):
        c = self.open("resource_login", "chat", user="u2")
        b = self.open("independent_B", "control", "u4")
        self.renew("independent_B_renew", b)
        o = self.note("isolation")
        for label, raw, uri in (
            ("A_to_B", c.tokens["access_token"], B),
            ("B_to_A", b.tokens["access_token"], A),
            ("ID_to_A", c.tokens["id_token"], A),
        ):
            result = self.http.tool(uri, raw, "a1")
            o[label] = result.status_code
            if result.status_code == 200:
                self.fail(o, "inappropriate_token_accepted")
            require(result.status_code in (401, 403), "rs_control")
        # A cold, empty trust source in the local verifier. Neither AS nor issued bytes change.
        keys = self.server.verify.keys
        try:
            self.server.verify.keys = Cache(lambda: [])
            o["no_verification_key"] = self.read(c)
        finally:
            self.server.verify.keys = keys
        require(
            o["no_verification_key"] == 401 and self.read(c) == 200,
            "verification_control",
        )
        for key, target in [("unknown", UNKNOWN), ("outside", B)]:
            # B is legitimately registered by a separate client. No A+B grant.
            a = self.note(key + "_authorize")
            try:
                auth = self.resource_request(c, target)
                a.update(
                    code="code" in auth.callback,
                    invalid_target=auth.callback.get("error") == "invalid_target",
                )
            except Exception as e:
                a.update(inconclusive=type(e).__name__)
            points = ["code", "renew"]
            if a.get("code"):
                points.insert(0, "same_target")
            for point in points:
                if point == "renew":
                    active = self.open(key + "_fresh_A", "chat", user="u2")
                    require(
                        active.tokens["refresh_token"] != c.tokens["refresh_token"],
                        "independent_grant",
                    )
                o = self.note(key + "_" + point)
                if point == "same_target":
                    r = auth.exchange(resource=target)
                elif point == "code":
                    f = self.resource_request(c, A)
                    require("code" in f.callback, "baseline_authorization")
                    r = f.exchange(resource=target)
                else:
                    o["fresh_unspent_grant"] = True
                    r = self.refresh(
                        active, active.tokens.pop("refresh_token"), resource=target
                    )
                data = token_json(r)
                o.update(
                    as_result=status(r),
                    requested_target_sent=parse_qs(r.request.body).get("resource")
                    == [target],
                    issued=bool(data.get("access_token")),
                )
                require(o["requested_target_sent"], "resource_not_sent")
                if o["issued"]:
                    o["audience"] = self.server.verify.audit_audience(
                        data["access_token"], CFG, A
                    )
                    if any(
                        a in ("rs-b_url", "rs-b_id")
                        for a in o["audience"]["audience_labels"]
                    ):
                        self.fail(o, "outside_target")
                    if data.get("refresh_token") and point == "renew":
                        c.tokens = data
                else:
                    o["appropriate_error"] = status(r) == "400/invalid_target"
        d = self.open("scope_login", "codex", "u2")
        o = self.note("scope_subset")
        req = "openid"
        r = self.refresh(d, d.tokens["refresh_token"], scope=req)
        form = parse_qs(r.request.body)
        data = token_json(r)
        o.update(
            before_read=d.identity.read,
            requested_openid_only=form.get("scope") == [req],
            sent_A=form.get("resource") == [A],
            as_result=status(r),
            token_issued=bool(data.get("access_token")),
        )
        require(
            o["before_read"] and o["requested_openid_only"] and o["sent_A"],
            "scope_fixture",
        )
        if o["token_issued"]:
            x = self.server.verify.identity(data["access_token"], A)
            o.update(
                signed=True,
                subject_same=x.subject == d.identity.subject,
                client_same=x.client == d.identity.client,
                target_A=True,
                read_retained=x.read,
                response_has_read=READ in data.get("scope", "").split(),
            )
            require(o["subject_same"] and o["client_same"], "scope_rebind")
            if x.read:
                self.fail(o, "V03_V06_accepted_subset_wider_than_request")
        e = self.open("scope_independent", "chat", "u2")
        o = self.note("scope_superset")
        r = self.refresh(
            e,
            e.tokens["refresh_token"],
            scope="openid research:read synthetic:unassigned",
        )
        o.update(as_result=status(r), issued=bool(token_json(r).get("access_token")))
        if o["issued"]:
            require(
                "synthetic:unassigned" not in token_json(r).get("scope", "").split(),
                "unverified_extra_scope",
            )
            self.server.verify.identity(token_json(r)["access_token"], A)

    def groups_check(self):
        web = self.open("web", "web")
        self.revoked_samples = []
        peer = self.open("lifecycle_codex", "codex", ctx=web.context)
        chat = self.open("lifecycle_chat", "chat", ctx=web.context)
        for name in ("chat", "codex"):
            first = chat if name == "chat" else peer
            other = peer if name == "chat" else chat
            twin = self.open(name + "_second", name)
            u2 = self.open(name + "_u2", name, "u2")
            old = [v.tokens["refresh_token"] for v in (first, twin)]
            self.revoked_samples.extend([first, twin])
            new = self.disconnect((first, twin), other, u2, web)
            self.reopen()
            event = self.note(
                "restart_" + name,
                old_reads=[self.read(c) for c in (first, twin)],
                reconnected_read=self.read(new),
            )
            require(
                event["old_reads"] == [403, 403] and event["reconnected_read"] == 200,
                "restart_deny",
            )
            for j, token in enumerate(old):
                self.retired(first, token, f"{name}_old_{j}_after_reconnect")
            if name == "chat":
                chat = new
            else:
                peer = new
        o = self.note("ordinary_logout")
        o["before"] = self.app_status(web)
        web.flow.session = None
        web.tokens.clear()
        o["after"] = self.app_status(web)
        self.renew("chat_after_logout", chat)
        self.renew("codex_after_logout", peer)
        o = self.note("block")
        self.accounts.block("u1")
        o["immediate"] = [self.read(c) for c in (chat, peer)]
        r = kc(self.s, "PUT", "users/" + chat.identity.subject, data={"enabled": False})
        o["disable"] = r.status_code
        require(r.status_code == 204, "admin_disable")
        for c in (chat, peer):
            self.retired(c, c.tokens["refresh_token"], "disabled_" + c.name)
        self.renew("unaffected_owner", u2)
        self.disabled_samples = [chat, peer]
        self.expiry(u2)
        self.note(
            "timing",
            at_s=peer.identity.expires - peer.identity.issued,
            shortened_test=False,
            boundary_observed=False,
        )

    def reopen(self):
        self.accounts = self.server.accounts = Accounts(
            self.lab.path / "pending.sqlite", lab.D0
        )

    def expiry(self, control):
        exp = control.identity.expires
        require(0 < exp - time.time() <= 300, "clock")
        o = self.note("at_window", skew_s=0, ttl_s=exp - control.identity.issued)
        time.sleep(max(0, exp - time.time() - 2))
        o.update(
            before_read=self.read(control),
            before_remaining_ms=round((exp - time.time()) * 1000),
        )
        time.sleep(max(0, exp + 0.1 - time.time()))
        o["after_offset_ms"] = round((time.time() - exp) * 1000)
        o["after_read"] = self.read(control)
        samples = self.revoked_samples + self.disabled_samples
        latest = max(c.identity.expires for c in samples)
        time.sleep(max(0, latest + 0.12 - time.time()))
        o["retired_at_end"] = [self.read(c) for c in self.revoked_samples]
        o["disabled_at_end"] = [self.read(c) for c in self.disabled_samples]
        o["min_past_exp_ms"] = round((time.time() - latest) * 1000)
        require(
            o["retired_at_end"] == [401] * 4 and o["disabled_at_end"] == [401] * 2,
            "expiry_after_revoke",
        )
        if o["after_read"] == 200:
            self.fail(o, "expired_read")
        require(
            o["before_remaining_ms"] > 0
            and o["before_read"] == 200
            and o["after_read"] == 401,
            "expiry_control",
        )
        self.renew("active_after_at_exp", control)

    def disconnect(self, twin, peer, other, web):
        first, second = twin
        name = first.name
        key = (first.user, first.identity.client)
        event = self.note(
            "disconnect_" + name,
            before=self.inspect_group(first),
            before_reads=[self.read(c) for c in twin],
        )
        require(
            event["before_reads"] == [200, 200]
            and event["before"] == dict(online=2, offline=0, consent=True)
            and first.context is not second.context
            and first.tokens["refresh_token"] != second.tokens["refresh_token"],
            "group_setup",
        )
        event["complete_inventory"] = True
        event["fresh_remaining_ms"] = round(
            1000 * (second.identity.expires - time.time())
        )
        t = time.monotonic()
        seq = self.accounts.request(*key)
        event["pending_reads"] = [self.read(c) for c in twin]
        event["pending_checked_ms"] = round(1000 * (time.monotonic() - t))
        event["unconfirmed_transition"] = self.accounts.finish(
            *key, seq, False, int(time.time())
        )
        self.reopen()
        event["pending_reopened"] = [self.read(c) for c in twin]
        require(
            not event["unconfirmed_transition"]
            and event["pending_reopened"] == [403, 403],
            "pending_state",
        )
        t0 = time.monotonic()
        r = kc(
            self.s,
            "DELETE",
            "users/" + first.identity.subject + "/consents/" + first.identity.client,
        )
        event["response"] = r.status_code
        event["request_to_response_ms"] = round(1000 * (time.monotonic() - t0))
        event["after"] = self.inspect_group(first)
        t1 = time.monotonic()
        event["request_to_readback_ms"] = round(1000 * (t1 - t0))
        require(
            r.status_code == 204
            and event["after"] == dict(offline=0, online=0, consent=False),
            "incomplete_group",
        )
        # Each still lives only in the lab. Observe both at the AS as well as
        # after a new consent, never inferring termination from admin counts.
        for j, x in enumerate(twin):
            self.retired(x, x.tokens.pop("refresh_token"), f"{name}_old_{j}_at_ack")
        t2 = time.monotonic()
        event.update(
            request_to_direct_confirmation_ms=round(1000 * (t2 - t0)),
            intent_to_direct_confirmation_ms=round(1000 * (t2 - t)),
        )
        event["confirmed"] = self.accounts.finish(*key, seq, True, int(time.time()))
        event["post_ack_reads"] = [self.read(c) for c in twin]
        event["post_check_ms"] = round(1000 * (time.monotonic() - t2))
        event["app_status"] = self.app_status(web)
        require(
            event["confirmed"]
            and event["post_ack_reads"] == [403, 403]
            and event["app_status"] == 200,
            "group_check",
        )
        self.renew("other_client_after_" + name, peer)
        self.renew("other_user_after_" + name, other)
        time.sleep(1.25)
        new = self.open("reconnect_" + name, name)
        event["stale_transition"] = self.accounts.finish(
            *key, seq, True, int(time.time())
        )
        event["new_read"] = self.read(new)
        event["original_at_still_denied"] = [self.read(c) for c in twin]
        self.renew("reconnected_renew_" + name, new)
        return new

    def evaluate(self):
        self.ids = readback(self.s, self.note("settings"))
        for client in self.rec["settings"]["clients"].values():
            require(
                client["pkce"] == "S256" and client["exact"] and client["resource_url"],
                "client_profile",
            )
        for name in ("chat", "codex"):
            self.lifecycle(name)
        self.duplicate_delivery()
        protected = self.open("web_protected", "web", user="u2")
        prior = protected.tokens["refresh_token"]
        self.renew("web_rotate", protected)
        self.retired(protected, prior, "web_previous")
        self.retired(protected, protected.tokens.pop("refresh_token"), "web_family")
        self.resource_controls()
        self.groups_check()
        self.note(
            "gate",
            decision="BLOCKED",
            reason="No equivalent seven-day or active >24h observation. Full A2 not admitted.",
        )
