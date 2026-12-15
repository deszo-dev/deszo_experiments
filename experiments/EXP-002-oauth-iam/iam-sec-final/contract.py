"""Verified issuer to application mapping for one disposable A5 tenant."""

import json
import time
from urllib.parse import quote

from checks import require
from delegation import Delegations, Identity, RULES, Status
from gateway_s import SecurityHandler
from lifetime import window
from witness import confirm_restart
from grants_s import add_reader, advance, authorize
from probes import answer
from purpose import PurposeValidator
from transport import A, ACTORS, READ, scope_set


def install(t):
    t.ids = {}
    meta = add_reader(t, "chat")
    require(all(meta.values()) and meta["rt_days"] == 1, "registration")
    # Only resource A and the synthetic third-party reader receive this private claim.
    path = "configs/jwt-customizer/access-token"
    script = """
    const getCustomJwtClaims = async ({ token }) => {
      const target = Array.isArray(token.aud) ? token.aud : [token.aud];
      if (token.clientId !== CLIENT || target.length !== 1 || target[0] !== RESOURCE) return {};
      if (typeof token.grantId !== "string" || !token.grantId) throw new Error("missing grant");
      return { deszo_grant: token.grantId };
    };
    """.replace("CLIENT", json.dumps(t.ids["chat"])).replace("RESOURCE", json.dumps(A))
    body = dict(script=script, blockIssuanceOnError=True)
    result = t.s.manage("PUT", path, body)
    require(result.status_code in (200, 201), "customizer_setup")
    current = t.s.manage("GET", path)
    require(
        current.status_code == 200
        and all(current.json().get(k) == v for k, v in body.items()),
        "customizer_readback",
    )
    return result.status_code


class Directory:
    """No user-controlled destinations. Each query uses the authorized lab Management API."""

    def __init__(self, t):
        self.manage = t.s.manage
        self.subject = t.lab.created["u1"]["id"]
        self.client = t.ids["chat"]
        self.user = "users/" + quote(self.subject, safe="")
        self.path = self.user + "/grants"
        self.pulls = 0
        self.observed = None

    def __call__(self, i):
        self.observed = None
        if i.subject != self.subject or i.client != self.client:
            raise ValueError("binding")
        u = self.manage("GET", self.user)
        if u.status_code != 200 or u.json()["id"] != i.subject:
            raise ValueError("user_read")
        blocked = u.json()["isSuspended"]
        if type(blocked) is not bool:
            raise ValueError("suspension_status")
        g = self.manage("GET", self.path)
        if g.status_code != 200:
            raise ValueError("grant_list")
        items = g.json()["grants"]
        if type(items) is not list:
            raise ValueError("grant_response")
        matching = [v for v in items if v["id"] == i.grant]
        if not matching:
            snapshot = Status(i.instance, blocked, False)
        else:
            (item,) = matching
            p = item["payload"]
            if (
                p["jti"] != i.grant
                or p["kind"] != "Grant"
                or p["clientId"] != i.client
                or item["application"]["id"] != i.client
                or p["accountId"] != i.subject
            ):
                raise ValueError("provider_binding")
            snapshot = Status(i.instance, blocked, True, p["iat"], p["exp"])
        self.observed = snapshot
        self.pulls += 1
        return snapshot


class Reader(PurposeValidator):
    def __init__(self, base, ledger, directory):
        super().__init__(base, "A5", {directory.client})
        self.ledger = ledger
        self.directory = directory

    def project(self, raw):
        claims = super().check(raw, A)
        if (
            claims["sub"] != self.directory.subject
            or claims["client_id"] != self.directory.client
            or claims["exp"] - claims["iat"] != RULES["at_s"]
            or {s for s in scope_set(claims) if s.startswith("research:")} != {READ}
        ):
            raise ValueError("profile")
        item = Identity(
            claims["iss"],
            claims["sub"],
            claims["client_id"],
            claims["deszo_grant"],
            ACTORS["u1"]["tenant"],
            A,
            claims["exp"],
        )
        _ = item.instance
        return item, claims

    def check(self, raw, uri):
        if uri != A:
            raise ValueError("target")
        identity, claims = self.project(raw)
        if not self.ledger.read(identity):
            raise ValueError("delegation")
        return claims


class Login:
    """The historical browser helper binds a subject. No application grant is created here."""

    def __init__(self, directory):
        self.directory = directory
        self.profiles = {directory.client: dict(rights=[READ])}

    def bind(self, identity, cid):
        require(
            identity["sub"] == self.directory.subject and cid == self.directory.client,
            "actor",
        )


def exercise(t, db):
    config = install(t)
    d = Directory(t)
    t.policy = Login(d)
    original = t.srv.validator[A]
    t.srv.RequestHandlerClass = SecurityHandler

    def open_reader():
        ledger = Delegations(db, d, {d.client: "chat"})
        reader = Reader(original, ledger, d)
        reader.policy = t.policy
        t.srv.validator = {A: reader}
        return reader

    gateway = open_reader()

    def login():
        g = authorize(t, "chat", "u1")
        require(g["consent"], "consent")
        item, _ = gateway.project(g["at"])
        require(not gateway.ledger.read(item), "enrollment_not_explicit")
        # D0 harness models an explicit local approval after the browser consent.
        require(gateway.ledger.approve(item), "instance_approval")
        response = t.client.tool(A, g["at"])
        require(answer(response, "a1"), "own_read")
        return g, item

    first, issued = login()
    initial = d.observed
    time.sleep(5)
    middle, partial = advance(t, "chat", "u1", first, A)
    require(middle is not None and partial["rs"] == 200, "normal_first")
    midway, _ = gateway.project(middle["at"])
    time.sleep(5)
    successor, step = advance(t, "chat", "u1", middle, A)
    require(successor is not None and step["rs"] == 200, "normal_refresh")
    current, _ = gateway.project(successor["at"])
    unchanged = (
        current.instance == midway.instance == issued.instance
        and d.observed.issued == initial.issued
    )
    t.record(
        "grant_claim",
        unchanged,
        config_http=config,
        readback=True,
        signed=True,
        api_match=True,
        explicit_local_approval=True,
        read=200,
        rotations=2,
        rotated=step["rotated"] and partial["rotated"],
        same_instance=unchanged,
        grant_lifetime_s=initial.expires - initial.issued,
        refresh_rs=step["rs"],
    )
    require(unchanged, "instance_continuity")

    summary = window(t)
    valid = (
        summary["rt_rows"] == 3
        and summary["active_rows"] == summary["grant_count"] == 1
        and summary["dated_rows"] == 3
        and summary["session_s"] is not None
    )
    t.record(
        "lifetime",
        True if valid else "BLOCKED",
        observed_only=True,
        **summary,
        **({} if valid else {"reason": "missing_dates"}),
    )

    other, sibling = login()
    sibling_status = d.observed
    distinct = sibling.instance != issued.instance
    both = gateway.ledger.read(current) and gateway.ledger.read(sibling)
    t.record(
        "independence",
        distinct and both,
        same_user_client=True,
        different_instances=distinct,
        both_current=both,
    )
    require(distinct and both, "separate_grants")

    # Delete only the grant just confirmed via Management API in the fresh tenant.
    require(gateway.ledger.read(current), "before_removal")
    start = time.monotonic()
    response = t.s.manage("DELETE", d.path + "/" + quote(current.grant, safe=""))
    ack = time.monotonic()
    require(response.status_code in (200, 204), "grant_delete")
    prior = d.pulls
    deny = not gateway.ledger.read(current)
    end = time.monotonic()
    pulled = (
        d.pulls == prior + 1
        and d.observed is not None
        and not d.observed.present
        and not d.observed.suspended
    )
    alive = answer(t.client.tool(A, other["at"]), "a1")
    fresh = current.token_until > time.time()
    ok = (
        deny
        and pulled
        and alive
        and fresh
        and (end - ack) < RULES["read_residual_max_s"]
    )
    t.record(
        "reconcile",
        ok,
        delete=response.status_code,
        missing_in_directory=pulled,
        old_denied=deny,
        still_unexpired=fresh,
        sibling_read=alive,
        change_ms=round((ack - start) * 1000),
        first_check_ms=round((end - ack) * 1000),
        source="management_pull",
        old_bearer_sent=False,
    )
    require(ok, "revoke_observation")
    del first, middle, successor

    new, latest = login()
    worker = confirm_restart(
        db, issued, current, sibling, latest, initial, sibling_status, d.observed
    )
    restart = worker == dict(
        decisions=[False, False, True, True], only_live_lookups=True
    )
    gateway = open_reader()
    before = d.pulls
    refused = not gateway.ledger.read(issued) and not gateway.ledger.read(current)
    stored = before == d.pulls
    live = all(answer(t.client.tool(A, g["at"]), "a1") for g in (new, other))
    new_id = latest.instance not in {issued.instance, sibling.instance}
    within = min(issued.token_until, current.token_until) > time.time()
    ok = all((refused, stored, live, new_id, within, restart))
    t.record(
        "reauthorize",
        ok,
        distinct_new=new_id,
        other_process=worker,
        initial_and_successor_denied=refused,
        deny_without_query=stored,
        sibling_and_new_read=live,
        store_reopened=True,
        clocks_before_expiry=within,
        old_bearer_sent=False,
    )
    require(ok, "reopen")

    r = t.s.manage("PATCH", d.user + "/is-suspended", {"isSuspended": True})
    ack = time.monotonic()
    require(r.status_code == 200, "suspend")
    blocked = not gateway.ledger.read(latest)
    stop = time.monotonic()
    observed = d.observed is not None and d.observed.suspended is True
    before = d.pulls
    independent = not open_reader().ledger.read(sibling) and before == d.pulls
    within = min(latest.token_until, sibling.token_until) > time.time()
    t.record(
        "suspension",
        blocked
        and observed
        and independent
        and within
        and (stop - ack) < RULES["read_residual_max_s"],
        status=r.status_code,
        confirmed=observed,
        initiator_denied=blocked,
        sibling_denied_locally=independent,
        still_unexpired=within,
        first_check_ms=round((stop - ack) * 1000),
        old_bearer_sent=False,
    )
