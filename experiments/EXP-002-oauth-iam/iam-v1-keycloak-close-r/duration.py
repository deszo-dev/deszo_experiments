"""R3. Observe online renewal of original D0 credentials, with one supported AS restart."""

import base64
import json
import time

from checks import require
from provider_v1 import DISCOVERY
from transport import A


def payload(raw):
    # These decoded fields never establish identity or privileges. The original RT
    # must subsequently be accepted by the issuing server. No HMAC key is exported.
    h, p, _ = raw.split(".")

    def decode(chunk):
        return json.loads(base64.urlsafe_b64decode(chunk + "=" * (-len(chunk) % 4)))

    return decode(h), decode(p)


def current(d, client):
    raw = client.tokens["refresh_token"]
    header, claims = payload(raw)
    at = client.identity
    _, access = payload(client.tokens["access_token"])
    sid = claims.get("sid") or claims.get("session_state")
    remaining = client.tokens.get("refresh_expires_in")
    aud = claims.get("aud_x")
    out = dict(
        rt_lifetime_s=claims["exp"] - claims["iat"],
        at_lifetime_s=at.expires - at.issued,
        rt_minus_at_iat_s=claims["iat"] - at.issued,
        response_remaining_s=remaining,
        ttl_minus_reported_s=claims["exp"] - claims["iat"] - remaining,
        internal_hs512=header.get("alg") == "HS512",
        online=claims.get("typ") == "Refresh",
        subject_same=claims.get("sub") == at.subject,
        issuer_match=claims.get("iss") == d.lab.issuer,
        intended_client=claims.get("azp") == at.client,
        resource_bound=claims.get("resource") == A,
        resource_in_original_aud=aud == A
        if isinstance(aud, str)
        else isinstance(aud, list) and A in aud,
        session_link=bool(sid)
        and sid == (access.get("sid") or access.get("session_state")),
        read_control=d.read(client),
        verified_at=True,
        verified_by_as=False,
    )
    return out, claims["iat"], sid


def rotation(d, c, o, tag):
    old = c.tokens["refresh_token"]
    obs, iat, sid = current(d, c)
    o.update(obs)
    d.renew(tag, c)
    _, after = payload(c.tokens["refresh_token"])
    o.update(
        verified_by_as=True,
        as_status=d.rec[tag]["http"],
        same_session=bool(sid)
        and sid == (after.get("sid") or after.get("session_state")),
        preserved_read=d.rec[tag]["own_read"],
        iat_step_s=after["iat"] - iat,
        next_exp_step_s=after["exp"] - (iat + o["rt_lifetime_s"]),
        changed=old != c.tokens["refresh_token"],
    )
    if o["rt_lifetime_s"] > 604800 or not o["changed"]:
        raise d.stop("unexpected_online_rt")


def measure(d):
    web = d.open("duration_web", "web", "u1")
    cons = {
        n: d.open("duration_" + n, n, "u1", ctx=web.context) for n in ("chat", "codex")
    }
    sids = [
        payload(c.tokens["refresh_token"])[1].get("sid") for c in (web, *cons.values())
    ]
    d.note(
        "session_group",
        shared=all(sids) and len(set(sids)) == 1,
        web_reported_s=web.tokens.get("refresh_expires_in"),
        app_status=d.app_status(web),
        online_only=True,
    )
    time.sleep(2.2)
    records = {}
    for n, c in cons.items():
        records[n] = d.note("rt_" + n, initial={}, rotated={})
        rotation(d, c, records[n]["initial"], "first_rotation_" + n)
    start = time.monotonic()
    event = d.note("restart", same_db=True, action="restart owned app only")
    old = d.lab.containers["app"]["id"]
    require(
        d.lab.run_id.startswith("iamv1cr-main-")
        and old in d.lab.list_owned("container"),
        "app_owner",
    )
    require(time.monotonic() - d.log.t0 < 815, "restart_budget")
    d.lab.compose("restart", "--timeout", "28", "app", timeout=65)
    md = d.lab.ready(d.lab.issuer + DISCOVERY, 225)
    event.update(
        issuer_same=md["issuer"] == d.lab.issuer,
        app_owned=old in d.lab.list_owned("container"),
        elapsed_s=round(time.monotonic() - start, 3),
    )
    for n, c in cons.items():
        rotation(d, c, records[n]["rotated"], "post_restart_" + n)
    d.note(
        "duration_done",
        as_accepted_originals=4,
        week_observed=False,
        day_observed=False,
        new_interactive_logins=0,
        host_clock_changed=False,
    )
