"""Short wall-clock diagnostics. Never use these timestamps as target-setting evidence."""

import json
import time
from pathlib import Path

import jwt
from checks import require, status, token_json
from provider_v1 import CFG, readback, lab
from controls_v1 import Controls
from transport import A

PLAN = json.loads(Path(__file__).with_name("timing.json").read_bytes())
TIMES = PLAN["diagnostic"]


def configure(stack):
    path = stack.path / "lab-realm.json"
    d = json.loads(path.read_bytes())
    delta = dict(
        accessTokenLifespan=TIMES["at"],
        ssoSessionIdleTimeout=TIMES["idle"],
        clientSessionIdleTimeout=TIMES["idle"],
        ssoSessionMaxLifespan=TIMES["maximum"],
        clientSessionMaxLifespan=TIMES["maximum"],
    )
    d.update(delta)
    CFG["realm"].update(delta)
    for name in PLAN["clients"] + PLAN["subject_to_realm_limit"]:
        desc = CFG["clients"][name]
        desc.update(idle_s=TIMES["idle"], max_s=TIMES["maximum"])
        app = next(c for c in d["clients"] if c["clientId"] == desc["id"])
        app["attributes"].update(
            {
                "access.token.lifespan": str(TIMES["at"]),
                "client.session.idle.timeout": str(TIMES["idle"]),
                "client.session.max.lifespan": str(TIMES["maximum"]),
            }
        )
    lab.write(path, d)
    return {"realm_delta": delta, "agent_delta": TIMES, "auxiliary_client_delta": TIMES}


class Driver(Controls):
    def __init__(self, s, log, stop):
        super().__init__(s, log.cases)
        self.log = log
        self.streams = {}
        self.slots = []

    def note(self, phase, **kw):
        return self.log.event(phase, **kw)

    def claims(self, c, raw):
        d = jwt.decode(
            raw,
            self.server.verify.signing_key(raw),
            algorithms=["RS256"],
            audience=A,
            issuer=self.lab.issuer,
        )
        require(
            d["sub"] == c.identity.subject
            and d["azp"] == c.identity.client
            and d["typ"] == "Bearer",
            "owner",
        )
        return d

    def start_group(self, key, t):
        link = self.streams[t["share"]]["client"].context if "share" in t else None
        c = self.open("start_" + key, t["client"], t["user"], ctx=link)
        d = self.claims(c, c.tokens["access_token"])
        sid = d.get("sid") or c.tokens.get("session_state")
        self.streams[key] = dict(client=c, first=d["iat"], last=d["iat"], sid=sid)
        self.rec["start_" + key].update(
            sid_observed=bool(sid), issue_lag_s=round(time.time() - d["iat"], 3)
        )
        for offset, expected in t["schedule"]:
            self.slots.append((d["iat"] + offset, key, offset, expected))

    def point(self, slot, key, offset, expected):
        entry = self.streams[key]
        c = entry["client"]
        time.sleep(max(0, slot - time.time()))
        start = time.time()
        o = self.note(
            f"{key}_{offset}",
            expected_success=expected,
            offset_from_iat_s=round(start - entry["first"], 3),
            idle_before_s=round(start - entry["last"], 3),
            absolute_left_s=round(entry["first"] + TIMES["maximum"] - start, 3),
            schedule_lag_s=round(start - slot, 3),
        )
        if "refresh_token" not in c.tokens:
            o.update(outcome="NOT RUN", reason="previous chain no longer renewable")
            return
        old = c.tokens.pop("refresh_token")
        r = self.s.token(
            c.name, grant_type="refresh_token", refresh_token=old, resource=A
        )
        d = token_json(r)
        o.update(
            as_result=status(r),
            response_ms=round((time.time() - start) * 1000),
            issued=bool(d.get("access_token")),
            replacement=bool(d.get("refresh_token")),
        )
        if o["issued"]:
            raw = d["access_token"]
            person = self.server.verify.identity(raw, A)
            claims = self.claims(c, raw)
            require(
                person.subject == c.identity.subject
                and person.client == c.identity.client
                and person.read,
                "continuity",
            )
            o.update(
                replaced=old != d.get("refresh_token"),
                at_s=person.expires - person.issued,
                iat_delta_s=person.issued - entry["last"],
                remaining_reported_s=d.get("refresh_expires_in"),
                same_sso=bool(entry["sid"])
                and entry["sid"] == (claims.get("sid") or d.get("session_state")),
            )
            c.tokens = d
            c.identity = person
            entry["last"] = person.issued
            o["own_read"] = self.read(c)
            matched = (
                expected
                and o["replaced"]
                and o["replacement"]
                and o["own_read"] == 200
                and o["same_sso"]
            )
        else:
            matched = (
                not expected
                and not o["replacement"]
                and status(r) == "400/invalid_grant"
            )
        o.update(
            outcome="AS EXPECTED"
            if matched and abs(o["schedule_lag_s"]) < 4
            else "REVIEW"
        )

    def evaluate(self):
        self.ids = readback(self.s, self.note("settings"))
        for k in PLAN["clients"] + PLAN["subject_to_realm_limit"]:
            require(
                int(self.rec["settings"]["clients"][k]["ttl"]) == TIMES["at"],
                "lifetime",
            )
        origin = time.time() - time.monotonic()
        for k, t in PLAN["groups"].items():
            self.start_group(k, t)
        sids = {k: v["sid"] for k, v in self.streams.items()}
        self.note(
            "isolation",
            distinct_sso=len(set(sids.values())),
            all_present=all(sids.values()),
            coupled=sids["coupled_idle"] == sids["coupled_active"],
            same_account=self.streams["coupled_idle"]["client"].identity.subject
            == self.streams["coupled_active"]["client"].identity.subject,
        )
        for p in sorted(self.slots):
            self.point(*p)
        self.note(
            "summary",
            wall_vs_monotonic_ms=round(
                1000 * ((time.time() - time.monotonic()) - origin)
            ),
            samples=len(self.slots),
            matched=sum(
                isinstance(o, dict) and o.get("outcome") == "AS EXPECTED"
                for o in self.rec.values()
            ),
            target_idle_observed=False,
            target_24h_observed=False,
        )
