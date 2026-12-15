"""Application-level policy for the synthetic MCP gateway. No token issuance."""

from time import monotonic
import jwt
from purpose import PurposeValidator
from transport import B, READ, EXEC, Handler, scope_set


class Policy:
    def __init__(self, profiles, clock=monotonic):
        self.profiles = profiles
        self.clock = clock
        self.grants = {}

    def bind(self, claims, cid):
        key = (claims["iss"], claims["sub"], cid)
        self.grants.setdefault(key, self.clock() + self.profiles[cid]["seconds"])

    def allow(self, c, uri):
        cid = c.get("client_id")
        key = (c["iss"], c["sub"], cid)
        record = self.profiles.get(cid)
        if not record or self.clock() >= self.grants.get(key, 0):
            return False
        if uri == B and {s for s in scope_set(c) if s.startswith("research:")} != {
            READ
        }:
            return False
        return uri in record["targets"] and all(
            s in record["rights"] for s in scope_set(c) if s.startswith("research:")
        )

    def withdraw(self, claims, cid=None):
        subject = (claims["iss"], claims["sub"])
        for key in list(self.grants):
            if key[:2] == subject and (cid is None or cid == key[2]):
                del self.grants[key]


class Scoped(PurposeValidator):
    def __init__(self, base, policy):
        super().__init__(base, "A5", set(policy.profiles))
        self.policy = policy

    def check(self, raw, uri):
        c = super().check(raw, uri)
        if not self.policy.allow(c, uri):
            raise jwt.InvalidTokenError("delegation")
        return c


class SecurityHandler(Handler):
    """MCP 2026-07-28 complete responses. Publish only tools allowed for this registration."""

    def reply(self, code, body=None, auth=None):
        if isinstance(body, dict) and "result" in body:
            result = body["result"]
            result["resultType"] = "complete"
            if "tools" in result or "supportedVersions" in result:
                result.update(ttlMs=0, cacheScope="private")
            if "tools" in result:
                raw = self.headers.get("Authorization", "")[7:]
                uri = self.origin()
                try:
                    v = self.server.validator[uri]
                    c = v.check(raw, uri)
                    execute = EXEC in v.policy.profiles[c["client_id"]]["rights"]
                except Exception:
                    execute = False
                if not execute:
                    result["tools"] = [
                        tool
                        for tool in result["tools"]
                        if tool["name"] == "research_list"
                    ]
        return super().reply(code, body, auth)
