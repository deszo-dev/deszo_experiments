"""Two new ephemeral signing providers in lab only. Observe public JWKS only."""

import hashlib
import re
import time
import jwt

import assurance
import operators
import short
from checks import require
from provider_v1 import CFG, readback
from transport import A


def configure(stack):
    plan = operators.setup(stack, True)
    cmd = stack.stack["services"]["app"]["command"]
    base = [a for a in cmd if "openid-configuration-override=" not in a]
    require(len(cmd) - len(base) == 2, "override_count")
    cmd[:] = base
    plan["discovery"] = "stock, no metadata overrides"
    return plan


def label(kid):
    return hashlib.sha256(kid.encode("ascii")).hexdigest()[:16]


class Driver(short.Driver):
    def publish(self, number):
        name = "d0-close-r-rsa-" + str(number)
        response = self.ops.api(
            "realm",
            "POST",
            "components",
            dict(
                name=name,
                providerId="rsa-generated",
                providerType="org.keycloak.keys.KeyProvider",
                parentId=self.realm,
                config=dict(
                    priority=[str(300 + 100 * number)],
                    enabled=["true"],
                    active=["true"],
                    algorithm=["RS256"],
                    keySize=["2048"],
                ),
            ),
        )
        require(
            response.status_code == 201, "create_signer_" + str(response.status_code)
        )
        own = response.headers["Location"].rstrip("/").split("/")[-1]
        require(
            re.fullmatch(r"[a-f0-9-]{36}", own) and own not in self.created,
            "component_id",
        )
        self.created.add(own)
        return own

    def remove(self, own):
        require(own in self.created, "owned_only")
        self.ops.cache.clear()
        response = self.ops.api("realm", "DELETE", "components/" + own)
        require(response.status_code == 204, "delete_signer")
        self.created.remove(own)

    def public(self):
        r = self.lab.call("GET", self.s.md["jwks_uri"])
        r.raise_for_status()
        self.s.keys = r.json()["keys"]
        return {
            k["kid"]
            for k in self.s.keys
            if k.get("use") == "sig" and k.get("alg") == "RS256"
        }

    def request(self, phase, key, allowed):
        raw, exp = self.pairs[key]
        before = self.server.reads
        calls = self.fetches
        left = int((exp - time.time()) * 1000)
        until = round((self.cache.until - time.monotonic()) * 1000)
        require(left > 5000, "no_at_margin")
        response = self.http.tool(A, raw, "a1")
        reads = self.server.reads - before
        ok = response.status_code == 200
        no_data = b'"result"' not in response.content and b"a1" not in response.content
        content = ok and response.json()["result"]["content"] == [
            {"type": "text", "text": "a1"}
        ]
        self.note(
            phase,
            kid=key,
            http=response.status_code,
            read_delta=reads,
            own_result=content,
            no_data=no_data,
            remaining_ms=left,
            cache_left_ms=until,
            model_outage=self.down,
            fetch_attempts=self.fetches - calls,
        )
        if not allowed and (ok or reads or not no_data):
            raise self.stop("key_denial_leak")
        require(
            (content and reads == 1) if allowed else response.status_code == 401,
            "decision",
        )

    def expire(self):
        delay = self.cache.until - time.monotonic()
        require(0 < delay <= 31, "cache_period")
        time.sleep(delay + 0.25)

    def test(self):
        baseline = self.public()
        first = self.publish(1)
        stage1 = self.public()
        old = self.open("first_login", "chat")
        r1 = old.tokens["access_token"]
        k1 = jwt.get_unverified_header(r1)["kid"]
        self.pairs = {"old": (r1, old.identity.expires)}
        self.note(
            "first_key",
            kid_hash=label(k1),
            published=k1 in stage1 - baseline,
            baseline_kept=baseline <= stage1,
            ttl_s=self.cache.ttl,
        )
        require(stage1 - baseline == {k1} and self.cache.ttl == 30, "key_one")
        self.request("initial", "old", True)
        second = self.publish(2)
        stage2 = self.public()
        o = self.note("overlap")
        detail, (_, data, idc) = self.s.authorize("chat", "u1", self.context())
        r2 = data["access_token"]
        k2 = jwt.get_unverified_header(r2)["kid"]
        # Separate verifier with a new JWKS fetch. The Gateway cache stays warm.
        p = assurance.Strict(self.s, CFG).identity(r2, A)
        self.pairs["new"] = (r2, p.expires)
        o.update(detail)
        o.update(
            kid_hash=label(k2),
            changed=k2 != k1,
            both={k1, k2} <= stage2,
            binding=p.subject == idc["sub"] == old.identity.subject
            and p.read
            and p.client == old.identity.client,
            at_s=p.expires - p.issued,
        )
        require(stage2 - stage1 == {k2} and o["binding"] and o["both"], "key_two")
        self.request("unseen_warm", "new", False)
        self.request("old_warm", "old", True)
        self.expire()
        self.request("refetched", "new", True)
        self.request("old_overlap", "old", True)
        self.remove(first)
        stage3 = self.public()
        self.note(
            "retired",
            old_removed=k1 not in stage3,
            new_kept=k2 in stage3,
            baseline_kept=baseline <= stage3,
        )
        require(stage3 == stage2 - {k1}, "retired")
        self.request("retired_warm", "old", True)
        self.expire()
        self.request("retired_reload", "old", False)
        self.request("successor", "new", True)
        self.down = True
        self.request("unavailable_warm", "new", True)
        self.expire()
        self.request("unavailable_cold", "new", False)
        self.down = False
        self.request("available_again", "new", True)
        self.remove(second)
        self.note(
            "keys_end",
            inventory_restored=self.public() == baseline,
            created_left=len(self.created),
        )

    def evaluate(self):
        self.ids = readback(self.s, self.note("settings"))
        self.ops = operators.Operators(self)
        self.check("server_info", self.ops.runtime)
        self.server.verify = assurance.Strict(self.s, CFG)
        self.server.RequestHandlerClass = assurance.ReadScopeHandler
        self.realm = self.ops.get("", "realm")["id"]
        self.cache = self.server.verify.keys
        self.created = set()
        self.down = False
        self.fetches = 0
        fetch = self.cache.fetch

        def observer():
            self.fetches += 1
            if self.down:
                raise OSError("fixture_unavailable")
            return fetch()

        self.cache.fetch = observer
        try:
            self.test()
        finally:
            self.down = False
            for own in list(self.created):
                self.remove(own)
