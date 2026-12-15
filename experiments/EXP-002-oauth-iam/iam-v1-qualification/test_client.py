"""Offline checks of client and gateway functions using literal LOCAL MODEL data only."""

import unittest
from types import SimpleNamespace
import provider_v1 as pv
from transport import Cache
from jwt import InvalidTokenError


class ClientContract(unittest.TestCase):
    def setUp(self):
        fake = SimpleNamespace(
            lab=SimpleNamespace(
                clients={"web": "web"},
                scope="openid",
                resource=False,
                redirect={"web": pv.lab.WEB},
                issuer="fixture",
                arm="A1",
            ),
            md={
                "authorization_endpoint": "https://as.iam.test:19443/",
                "authorization_response_iss_parameter_supported": True,
            },
        )
        self.f = pv.Flow(fake, "web")
        self.values = {
            "state": self.f.state,
            "iss": "fixture",
            "code": "local-placeholder",
        }
        self.bound = "__Host-tx=" + self.f.binding

    def test_state_and_session(self):
        self.assertTrue(self.f.accept(self.values, self.bound))
        self.assertFalse(self.f.accept(self.values, ""))
        self.assertFalse(self.f.accept(self.values, "__Host-tx=not-bound"))
        self.assertFalse(self.f.accept(dict(self.values, state="other"), self.bound))
        self.assertFalse(
            self.f.accept({"iss": "fixture", "code": "local-placeholder"}, self.bound)
        )

    def test_issuer_and_ambiguity(self):
        self.assertFalse(self.f.accept(dict(self.values, iss="other"), self.bound))
        self.assertFalse(self.f.accept(dict(self.values, error="denied"), self.bound))
        self.assertFalse(
            self.f.accept(
                {"state": self.f.state, "code": "local-placeholder"}, self.bound
            )
        )

    def test_cache_unknown_rotation_outage(self):
        start = [0]
        keys = [{"kid": "first", "alg": "RS256", "use": "sig"}]

        def fetch():
            if not keys:
                raise TimeoutError()
            return [dict(k) for k in keys]

        c = Cache(fetch, ttl=30, clock=lambda: start[0])
        self.assertEqual(c.select("first", "RS256")["kid"], "first")
        with self.assertRaises(InvalidTokenError):
            c.select("first", "ES256")
        keys[0]["kid"] = "next"
        with self.assertRaises(InvalidTokenError):
            c.select("next", "RS256")
        start[0] = 30
        self.assertEqual(c.select("next", "RS256")["kid"], "next")
        with self.assertRaises(InvalidTokenError):
            c.select("first", "RS256")
        keys.clear()
        start[0] = 60
        with self.assertRaises(TimeoutError):
            c.select("next", "RS256")


if __name__ == "__main__":
    unittest.main(verbosity=2)
