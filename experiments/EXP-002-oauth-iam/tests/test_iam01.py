"""Offline regression tests for the lab client and run definitions (no AS traffic)."""

import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
from lab import AS, D0, IMAGES, Lab, NATIVE, PROFILE, WEB
from checks import Flow, b64, fields
from providers import configure
from run import cases, precheck
from scenarios import denied, scopes


class Offline(unittest.TestCase):
    def test_protocol(self):
        precheck()
        ids = [c["id"] for c in cases()]
        self.assertEqual(len(set(ids)), 30)
        self.assertEqual(sum(k.startswith("O") for k in ids), 23)
        self.assertEqual(
            {i["id"] for i in D0["objects"] if i["owner"] == "service:svc"},
            {"service1"},
        )
        self.assertEqual(len(D0["users"]), 4)
        self.assertTrue(all(c["status"] == "NOT RUN" for c in cases()))

    def test_callbacks(self):
        lab = SimpleNamespace(
            arm="A1",
            issuer=AS,
            scope="openid",
            clients={"web": "web"},
            redirect={"web": WEB},
            resource=False,
        )
        s = SimpleNamespace(
            lab=lab,
            md={
                "authorization_endpoint": AS + "/auth",
                "authorization_response_iss_parameter_supported": True,
            },
        )
        f = Flow(s, "web")
        self.assertNotIn(f.secret, f.url)
        self.assertEqual(
            fields(f.url)["code_challenge"],
            b64(hashlib.sha256(f.secret.encode()).digest()),
        )
        valid = dict(iss=AS, state=f.state, code="placeholder")
        cookie = "__Host-tx=" + f.binding
        self.assertTrue(f.accept(valid, cookie))
        self.assertFalse(f.accept(valid, ""))
        self.assertFalse(f.accept({**valid, "error": "denied"}, cookie))
        self.assertFalse(f.accept({**valid, "iss": AS + "/other"}, cookie))
        self.assertFalse(f.accept({**valid, "state": "bad"}, cookie))
        f.callback = valid
        self.assertFalse(f.accept(valid, cookie))
        self.assertNotIn("state", fields(NATIVE + "?state=a&state=b"))

    @patch("lab.preflight", return_value={})
    def test_all_stack_limits_and_publication(self, _):
        for arm in PROFILE["arms"]:
            with self.subTest(arm=arm):
                lab = Lab(arm)
                try:
                    configure(lab)
                    lab.gateway()
                    services = lab.stack["services"]
                    self.assertTrue(lab.stack["networks"]["lab"]["internal"])
                    self.assertTrue(
                        all(
                            s["networks"] == ["lab"]
                            for n, s in services.items()
                            if n != "gateway"
                        )
                    )
                    self.assertEqual(
                        [p for s in services.values() for p in s.get("ports", [])],
                        ["127.0.0.1:19443:19443"],
                    )
                    counted = [
                        s for n, s in services.items() if n != "up" or arm == "A9"
                    ]
                    self.assertLessEqual(sum(s["cpus"] for s in counted), 4)
                    self.assertLessEqual(
                        sum(int(s["mem_limit"][:-1]) for s in counted), 4096
                    )
                    self.assertEqual(services["app"]["image"], IMAGES[arm]["image"])
                    for service in services.values():
                        self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$")
                        self.assertEqual(service["restart"], "no")
                        self.assertEqual(service["labels"]["io.deszo.run"], lab.run_id)
                        self.assertFalse(service.get("privileged"))
                        self.assertFalse(
                            any(
                                v.get("type") == "bind" and not v["read_only"]
                                for v in service.get("volumes", [])
                            )
                        )
                        for value in [*lab.secrets.values(), *lab.users.values()]:
                            self.assertNotIn(value, json.dumps(service))
                    self.assertEqual(urlsplit(lab.discovery).hostname, "as.iam.test")
                finally:
                    lab.stop()

    def test_negative_controls(self):
        for code, body, expected in [
            (400, {}, True),
            (401, {}, True),
            (500, {}, False),
            (400, {"access_token": "synthetic"}, False),
            (200, {}, False),
        ]:
            self.assertEqual(
                denied(SimpleNamespace(status_code=code, json=lambda: body)), expected
            )
        self.assertEqual(
            scopes({"scope": "openid research:read"}),
            scopes({"scope": ["research:read", "openid"]}),
        )


if __name__ == "__main__":
    unittest.main()
