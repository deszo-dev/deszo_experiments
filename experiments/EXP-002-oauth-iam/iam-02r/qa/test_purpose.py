"""Offline policy regressions. Plain mappings only, no signing or network access."""

# ruff: noqa: E402
import sys
import unittest
from pathlib import Path
import jwt

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from study import plan
from purpose import PurposeValidator, token_kind, client_bound, audience
from transport import Validator, A, B, READ


def fixture(arm):
    raw = Validator("local", None)
    v = PurposeValidator(raw, arm, {"expected"})
    c = dict(iss="local", sub="fixture", scope=READ, azp="expected", aud=A)
    if arm == "A5":
        return v, {"typ": "at+jwt"}, c
    return v, {"typ": "JWT"}, dict(c, typ="Bearer")


class CheckTypes(unittest.TestCase):
    def test_same_claims_only_header_changes(self):
        v, h, c = fixture("A5")
        self.assertIs(v.authenticated(h, c, A), c)
        for typ in ("JWT", "id+jwt", "", None, False):
            with self.assertRaises(jwt.InvalidTokenError):
                v.authenticated({"typ": typ}, c, A)

    def test_same_issuer_client_resource_scope_and_subject(self):
        for arm in ("A6", "A1"):
            v, h, c = fixture(arm)
            self.assertIs(v.authenticated(h, c, A), c)
            for typ in ("ID", "Id", "Refresh", "Unknown", None):
                with self.assertRaises(jwt.InvalidTokenError):
                    v.authenticated(h, dict(c, typ=typ), A)
            del c["typ"]
            with self.assertRaises(jwt.InvalidTokenError):
                v.authenticated(h, c, A)

    def test_conflicts(self):
        for arm in ("A5", "A1", "A6"):
            v, h, c = fixture(arm)
            for change in (
                dict(c_hash="fixture"),
                dict(at_hash="fixture"),
                dict(token_use="id"),
                dict(typ="ID"),
                dict(azp="other"),
                dict(client_id="other"),
                dict(iss="other"),
                dict(scope="other"),
            ):
                with self.assertRaises(jwt.InvalidTokenError):
                    v.authenticated(h, {**c, **change}, A)
            with self.assertRaises(jwt.InvalidTokenError):
                v.authenticated({}, c, A)
            self.assertEqual(token_kind(h, c, "unknown"), "reject")

    def test_binding(self):
        self.assertFalse(client_bound({}, {"expected"}))
        self.assertFalse(client_bound({"azp": None}, {"expected"}))
        self.assertTrue(client_bound({"client_id": "expected"}, {"expected"}))
        self.assertFalse(
            client_bound(
                {"azp": "other", "client_id": "expected"}, {"expected", "other"}
            )
        )

    def test_only_rauthy_allows_additional_client(self):
        for arm in ("A5", "A1", "A6"):
            v, h, c = fixture(arm)
            for aud in (
                [],
                None,
                B,
                [A, A],
                [A, B],
                [A, "unknown"],
                [A, "expected", "expected"],
                ["expected"],
                [A, {}],
            ):
                with self.assertRaises(jwt.InvalidTokenError):
                    v.authenticated(h, dict(c, aud=aud), A)
            both = dict(c, aud=["expected", A])
            if arm == "A6":
                self.assertIs(v.authenticated(h, both, A), both)
            else:
                with self.assertRaises(jwt.InvalidTokenError):
                    v.authenticated(h, both, A)
        self.assertFalse(audience(both, "expected", A)["only_target"])
        self.assertTrue(audience(both, "expected", A)["exact_target_and_client"])

    def test_separate_populations(self):
        for arm, size in [("A5", 15), ("A6", 10), ("A1x", 39)]:
            cases = plan(arm)
            self.assertEqual(len(cases), size)
            self.assertEqual(
                sum(v == "P0" for v in cases.values()), 23 if arm == "A1x" else 0
            )
            self.assertEqual(
                sum(v == "P1" for v in cases.values()), 7 if arm == "A1x" else 0
            )
            self.assertIn("M05b", cases)
            self.assertIn("FAMILY", cases)


if __name__ == "__main__":
    unittest.main()
