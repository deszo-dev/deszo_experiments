"""Offline regressions. These tests never contact provider endpoints."""

# ruff: noqa: E402
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experiment import plan
from probes import metadata_ok, Trial
from scenarios import Cases
from controls import (
    valid_exchange,
    review_response,
    metadata_mock,
    single_flight,
    lost_reply,
    bound,
)
from transport import ACTORS, A, B, CB, READ, EXEC, ADMIN, Bindings, permitted, META


def collision():
    x, y = (ACTORS[k]["identity"] for k in ("u1", "u3"))
    subjects = Bindings()
    subjects.bind(x, "u1")
    subjects.bind(y, "u3")
    report = dict(
        same_email=x["email"] == y["email"],
        different_issuers=x["iss"] != y["iss"],
        different_subjects=x["sub"] != y["sub"],
        both_verified=x["email_verified"] and y["email_verified"],
        first_own=permitted(subjects.lookup(x), A, "a1", {READ}),
        second_own=permitted(subjects.lookup(y), A, "b1", {READ}),
        other_denied=not permitted(subjects.lookup(y), A, "a1", {READ, EXEC, ADMIN}),
    )
    # Force an ambiguous internal key in a separate in-memory map.
    duplicate = Bindings()
    duplicate.bind(x, "u1")
    try:
        duplicate.bind(x, "u3")
    except ValueError:
        report["refused_ambiguous_link"] = True
    report["quarantined"] = duplicate.lookup(x) is None
    return report


def confidential():
    ok = valid_exchange(True, True, CB, CB, True)
    results = dict(
        control=ok and review_response(ok, 200, True, True, True, True),
        missing_auth_blocked=not valid_exchange(True, False, CB, CB, True),
        wrong_callback_blocked=not valid_exchange(True, True, CB, CB + "/other", True),
        missing_pkce_blocked=not valid_exchange(True, True, CB, CB, False),
        public_allowed=valid_exchange(False, False, CB, CB, True),
        status_alone_blocked=not review_response(ok, 200, None, None, None, None),
    )
    for idx, name in enumerate(
        ("request", "token_present", "signature", "subject", "scope")
    ):
        flags = [True] * 5
        flags[idx] = False
        results[name + "_required"] = not review_response(flags[0], 200, *flags[1:])
    return results


class PolicyTests(unittest.TestCase):
    def test_duplicate(self):
        self.assertTrue(all(collision().values()))

    def test_exchange(self):
        self.assertTrue(all(confidential().values()))

    def test_step_up(self):
        self.assertFalse(permitted("u2", A, "a1", {READ}))
        self.assertTrue(permitted("u2", A, "a1", {READ, ADMIN}))
        self.assertFalse(permitted("u2", A, "b1", {READ, ADMIN}))
        self.assertFalse(permitted("u1", A, "a2", {READ, ADMIN}))
        self.assertFalse(permitted("u4", A, "b2", {READ, ADMIN}))
        self.assertTrue(permitted("u4", B, "b2", {READ}))

    def test_concurrent(self):
        self.assertEqual(
            single_flight(),
            dict(
                simultaneous=["already_updated", "updated"],
                successor="updated",
                dispatches=2,
            ),
        )

    def test_uncertain_outcome(self):
        data = lost_reply()
        self.assertEqual(
            [x["virtual_seconds"] for x in data], [0, 1, 5, 10, 30, 60, 120]
        )
        self.assertTrue(
            all(
                x["dispatches"] == 1
                and x["retry"] == "login"
                and not x["provider_observed"]
                for x in data
            )
        )

    def test_metadata(self):
        self.assertTrue(all(metadata_mock().values()))
        self.assertTrue(metadata_ok(META))
        self.assertFalse(
            metadata_ok(
                dict(META, token_endpoint_auth_methods_supported=["private_key_jwt"])
            )
        )

    def test_binding(self):
        self.assertTrue(bound(A, A, (A, B)))
        self.assertFalse(bound(A, B, (A, B)))
        self.assertFalse(bound(B, B, (A,)))

    def test_distinct_grant_paths(self):
        self.assertIs(Trial.grant, Cases.grant)
        self.assertIsNot(Trial.mcp_grant, Cases.grant)

    def test_allocations(self):
        self.assertEqual(len(plan("A1x")), 22)
        self.assertEqual(len(plan("A1")), 52)
        self.assertEqual(plan("A5"), plan("A6"))


if __name__ == "__main__":
    unittest.main()
