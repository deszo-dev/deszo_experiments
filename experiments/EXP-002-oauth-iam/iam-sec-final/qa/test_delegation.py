"""Offline D0 decision controls. No Docker, network, credentials or live endpoints."""

# ruff: noqa: E402
import tempfile
import time
from dataclasses import replace
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from delegation import Delegations, Identity, Status, RULES
from witness import confirm_restart


class Decisions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "approved.sqlite"
        self.now = int(time.time()) - 1
        self.start = self.now
        self.tick = 0
        self.c = Identity(
            "issuer",
            "subject",
            "client",
            "first",
            "tenant",
            "resource",
            self.now + 86400,
        )
        self.b = replace(self.c, grant="second")
        self.d = replace(self.c, grant="third")
        self.ledger = self.open()

    def good(self, i):
        return Status(i.instance, False, True, self.start, self.start + 86400)

    def open(self, lookup=None, mode="chat"):
        return Delegations(
            self.db,
            lookup or self.good,
            {"client": mode},
            lambda: self.now,
            lambda: self.tick,
        )

    def test_explicit_approval_and_scope(self):
        self.assertFalse(self.ledger.read(self.c))
        self.assertTrue(self.ledger.approve(self.c))
        self.assertFalse(self.ledger.approve(self.c))
        for field in ("issuer", "subject", "client", "tenant", "resource", "grant"):
            for value in ("", "different"):
                with self.subTest(field=field, value=value):
                    self.assertFalse(
                        self.ledger.read(replace(self.c, **{field: value}))
                    )
        self.assertFalse(self.ledger.approve(replace(self.c, tenant="other")))
        self.assertTrue(self.ledger.read(self.c))

    def test_restart_and_distinct_connections(self):
        a, b, d = self.c, self.b, self.d
        for i in (a, b):
            self.assertTrue(self.ledger.approve(i))
        self.ledger.withdraw(a)
        self.ledger.withdraw(a)
        fresh = self.open()
        self.assertTrue(fresh.approve(d))
        self.assertFalse(fresh.approve(a))
        current = replace(a, token_until=self.now + 300)
        for i in (a, current):
            self.assertFalse(fresh.read(i))
        ids = [a, current, b, d]
        result = confirm_restart(
            self.db, *ids, self.good(a), self.good(b), self.good(d)
        )
        self.assertEqual(
            result, dict(decisions=[False, False, True, True], only_live_lookups=True)
        )

    def test_revoke_before_approval(self):
        self.ledger.withdraw(self.c)
        self.assertFalse(self.open().approve(self.c))

    def test_deadline_does_not_slide(self):
        for mode, seconds in RULES["delegation_s"].items():
            ledger = self.open(mode=mode)
            self.now = self.start
            item = replace(self.c, grant=mode)
            self.assertTrue(ledger.approve(item))
            self.now += seconds - 1
            renewed = replace(item, token_until=self.now + 300)
            self.assertTrue(ledger.read(renewed))
            self.assertFalse(ledger.approve(renewed))
            self.now += 1
            self.assertFalse(ledger.read(renewed))

    def test_earliest_expiry_and_grant_immutability(self):
        ledger = self.open(lambda i: replace(self.good(i), expires=self.start + 60))
        self.assertTrue(ledger.approve(self.c))
        self.assertFalse(ledger.read(replace(self.c, token_until=self.now)))
        self.assertFalse(
            self.open(lambda i: replace(self.good(i), issued=self.start - 1)).read(
                self.c
            )
        )
        self.now += 60
        self.assertFalse(self.open().read(self.c))

    def test_fail_closed_then_fresh_recovery(self):
        self.assertTrue(self.ledger.approve(self.c))

        def outage(i):
            raise TimeoutError()

        for lookup in (
            outage,
            lambda i: None,
            lambda i: self.good(self.b),
            lambda i: replace(self.good(i), suspended=None),
            lambda i: replace(self.good(i), issued=self.now + 1),
            lambda i: replace(self.good(i), expires=self.now),
        ):
            self.assertFalse(self.open(lookup).read(self.c))
        self.assertTrue(self.open().read(self.c))

    def test_stale_response_and_time_reversal(self):
        self.assertTrue(self.ledger.approve(self.c))

        def late(item):
            self.tick += RULES["read_residual_max_s"]
            return self.good(item)

        self.assertFalse(self.open(late).read(self.c))
        self.now += 20

        def reversed_clock(item):
            self.now -= 1
            return self.good(item)

        self.assertFalse(self.open(reversed_clock).read(self.c))

    def test_revoke_between_lookup_and_local_decision(self):
        self.assertTrue(self.ledger.approve(self.c))

        def overlap(item):
            snapshot = self.good(item)
            self.open().withdraw(item)
            return snapshot

        self.assertFalse(self.open(overlap).read(self.c))
        self.assertFalse(self.open(overlap).approve(self.b))
        self.assertFalse(self.open().read(self.b))

    def test_authority_absence_persists(self):
        self.assertTrue(self.ledger.approve(self.c))
        self.assertFalse(
            self.open(lambda i: replace(self.good(i), present=False)).read(self.c)
        )
        self.assertFalse(self.open().read(self.c))

    def test_block_account_and_keep_other_subject(self):
        other = replace(self.c, subject="unaffected")
        for i in (self.c, self.b, other):
            self.assertTrue(self.ledger.approve(i))
        blocked = self.open(lambda i: replace(self.good(i), suspended=True))
        self.assertFalse(blocked.read(self.b))
        healthy = self.open()
        self.assertFalse(healthy.read(self.c))
        self.assertFalse(healthy.approve(self.d))
        self.assertTrue(healthy.read(other))
        self.now += 1
        later = self.open(lambda i: replace(self.good(i), issued=self.now))
        self.assertTrue(later.approve(self.d))
        self.assertFalse(later.approve(self.c))

    def test_missing_database_denies_without_enrollment(self):
        self.assertTrue(self.ledger.approve(self.c))
        # Empty replacement database, without touching the retained store.
        replacement = Delegations(
            self.db.with_name("empty.sqlite"),
            self.good,
            {"client": "chat"},
            lambda: self.now,
        )
        self.assertFalse(replacement.read(self.c))


if __name__ == "__main__":
    unittest.main()
