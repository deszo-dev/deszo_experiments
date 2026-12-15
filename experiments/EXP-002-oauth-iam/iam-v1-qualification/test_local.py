"""Offline LOCAL MODEL checks only. No credentials, live issuer or AS verdict."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from accounts import Accounts, Identity

D0 = json.loads((Path(__file__).resolve().parents[1] / "iam-00/D0.json").read_bytes())


class LocalPolicy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="iamv1q-model-")
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name) / "policy.sqlite"
        self.a = Accounts(self.file, D0)
        self.first = Identity("test-issuer", "subject-one", "chat", 10, 310, True)
        self.peer = replace(self.first, client="cli")
        self.other = replace(self.first, subject="subject-two")
        self.a.approve(self.first, "u1")
        self.a.approve(self.peer, "u1")
        self.a.approve(self.other, "u2")

    def allowed(self, ident=None, item="a1", now=25):
        return self.a.permits(ident or self.first, item, "rs-a", now)

    def test_owner_tenant_and_no_machine_fallback(self):
        self.assertTrue(self.allowed())
        for item in ["a2", "b1", "b2", "service1", "unknown"]:
            self.assertFalse(self.allowed(item=item))
        for ident in [
            replace(self.first, issuer="other"),
            replace(self.first, client="machine"),
            replace(self.first, read=False),
        ]:
            self.assertFalse(self.allowed(ident))

    def test_exact_expiry(self):
        self.assertTrue(self.allowed(now=309))
        self.assertFalse(self.allowed(now=310))
        self.assertFalse(self.allowed(now=9))

    def test_subject_binding(self):
        with self.assertRaises(ValueError):
            self.a.approve(self.other, "u1")
        with self.assertRaises(ValueError):
            self.a.approve(replace(self.first, issuer="another"), "u1")
        self.assertTrue(self.allowed())

    def test_pending_failure_and_restart(self):
        epoch = self.a.request("u1", "chat")
        for ack in (False, None, {}, 1):
            self.assertFalse(self.a.finish("u1", "chat", epoch, ack, 20))
        self.a = Accounts(self.file, D0)
        self.assertFalse(self.allowed())
        self.assertTrue(self.allowed(self.peer))
        self.assertTrue(self.allowed(self.other, "a2"))
        with self.assertRaises(ValueError):
            self.a.approve(replace(self.first, issued=22), "u1")

    def test_reconnect_and_delayed_ack(self):
        key = ("u1", "chat")
        v = self.a.request(*key)
        self.assertTrue(self.a.finish(*key, v, True, 20))
        self.assertFalse(self.a.finish(*key, v, True, 20))
        with self.assertRaises(ValueError):
            self.a.approve(replace(self.first, issued=20), "u1")
        fresh = replace(self.first, issued=22)
        self.a.approve(fresh, "u1")
        self.assertFalse(self.allowed())
        self.assertTrue(self.allowed(fresh))
        other = self.a.request(*key)
        self.assertFalse(self.a.finish(*key, v, True, 21))
        self.assertFalse(self.allowed(fresh))
        self.assertTrue(self.a.finish(*key, other, True, 25))

    def test_account_and_rights(self):
        self.a.withdraw("u1", "a1")
        self.assertFalse(self.allowed())
        self.assertFalse(self.allowed(self.peer))
        self.assertTrue(self.allowed(self.other, "a2"))
        self.a.block("u1")
        self.a = Accounts(self.file, D0)
        self.assertFalse(self.allowed(item=None))
        self.assertFalse(self.allowed(self.peer, None))
        self.assertTrue(self.allowed(self.other, "a2"))
        with self.assertRaises(ValueError):
            self.a.approve(self.first, "u1")

    def test_decision_serializes_against_pending_commit(self):
        waiting = threading.Event()

        def check():
            waiting.set()
            return self.allowed()

        with ThreadPoolExecutor(1) as pool:
            with self.a.transaction() as db:
                db.execute(
                    "UPDATE connections SET state='pending' WHERE account='u1' AND client='chat'"
                )
                task = pool.submit(check)
                self.assertTrue(waiting.wait(1))
            self.assertFalse(task.result(timeout=3))
        self.assertTrue(self.allowed(self.peer))

    def test_missing_authority_fails_closed(self):
        with sqlite3.connect(self.file) as db:
            db.execute("DROP TABLE connections")
        db.close()
        self.assertFalse(self.allowed())


if __name__ == "__main__":
    unittest.main(verbosity=2)
