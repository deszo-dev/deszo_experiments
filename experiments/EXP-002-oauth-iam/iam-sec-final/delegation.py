"""Reference DESZO decision point for verified identities and synthetic read grants only."""

from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
import time

RULES = json.loads(Path(__file__).with_name("profile.json").read_bytes())["policy"]


def fingerprint(*parts):
    if not all(isinstance(v, str) and v for v in parts):
        raise ValueError("missing binding")
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Identity:
    """Output of signature, purpose, client, resource and time validation. Never client input."""

    issuer: str
    subject: str
    client: str
    grant: str
    tenant: str
    resource: str
    token_until: int

    @property
    def instance(self):
        return fingerprint(self.issuer, self.subject, self.client, self.grant)

    @property
    def account(self):
        return fingerprint(self.issuer, self.subject)

    @property
    def target(self):
        return fingerprint(self.tenant, self.resource)


@dataclass(frozen=True)
class Status:
    """Authenticated account and complete active-grant lookup for this exact instance."""

    instance: str
    suspended: bool
    present: bool
    issued: int = 0
    expires: int = 0


class Delegations:
    """One database for all local readers. Never store credentials or raw identities."""

    def __init__(self, db, lookup, clients, clock=time.time, timer=time.monotonic):
        self.db = db
        self.lookup = lookup
        self.clients = dict(clients)
        self.clock = clock
        self.timer = timer
        with closing(self.connect()) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS grants(
                instance TEXT PRIMARY KEY, account TEXT NOT NULL, target TEXT NOT NULL,
                started INTEGER NOT NULL, deadline INTEGER NOT NULL,
                revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))""")

            conn.execute("""CREATE TABLE IF NOT EXISTS account_cutoff(
                account TEXT PRIMARY KEY, through INTEGER NOT NULL)""")

    def connect(self):
        return sqlite3.connect(self.db, timeout=2)

    def withdraw(self, identity, *, all_clients=False):
        with closing(self.connect()) as conn, conn:
            if all_clients:
                conn.execute(
                    """INSERT INTO account_cutoff VALUES(?,?) ON CONFLICT(account)
                    DO UPDATE SET through=max(through,excluded.through)""",
                    (identity.account, int(self.clock())),
                )
                conn.execute(
                    "UPDATE grants SET revoked=1 WHERE account=?", (identity.account,)
                )
            else:
                conn.execute(
                    """INSERT INTO grants VALUES(?,?,?,0,0,1) ON CONFLICT(instance)
                    DO UPDATE SET revoked=1""",
                    (identity.instance, identity.account, identity.target),
                )

    def approve(self, identity):
        """Trusted control path only, after a new explicit approval in DESZO."""
        return self._decide(identity, True)

    def read(self, identity):
        return self._decide(identity, False)

    def _decide(self, identity, enroll):
        try:
            before = self.timer()
            now = self.clock()
            key = identity.instance
            target = identity.target
            mode = self.clients[identity.client]
            limit = RULES["delegation_s"][mode]
            if type(identity.token_until) is not int or now >= identity.token_until:
                return False
            with closing(self.connect()) as conn:
                existing = conn.execute(
                    "SELECT target,revoked FROM grants WHERE instance=?", (key,)
                ).fetchone()
                if enroll and existing is not None:
                    return False
                if not enroll and existing != (target, 0):
                    return False
            status = self.lookup(identity)
            if not isinstance(status, Status) or status.instance != key:
                return False
            if status.suspended is True:
                self.withdraw(identity, all_clients=True)
                return False
            if status.present is False:
                self.withdraw(identity)
                return False
            if status.present is not True or status.suspended is not False:
                return False
            if type(status.issued) is not int or type(status.expires) is not int:
                return False
            deadline = min(status.issued + limit, status.expires)
            with closing(self.connect()) as conn, conn:
                conn.execute("BEGIN IMMEDIATE")
                cutoff = conn.execute(
                    "SELECT through FROM account_cutoff WHERE account=?",
                    (identity.account,),
                ).fetchone()
                if cutoff and status.issued <= cutoff[0]:
                    return False
                current = self.clock()
                elapsed = self.timer() - before
                if not (
                    0 <= elapsed < RULES["read_residual_max_s"]
                    and now <= current < now + RULES["read_residual_max_s"]
                    and 0
                    < status.issued
                    <= current
                    < min(deadline, identity.token_until)
                ):
                    return False
                if enroll:
                    op = conn.execute(
                        "INSERT OR IGNORE INTO grants VALUES(?,?,?,?,?,0)",
                        (key, identity.account, target, status.issued, deadline),
                    )
                    return op.rowcount == 1
                result = conn.execute(
                    """SELECT 1 FROM grants WHERE instance=? AND account=? AND target=?
                    AND revoked=0 AND started=? AND deadline>?""",
                    (key, identity.account, target, status.issued, current),
                ).fetchone()
                return result is not None
        except (KeyError, TypeError, ValueError, RuntimeError, OSError, sqlite3.Error):
            return False
