"""Local D0 accounts. Only the trusted OIDC adapter can establish group membership."""

import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass


@dataclass(frozen=True)
class Identity:
    issuer: str
    subject: str
    client: str
    issued: int
    expires: int
    read: bool


class Accounts:
    def __init__(self, path, fixture):
        self.path = path
        self.people = {p["id"]: p["tenant"] for p in fixture["users"]}
        self.items = {
            o["id"]: (o["owner"], o["tenant"], o["resource"])
            for o in fixture["objects"]
        }
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS actors (
                issuer TEXT NOT NULL, sub TEXT NOT NULL, account TEXT NOT NULL UNIQUE,
                blocked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(issuer,sub));
            CREATE TABLE IF NOT EXISTS connections (
                account TEXT, client TEXT, state TEXT NOT NULL, cutoff INTEGER NOT NULL,
                revision INTEGER NOT NULL, PRIMARY KEY(account,client));
            CREATE TABLE IF NOT EXISTS denied (
                account TEXT, item TEXT, PRIMARY KEY(account,item));
            """)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def approve(self, ident, account):
        # Called on a verified fresh login against a preselected D0 fixture.
        if account not in self.people or not ident.subject:
            raise ValueError("invalid account")
        with self.transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO actors VALUES (?,?,?,0)",
                (ident.issuer, ident.subject, account),
            )
            mapped = db.execute(
                "SELECT account,blocked FROM actors WHERE issuer=? AND sub=?",
                (ident.issuer, ident.subject),
            ).fetchone()
            if mapped != (account, 0):
                raise ValueError("identity conflict or blocked")
            key = (account, ident.client)
            row = db.execute(
                "SELECT state,cutoff FROM connections WHERE account=? AND client=?", key
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO connections VALUES (?,?,'active',0,0)", key)
            elif row[0] == "pending" or ident.issued <= row[1]:
                raise ValueError("pending or stale login")
            elif row[0] == "revoked":
                db.execute(
                    "UPDATE connections SET state='active',revision=revision+1 WHERE account=? AND client=?",
                    key,
                )

    def request(self, account, client):
        with self.transaction() as db:
            row = db.execute(
                "UPDATE connections SET state='pending',revision=revision+1 WHERE account=? AND client=? AND state='active' RETURNING revision",
                (account, client),
            ).fetchone()
            if row is None:
                raise ValueError("not active")
            return row[0]

    def finish(self, account, client, revision, confirmed, now):
        if confirmed is not True:
            return False
        with self.transaction() as db:
            result = db.execute(
                """UPDATE connections SET state='revoked',cutoff=MAX(cutoff,?)
                WHERE account=? AND client=? AND state='pending' AND revision=?""",
                (now, account, client, revision),
            )
            return result.rowcount == 1

    def block(self, account):
        with self.transaction() as db:
            db.execute("UPDATE actors SET blocked=1 WHERE account=?", (account,))
            db.execute(
                "UPDATE connections SET state='pending',revision=revision+1 WHERE account=? AND state='active'",
                (account,),
            )

    def withdraw(self, account, item):
        with self.transaction() as db:
            db.execute("INSERT OR IGNORE INTO denied VALUES (?,?)", (account, item))

    def permits(self, ident, item, resource, now):
        if not ident.read or not ident.issued <= now < ident.expires:
            return False
        try:
            with self.transaction() as db:
                row = db.execute(
                    """SELECT a.account FROM actors a JOIN connections g ON a.account=g.account
                 WHERE a.issuer=? AND a.sub=? AND a.blocked=0 AND g.client=? AND g.state='active'
                 AND g.cutoff<? AND NOT EXISTS
                 (SELECT 1 FROM denied d WHERE d.account=a.account AND d.item=?)""",
                    (ident.issuer, ident.subject, ident.client, ident.issued, item),
                ).fetchone()
                if not row:
                    return False
                if item is None:
                    return True
                return self.items.get(item) == (
                    row[0],
                    self.people.get(row[0]),
                    resource,
                )
        except sqlite3.Error:
            return False
