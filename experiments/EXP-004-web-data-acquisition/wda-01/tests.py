"""Offline controls including native Rust re-open. No origin is started."""

from common import *
from vault import *
from measure import run
import tempfile


def tests(dest, rust=True):
    result = []

    def expect(name, fn, reason):
        try:
            fn()
            got = "accepted"
        except (ValueError, PermissionError) as e:
            got = str(e) or type(e).__name__
        result.append(
            dict(test=name, expected=reason, observed=got, passed=reason == got)
        )
        assert got == reason, (name, got)

    oracle = read("oracle.json")["fixtures"]
    b = (FIX / "table.dat").read_bytes()
    b2 = (FIX / "update.dat").read_bytes()
    with tempfile.TemporaryDirectory(dir=LOCAL) as tmp:
        v = Vault(tmp)

        def put(op, doc, body=b, ref=oracle["table.dat"]):
            return v.put(op, doc, body, ref, "html")

        expect("empty", lambda: put("a", "x", b""), "integrity")
        expect("broken", lambda: put("a", "x", b[:-1]), "integrity")
        expect("bad64", lambda: decode(b"Y@WJj", "base64", CAP), "base64")
        expect(
            "once",
            lambda: check(decode(base64.b64encode(b), "base64", CAP), signature(b)),
            "accepted",
        )
        expect(
            "wrong_sha_200",
            lambda: put("a", "x", b, dict(signature(b), sha256="0" * 64)),
            "integrity",
        )
        fake = (FIX / "stub.dat").read_bytes()
        expect("fake_200", lambda: put("a", "x", fake, signature(fake)), "placeholder")
        expect("stop", lambda: check(b[:10], signature(b)), "integrity")
        assert not list(v.root.iterdir()) and not v.ops
        old = put("a", "x")
        assert put("a", "x") == old and len(v.ops) == 1
        expect("conflicting_replay", lambda: put("a", "y"), "conflict")
        alias = put("b", "y")
        assert (
            alias["document_id"] != old["document_id"]
            and alias["version_id"] == old["version_id"]
        )
        assert len(list(v.root.iterdir())) == 1 and len(v.ops) == 2
        new = put("c", "x", b2, oracle["update.dat"])
        assert (
            old["document_id"] == new["document_id"]
            and old["version_id"] != new["version_id"]
        )
        assert v.get(old) == b and v.get(new) == b2
        for n in ["no_partial", "replay", "alias", "old_version"]:
            result.append(dict(test=n, passed=True))
        if rust:
            for label, ref, ok in [
                ("valid", signature(b), True),
                ("digest", dict(signature(b), sha256="0" * 64), False),
                ("truncated", dict(signature(b), bytes=len(b) + 1), False),
            ]:
                reply, m = run(
                    [str(RUST)],
                    dict(ref, mode="check", file=str(v.root / old["version_id"])),
                    5,
                )
                assert json.loads(reply)["verified"] == ok
                result.append(
                    dict(
                        test="rust_" + label,
                        passed=True,
                        expected=ok,
                        observed=json.loads(reply),
                        metrics=m,
                    )
                )
        v.revoke(old)
        expect("revoked_cached", lambda: v.get(old), "PermissionError")
        expect("revoked_alias", lambda: v.get(alias), "PermissionError")
        assert v.get(new) == b2 and len(list(v.root.iterdir())) == 1
    if dest:
        write(dest / "t0.jsonl", result)
    return result
