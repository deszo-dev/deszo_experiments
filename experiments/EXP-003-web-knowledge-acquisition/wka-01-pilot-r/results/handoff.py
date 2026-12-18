"""Prepare isolated one-answer inputs. No evaluator projection, ratings or labels."""

from copy import deepcopy
import hmac
import re
import secrets
import sys

from private import EVAL, PACKAGE, attest, audit, check, digest, dump, records, s, save
from evaluate import locate

KEY = EVAL / "handoff-secret"
RECEIPT = EVAL / "handoff-receipt.json"
SCHEMA = "candidate/1"
PRIVILEGES = ("STOP", "REVOKED")


def opaque(key, *names):
    return hmac.digest(key, dump(names), "sha256").hex()[:32]


def project(row, key, slot):
    """Rotate all document, task and block IDs. Keep only one original answer."""
    q = row["req"]
    ans = deepcopy(row["answer"])
    tid = ans["id"]
    version = opaque(key, "version", q["version"])
    cid = opaque(key, "packet", slot, tid)
    qid = opaque(key, "task", cid)
    ans["id"] = qid
    alias = {b["id"]: opaque(key, "block", cid, i) for i, b in enumerate(q["blocks"])}
    blocks = [
        dict(id=alias[b["id"]], kind=b["kind"], text=b["text"]) for b in q["blocks"]
    ]
    for ref in [*ans["evidence"], ans["identifier"], ans["effect_evidence"]]:
        if ref["block"]:
            ref["block"] = alias[ref["block"]]
    req = dict(
        version=version,
        as_of=q["as_of"],
        subject=q["subject"],
        blocks=blocks,
        tasks=[dict(id=qid, requirement=row["task"]["requirement"])],
    )
    reply = dict(version=version, as_of=req["as_of"], answers=[ans], extras=[])
    s.parse(dump(reply), req)
    hits = locate(req, reply, row["sha"])[qid]
    check(
        hits == row["loc"] and all(h["match"] == "exact" for h in hits), "locator drift"
    )
    spans = [
        dict(
            block=blocks[h["block"]]["id"],
            source=h["source"],
            local=h["local"],
            sha256=h["sha"],
        )
        for h in hits
    ]
    payload = dict(
        schema=SCHEMA,
        request=req,
        candidate=ans,
        spans=spans,
        representation_sha256=row["sha"],
        attribution=row["credit"],
    )
    encoded = dump(payload)
    for name in [q["version"], tid, *alias]:
        check(name.encode() not in encoded, "source identifier in packet")
    check(
        not re.search(
            rb'([a-zA-Z]:\\\\|\.local[/\\]|"(?:mode|pair|flags|gold|raw|rating|score|history|family|control)")',
            encoded,
        ),
        "auxiliary data in packet",
    )
    return cid, encoded + b"\n"


def storage():
    check(
        PACKAGE.is_dir() and PACKAGE.resolve() == PACKAGE, "precreate protected package"
    )
    for path in (EVAL, PACKAGE, PACKAGE / "packets"):
        check(
            path.resolve() == path
            and not any((path / token).exists() for token in PRIVILEGES),
            "handoff stopped",
        )


def assemble(write=False):
    plan = audit()
    storage()
    groups = records(plan)
    if write and not KEY.exists():
        check(not any(PACKAGE.iterdir()) and not RECEIPT.exists(), "existing handoff")
        save(KEY, secrets.token_bytes(32))
    check(KEY.resolve() == KEY and KEY.stat().st_size == 32, "invalid pseudonym key")
    key = KEY.read_bytes()
    packets = {}
    index = {}
    for g in groups:
        for mode, rows in g["modes"].items():
            for item in rows.values():
                cid, raw = project(item, key, mode)
                check(cid not in packets, "packet collision")
                packets[cid] = raw
                index[cid] = dict(
                    family=opaque(key, "family", g["family"]),
                    group=opaque(key, "group", g["pair"]),
                )
    check(
        len(packets) == 564
        and len({r["family"] for r in index.values()}) == 17
        and len({r["group"] for r in index.values()}) == 56,
        "handoff scope",
    )
    files = {}

    def materialize(name, content):
        path = PACKAGE / name
        check(path.resolve() == path, "unexpected link")
        attest(path, content, write)
        files[name] = digest(path)

    s.access()
    for cid in sorted(packets):
        storage()
        materialize("packets/" + cid + ".json", packets[cid])
    materialize("dispatcher.json", index)
    materialize("result.schema.json", s.SCHEMA)
    meta = dict(
        schema=SCHEMA,
        files=dict(files),
        size=len(index),
        permissions="Local dev research only. No publication or downstream acceptance.",
        checks="Recheck the source grant and STOP/REVOKED at every use. Pass only one packet.",
        materials="F factual fields only. Preserve I attribution, CC BY 4.0 and changes.",
        coordinates="UTF-8 bytes, half-open intervals, one LF after every text block.",
    )
    materialize("manifest.json", meta)
    materialize("seal.sha256", (files["manifest.json"] + "\n").encode())
    check(
        set(files)
        == {
            p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*") if p.is_file()
        },
        "unknown package file",
    )
    storage()
    s.access()
    attest(
        RECEIPT,
        dict(
            key=digest(KEY),
            manifest=files["manifest.json"],
            parent=digest(s.SEAL),
            segment=digest(s.VAULT / "segment-02" / "seal.json"),
        ),
        write,
    )
    print("Verified", len(index), "isolated inputs. No model calls.")


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--export"]), "usage")
    assemble(bool(sys.argv[1:]))
