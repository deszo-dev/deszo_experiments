"""One material, one question, one immutable candidate. No evaluator imports."""

import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LOCAL = Path(os.environ.get("WKA_LOCAL", ROOT / ".local")).resolve()
VAULT = LOCAL / "wka-02"
sys.path.insert(1, str(ROOT / "wka-01-pilot"))
from common import SCHEMA, check, dump, load, read, sha, validate
from evaluate import locate, representation

DECISION = read(HERE / "decision.schema.json")
PACKET = "version as_of subject requirement kind blocks digest candidate evidence_id checked ranges".split()
PROHIBITED = re.compile(
    r"([a-z]:[\\/]|file://|https?://|\.local[/\\]|\bevaluator\b|\breview-lock\b|\bwka-\d|"
    r"\b(?:expected|technical|pilot-dev|audit-only|correct|incorrect|synthetic|control)\b)",
    re.I,
)


def make(req, task, answer, kind="positive", evidence_id="", checked=()):
    check(task["id"] == answer["id"], "task")
    p = dict(
        version=req["version"],
        as_of=req["as_of"],
        subject=req["subject"],
        requirement=task["requirement"],
        kind=kind,
        blocks=req["blocks"],
        digest=sha(representation(req)),
        candidate=answer,
        evidence_id=evidence_id,
        checked=list(checked),
        ranges=[],
    )
    p["ranges"] = [m.get("source", []) for m in locations(p)]
    return p


def locations(p):
    a = p["candidate"]
    return locate(p, dict(version=p["version"], answers=[a]), p["digest"])[a["id"]]


def addresses(p):
    hits = locations(p)
    if not hits:
        return "empty"
    for hit in hits:
        if hit["match"] != "exact":
            return hit["match"]
    if p["ranges"] != [h["source"] for h in hits]:
        return "boundary"
    return ""


def envelope(p, *, allow=True, version=None, digest=None, credit=""):
    """Common gate. Denied packets cannot enter a client queue."""
    check(allow is True, "rights")
    check(set(p) == set(PACKET), "packet fields")
    check(p["kind"] in ("positive", "yes_no"), "requirement type")
    check(isinstance(p["evidence_id"], str), "identifier")
    check(
        p["version"] == version and p["digest"] == digest == sha(representation(p)),
        "version",
    )
    check(p["as_of"] == "2026-12-16", "cut")
    check(
        all(isinstance(p[k], str) and p[k].strip() for k in ("subject", "requirement")),
        "question",
    )
    a = p["candidate"]
    validate(a, SCHEMA["$defs"]["answer"])
    ids = {p["version"], a["id"]}
    check(len(ids) == 2, "version id")
    for b in p["blocks"]:
        check(
            set(b) == {"id", "text", "kind"}
            and b["id"] not in ids
            and b["text"].strip(),
            "block",
        )
        ids.add(b["id"])
    check(all(re.fullmatch("[a-f0-9]{32}", value) for value in ids), "IDs")
    check(
        type(p["checked"]) is list
        and len(set(p["checked"])) == len(p["checked"])
        and set(p["checked"]) <= {b["id"] for b in p["blocks"]},
        "search",
    )
    check(
        type(p["ranges"]) is list
        and all(
            isinstance(pair, list)
            and len(pair) in (0, 2)
            and all(type(i) is int for i in pair)
            for pair in p["ranges"]
        ),
        "ranges",
    )
    raw = dump(p)
    check(not PROHIBITED.search(raw.decode()), "metadata")
    check(len(raw) <= 24576, "size")
    if credit:
        check("https://creativecommons.org/licenses/by/4.0/" in credit, "license")
    return raw


def parse(raw, p):
    r = load(raw)
    validate(r, DECISION)
    check(r["version"] == p["version"] and bool(r["reason"].strip()), "decision")
    return r


def proof(p, r):
    """Verify returned evidence independently of any reference answer."""
    tmp = dict(p["candidate"], evidence=r["evidence"])
    hits = locations(dict(p, candidate=tmp))
    return bool(hits) and all(h["match"] == "exact" for h in hits)


def trusted(path):
    """Write only into the pre-protected per-project folder."""
    check(
        VAULT.is_dir() and VAULT.resolve() == VAULT and LOCAL.name == ".local",
        "protected root",
    )
    check(path.resolve().is_relative_to(VAULT), "outside vault")
    return path


def live():
    for base in [
        LOCAL,
        VAULT,
        LOCAL / "wka-01-pilot",
        LOCAL / "wka-01a",
        LOCAL / "wka-01b",
    ]:
        for marker in ("STOP", "REVOKED"):
            check(not (base / marker).exists(), "stopped")
