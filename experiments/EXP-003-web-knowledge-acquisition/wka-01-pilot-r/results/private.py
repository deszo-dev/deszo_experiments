"""Trusted replay after both seals. Only exact dev task IDs enter the evaluator."""

from collections import Counter, defaultdict
from datetime import datetime
import re
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import source as s  # noqa: E402
import resume  # noqa: E402
import run  # noqa: E402
import verify  # noqa: E402
from source import check, read, save, dump, digest, sha  # noqa: E402
from common import load  # noqa: E402
from evaluate import compare, representation  # noqa: E402
from routing import assess  # noqa: E402

EVAL = s.VAULT / "evaluation"
QUEUE = EVAL / "blind.json"
VOTES = EVAL / "decisions.json"
SCORES = EVAL / "scores.json"
PACKAGE = s.VAULT / "handoff-02"
BASE = s.ROOT / "reports"
STEM = "WKA-01-PILOT-R-final"


def objects(raw):
    """Frame only top-level objects in a canonical JSON array, without deserializing other records."""
    start = depth = 0
    for token in re.finditer(rb'"(?:[^"\\]|\\.)*"|[{}]', raw):
        ch = token[0][:1]
        if ch == b"{":
            if not depth:
                start = token.start()
            depth += 1
        elif ch == b"}":
            depth -= 1
            if not depth:
                yield raw[start : token.end()]
    check(depth == 0, "record framing")


def projection(plan):
    """Verify the v2 container; parse jobs only on an exact dev allowlist after the seals."""
    allowed = defaultdict(set)
    for g in plan:
        allowed[g["calls"]["C"][0]["version"]].update(g["tasks"])
    manifest = read(s.V2 / "manifest.json")
    key = "evaluator/records.json"
    raw = (s.V2 / key).read_bytes()
    check(sha(raw) == manifest["files"][key], "stale evaluator")
    gold = {}
    for chunk in objects(raw):
        match = re.search(rb'"id":"([a-f0-9]{32})","jobs":\[', chunk)
        if not match or match[1].decode() not in allowed:
            continue
        version = match[1].decode()
        check(b'"split":"dev"' in chunk, "non-development source")
        jobs = chunk[match.end() : -1]
        for data in objects(jobs):
            marker = re.search(rb'"id":"([a-f0-9]{32})","kind":', data)
            if not marker or marker[1].decode() not in allowed[version]:
                continue
            j = load(data)
            check(j["id"] not in gold and j["series"] in ("F", "I"), "unexpected job")
            gold[j["id"]] = (version, j)
    check(set(gold) == set.union(*allowed.values()), "eligible jobs missing")
    return gold


def audit():
    sys.addaudithook(verify.offline)
    check(
        EVAL.is_dir()
        and EVAL.resolve() == EVAL
        and not any((EVAL / name).exists() for name in ("STOP", "REVOKED")),
        "protected review area required",
    )
    s.access()
    check(
        s.SEAL.is_file() and resume.SEAL.is_file() and not read(resume.SEAL)["stopped"],
        "complete seals required",
    )
    run.THRESHOLD = s.THRESHOLD
    resume.audit()
    status = resume.status()
    check(
        status["stage"] == "sealed"
        and not status["pending"]
        and not status["no_usage"]
        and status["valid"] == status["calls"] == 359
        and status["tokens"] == 2541506
        and (status["A"], status["C"], status["H"]) == (261, 56, 42),
        "partial run",
    )
    return read(s.PLAN)


def coverage(req, g, truth, task):
    text = representation(req)
    check(
        truth["requirement"] == task["requirement"]
        and g["series"] == truth["series"]
        and sha(text) == g["sha"],
        "incorrect version or question",
    )
    offsets = []
    pos = 0
    for block in req["blocks"]:
        end = pos + len(block["text"].encode())
        offsets.append([pos, end])
        pos = end + 1
    for ref in truth["evidence"]:
        i = int(ref["block"][1:])
        a, b = ref["range"]
        lo, hi = offsets[i]
        check(
            [lo, hi] == ref["context"]
            and lo <= a < b <= hi
            and ref["quote"].encode() == text[a:b]
            and sha(text[a:b]) == ref["sha256"],
            "reference absent from actual input",
        )


def load_call(g, m, i, job):
    key = run.name(g, m, i)
    folders = [base / key for base in (resume.PREVIOUS, resume.LOG)]
    logs = [read(p) for folder in folders for p in sorted(folder.glob("*/log.json"))]
    valid = [folder for folder in folders if (folder / "accepted.json").exists()]
    check(
        len(valid) == 1 and sum(log["sent"] for log in logs) == 1,
        "duplicate or missing call",
    )
    folder = valid[0]
    rec = read(folder / "accepted.json")
    raw = (folder / str(rec["attempt"]) / "answer").read_bytes()
    req = s.packet(s.request(job))
    answer = s.parse(raw, req)
    result = assess(req, answer, g["sha"])
    check(
        read(folder / "locations.json") == result["locations"]
        and rec["answer"] == sha(raw),
        "answer drift",
    )
    return req, answer, result, logs


def records(plan, gold=None):
    groups = []
    logs_all = []
    used_families = {}
    public = {r["pair"]: r for r in verify.public_plan()}
    for rank, g in enumerate(plan, 1):
        pair = g["pair"]
        family = public[pair]["family"]
        check(used_families.setdefault(g["family"], family) == family, "family drift")
        sel = read((resume.FLAGS if rank <= 30 else resume.ROUTES) / f"{pair:02d}.json")
        decision = read(
            (resume.FLAGS if rank <= 29 else resume.ROUTES)
            / f"{pair:02d}-decision.json"
        )
        repeat = decision["assigned"]
        check(
            repeat == (len(g["tasks"]) if sel["reasons"] else 0),
            "incomplete H replacement",
        )
        group = dict(
            pair=pair,
            rank=rank,
            family=family,
            series=g["series"],
            order=g["order"],
            reasons=sel["reasons"],
            elapsed_ns=sel["elapsed_ns"],
            modes={},
            logs={},
            extras={},
        )
        for m in "ACH":
            if m == "H" and not repeat:
                continue
            entries = {}
            logs = []
            extras = 0
            for i, job in enumerate(g["calls"]["A" if m == "H" else m]):
                req, answer, verdict, history = load_call(g, m, i, job)
                if m == "C":
                    check(
                        verdict["reasons"] == sel["reasons"]
                        and verdict["flags"] == sel["flags"],
                        "route mismatch",
                    )
                logs.extend(history)
                extras += len(answer["extras"])
                for task, a in zip(req["tasks"], answer["answers"], strict=True):
                    tid = task["id"]
                    h = verdict["locations"][tid]
                    entry = dict(
                        task=task,
                        answer=a,
                        loc=h,
                        req=req,
                        flags=verdict["flags"][tid],
                        credit=g["credit"] if g["series"] == "I" else "",
                        sha=g["sha"],
                        source_version=g["source_version"],
                    )
                    if gold is not None:
                        version, t = gold[tid]
                        check(version == req["version"], "mismatched version")
                        coverage(req, g, t, task)
                        entry.update(gold=t, raw=compare(a, t, h, req))
                    entries[tid] = entry
            check(list(entries) == g["tasks"], "task order")
            group["modes"][m] = entries
            group["logs"][m] = logs
            group["extras"][m] = extras
            logs_all.extend(logs)
        groups.append(group)
    check(
        len(logs_all) == 363
        and len({r["session_sha"] for r in logs_all if r["sent"]}) == 359
        and len(set(used_families.values())) == len(used_families) == 17,
        "unmatched attempts",
    )
    return groups


def queue(groups):
    cases = defaultdict(list)
    for g in groups:
        for entries in g["modes"].values():
            for tid, row in entries.items():
                a = row["answer"]
                if (
                    g["series"] == "I"
                    or row["raw"]
                    or row["flags"]
                    or (
                        a["time_precision"] != "day"
                        or a["publication"]
                        or a["observation"]
                        or any(a["identifier"].values())
                        or any(a["effect_evidence"].values())
                    )
                ):
                    cases[tid].append(row)
    blinded = {}
    for no, tid in enumerate(sorted(cases), 1):
        entries = sorted(cases[tid], key=lambda r: sha(dump(r["answer"])))
        blinded[str(no)] = []
        for occurrence, row in enumerate(entries):
            key = str(no) + "xyz"[occurrence]
            row["review"] = key
            blinded[str(no)].append(
                dict(
                    key=key,
                    **{k: row[k] for k in ("gold", "answer", "loc", "raw")},
                    blocks=row["req"]["blocks"],
                    subject=row["req"]["subject"],
                )
            )
    return blinded


def attest(path, data, write):
    check(path.resolve() == path, "redirected artifact")
    raw = data if isinstance(data, bytes) else dump(data) + b"\n"
    if write and not path.exists():
        save(path, raw)
    check(path.read_bytes() == raw, "changed artifact " + path.name)


def elapsed(start, end):
    return round(
        (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
        * 1000
    )


def review_input(write=False):
    plan = audit()
    groups = records(plan, projection(plan))
    cases = queue(groups)
    payload = dict(parent=digest(s.SEAL), second=digest(resume.SEAL), cases=cases)
    attest(QUEUE, payload, write)
    return groups, cases


if __name__ == "__main__":
    check(sys.argv[1:] == ["--queue"], "expected --queue")
    groups, cases = review_input(True)
    for ser in "FI":
        items = [
            item
            for g in groups
            if g["series"] == ser
            for e in g["modes"].values()
            for item in e.values()
        ]
        print(
            ser,
            len(items),
            sum("review" in i for i in items),
            Counter(e for i in items for e in i["raw"]),
            Counter(i["answer"]["identity"] for i in items),
            Counter(i["answer"]["decision"] for i in items),
        )
    print("Tasks in private review", len(cases))
