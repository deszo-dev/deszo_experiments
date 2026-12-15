"""Offline audit of the retained WKA-00 receipts. No model, auth, or document access."""
import csv
import io
import unittest

from common import ROOT, canonical, inputs, prompt, read, sha
from checks import journal
from metrics import count
from matrix_report import render, REPORTS


def demand(expression, message):
    if not expression:
        raise ValueError(message)


def offline(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "subprocess.Popen"}:
        raise RuntimeError("offline check")


def verify():
    import sys
    sys.addaudithook(offline)
    tests = unittest.defaultTestLoader.discover(str(ROOT))
    demand(unittest.TextTestRunner().run(tests).wasSuccessful(), "local tests")
    for line in (REPORTS / "WKA-00.sha256").read_text("utf8").splitlines():
        digest, name = line.split("  ", 1)
        path = (ROOT.parent / name).resolve()
        demand(path.is_relative_to(ROOT.parent) and sha(path.read_bytes()) == digest, name)
    extra = read(ROOT / "search-pair.json")
    plans = {}
    for name in ("run-plan.json", "run-plan-b.json", "run-plan-q.json"):
        p = read(ROOT / name)
        demand(p["inputs"] == inputs(), "input manifest")
        if "pair_sha256" in p:
            demand(p["pair_sha256"] == sha((ROOT / "search-pair.json").read_bytes()), "pair input")
        for k, v in p["prompts"].items():
            text = prompt(k) + ("\n" + extra["instruction"] if "pair_sha256" in p else "")
            demand(sha(text.encode()) == v, "prompt mismatch")
        plans[p["run_id"]] = p
    receipts = read(REPORTS / "WKA-00-receipts.json")
    for r in receipts:
        k = f"{r['run_id']}/{r['id']}/{r['attempt']}"
        events = r["events"]
        demand(r["freeze"] == plans[r["run_id"]]["freeze"], k)
        demand(sha(canonical(events)) == r["public_events_sha256"], k + " digest")
        demand(journal(events) == r["complete"] and count(events) == r["web_summary"], k + " events")
        demand(all(e.get("web", {}).get("id") == e.get("id") for e in events), k + " IDs")
        if r["reason"] != "completed":
            demand(not r["complete"] and not r.get("a"), k + " failed run")
            continue
        cfg = r["config"]
        demand(cfg["auth"] == "chatgpt" and cfg["mode"] == r["mode"]
               and cfg["standalone"] == r["standalone"]
               and not any(cfg[key] for key in ("enabled", "configured_mcp", "unexpected_mcp", "tools")), k)
        demand(r["complete"] and r["schema"] and r["result"], k + " incomplete")
        demand(r["usage"]["input_tokens"] >= r["usage"]["cached_input_tokens"], k + " tokens")
        for key, proof in r["independent"]["comparison"].items():
            if proof["reference_hit"]:
                demand(proof["match"] in ("exact", "normalized") and proof["locator"] and
                       proof["covers"] and proof["url"] and proof["bytes"] and
                       r["answers"][key]["status"] == "supported", k + " reference")
                demand(proof["quote_sha256"] == r["a"][key]["quote_sha256"], k + " quote")
                if proof["match"] == "exact":
                    demand(proof["fragment_sha256"] == proof["quote_sha256"], k + " exact")
            if key in r["a"]:
                for hit in r["a"][key]["hits"]:
                    demand(any(e.get("id") == hit["id"] for e in events), k + " hit")
    expected = render()
    demand(expected == (REPORTS / "WKA-00.csv").read_bytes(), "matrix differs")
    rows = list(csv.DictReader(io.StringIO(expected.decode())))
    for row in rows:
        demand(row["status"] in {"PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN"} and row["reason"], "status")
        if row["status"] == "NOT_RUN":
            demand(not row["seconds"] and not row["attempt"], "skip")
        if row["verified_from_A"]:
            demand(int(row["verified_from_A"]) <= int(row["payload_hits"]) <= int(row["supported"]), "A")
    print(f"{len(receipts)} attempts, {len(rows)} CSV rows, hashes and offline checks OK")


if __name__ == "__main__":
    verify()
