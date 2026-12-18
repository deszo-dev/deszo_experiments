"""Reconcile model calls for the three dev experiments. Never opens model answers."""

import argparse
from collections import Counter
import csv
import io
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "reports/WKA-REVIEW-02-usage.csv"
PILOT, BLIND, CHECK = "WKA-01-PILOT-R", "WKA-01D", "WKA-02"
FIELDS = ("attempts", "before_send", "calls", "completed", "valid",
          "input", "cached", "output", "reasoning", "tokens")
PLAN = {
    (PILOT, "probe"): 2, (PILOT, "A"): 261, (PILOT, "C"): 56, (PILOT, "H"): 42,
    (BLIND, "probe"): 2, (BLIND, "dev"): 364,
    (CHECK, "probe"): 2, (CHECK, "controls"): 48, (CHECK, "judge"): 155, (CHECK, "dev"): 548,
}


def require(value, message):
    if not value:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def check_slot(experiment, phase, slot):
    if experiment == PILOT:
        if phase == "probe":
            require(slot in ("F", "I"), "pilot probe")
        else:
            group, mode, item = slot.split("-")
            require(phase == mode and 1 <= int(group) <= 56
                    and 1 <= int(item) <= (1 if mode == "C" else 6)
                    and slot == f"{int(group):02d}-{mode}-{int(item)}", "pilot slot")
    elif experiment == BLIND:
        require(slot in (("probe0", "probe1") if phase == "probe" else range(364)),
                "annotation slot")
    else:
        start = {"probe": 0, "controls": 2, "judge": 50, "dev": 205}[phase]
        require(slot in range(start, start + PLAN[CHECK, phase]), "verification slot")


def events(base):
    """Slot identities include the mode. The same packet may be assigned to A and H."""
    p = base / "wka-01-pilot-r"
    for folder, limit, probe in (
        ("preflight-1/probe/journal", 73, True),
        ("probe/journal", 73, True),
        ("journal", 73, False),
        ("segment-02/journal", 90, False),
    ):
        for path in sorted((p / folder).glob("*/*/log.json")):
            key = path.parent.parent.name
            mode = "probe" if probe else key.split("-")[1]
            yield PILOT, mode, key, limit, read(path)
    p = base / "wka-01d"
    for folder, limit in (("blind", 73), ("blind-90", 90)):
        for path in sorted((p / folder / "logs").glob("*.json")):
            mode = "probe" if path.stem.startswith("probe") else "dev"
            slot = path.stem if mode == "probe" else int(path.stem)
            yield BLIND, mode, slot, limit, read(path)
    for path in sorted((p / "blind-final/journal").glob("*.json")):
        row = read(path)
        yield BLIND, "dev", row["index"], 90, row["event"]
    for path in sorted((base / "wka-02/log").glob("*.json")):
        row = read(path)
        i = row["index"]
        yield CHECK, row["kind"], i, 73 if path.stem <= "0193-1" else 90, row


def count(records):
    slots, sessions = set(), set()
    counters = {key: Counter() for key in PLAN}
    for experiment, phase, slot, limit, event in records:
        check_slot(experiment, phase, slot)
        row = counters[experiment, phase]
        row["attempts"] += 1
        if event["sent"] is False:
            require(not event["completed"] and not event["usage"]
                    and not event.get("submitted") and not event.get("echo"),
                    "ambiguous preflight")
            row["before_send"] += 1
            continue
        require(event["sent"] is True and 0 <= event["quota"] < limit, "quota")
        key = (experiment, phase, slot)
        session = event["session_sha"]
        require(key not in slots and session and session not in sessions, "duplicate call")
        slots.add(key)
        sessions.add(session)
        require(event["completed"] and event["request_sha"]
                and event["request_sha"] == event["echo"], "missing receipt")
        require(event["config"]["auth"] == "chatgpt" and not event["config"]["tools"],
                "unexpected client")
        u = event["usage"]
        require(0 < u["inputTokens"] + u["outputTokens"] == u["totalTokens"]
                and 0 <= u["cachedInputTokens"] <= u["inputTokens"]
                and 0 <= u["reasoningOutputTokens"] <= u["outputTokens"], "token breakdown")
        row.update(calls=1, completed=1, valid=int(event["status"] == "ok"),
                   input=u["inputTokens"], cached=u["cachedInputTokens"],
                   output=u["outputTokens"], reasoning=u["reasoningOutputTokens"],
                   tokens=u["totalTokens"])
    return counters


def validate(rows):
    require(set(rows) == set(PLAN), "unexpected phase")
    for key, n in PLAN.items():
        r = rows[key]
        require(all(isinstance(r[k], int) and r[k] >= 0 for k in FIELDS), "negative counter")
        require(r["attempts"] == r["before_send"] + r["calls"]
                and r["valid"] <= r["completed"] == r["calls"] == n, "coverage")
        require(r["cached"] <= r["input"] and r["reasoning"] <= r["output"]
                and r["input"] + r["output"] == r["tokens"] > 0, "total tokens")


def render(rows):
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(("experiment", "phase", *FIELDS))
    for key in PLAN:
        writer.writerow((*key, *(rows[key][k] for k in FIELDS)))
    return out.getvalue().encode("utf-8")


def published():
    rows = {}
    with TARGET.open(encoding="utf-8", newline="") as stream:
        for r in csv.DictReader(stream):
            key = r["experiment"], r["phase"]
            require(key not in rows, "duplicate phase")
            rows[key] = Counter({k: int(r[k]) for k in FIELDS})
    validate(rows)
    require(render(rows) == TARGET.read_bytes(), "non-canonical totals")
    return rows


def table(name):
    with (ROOT / "reports" / name).open(encoding="utf-8-sig", newline="") as stream:
        yield from csv.DictReader(stream)


def reconcile(rows):
    """Compare the physical ledger with independently generated public tables."""
    fields = ("attempts", "calls", "input", "cached", "output", "tokens")
    expected = {key: Counter() for key in PLAN}

    def add(key, record, **aliases):
        expected[key].update({f: int(record[aliases.get(f, f)] or 0) for f in fields})

    for r in table("WKA-01-PILOT-R-start.csv"):
        if r["stage"] in ("preflight", "probe"):
            add((PILOT, "probe"), r, calls="sent")
    for r in table("WKA-01-PILOT-R-final.csv"):
        if (r["split"], r["series"], r["view"]) == ("plan", "FI", "strict"):
            add((PILOT, r["mode"]), r)
    # The strategy H uses all C answers once, plus 42 fresh calls.
    expected[PILOT, "H"].subtract(expected[PILOT, "C"])
    for r in table("WKA-01D-costs.csv"):
        phase = "probe" if r["arm"] == "probe" else "dev"
        add((BLIND, phase), r, input="input_tokens", output="output_tokens", tokens="total")
    for r in table("WKA-02-operations.csv"):
        add((CHECK, r["phase"]), r)
    for key, record in expected.items():
        for field in fields:
            require(rows[key][field] == record[field], f"{key} {field}: stage total mismatch")


def sealed(base):
    require(read(base / "wka-01-pilot-r/segment-02/seal.json")["stopped"] is False,
            "unsealed pilot")
    require(read(base / "wka-01d/blind-final/end.json")["reason"] == "complete",
            "incomplete annotation")
    require(read(base / "wka-02/seal.json")["positions"] == 753,
            "incomplete verification")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--local", action="store_true", help="check against local event logs")
    mode.add_argument("--publish", action="store_true", help="create the completed CSV once")
    args = parser.parse_args()
    if args.local or args.publish:
        base = Path(os.environ.get("WKA_LOCAL", ROOT / ".local")).resolve()
        sealed(base)
        actual = count(events(base))
        validate(actual)
        if args.publish:
            reconcile(actual)
            with TARGET.open("xb") as stream:
                stream.write(render(actual))
        require(render(actual) == TARGET.read_bytes(), "local ledger mismatch")
    rows = published()
    reconcile(rows)
    for experiment in (PILOT, BLIND, CHECK, "all"):
        total = sum((v for (stage, _), v in rows.items()
                     if stage == experiment or experiment == "all"), Counter())
        print(experiment, total["calls"], "calls,", total["tokens"], "tokens including probes")


if __name__ == "__main__":
    main()
