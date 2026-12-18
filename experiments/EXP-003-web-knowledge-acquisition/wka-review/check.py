"""Reproduce the published retrospective using only the public pair matrix."""
import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(condition, msg):
    if not condition:
        raise ValueError(msg)


def verify_history():
    original = ROOT / "wka-review/original-v3.sha256"
    check(hashlib.sha256(original.read_bytes()).hexdigest() == "6781611ecbd2a0d12ba23e07d61aa167a709c0fd8405e5417d565a885f5f7c13",
          "original inventory changed")
    for entry in original.read_text().splitlines():
        digest, path = entry.split("  ")
        if path.endswith(".py") or path.endswith("/README.md"):
            continue
        data = (ROOT / path).read_bytes()
        if path.endswith("-plan.md"):
            data = data.replace(b"\r\n", b"\n")
        check(hashlib.sha256(data).hexdigest() == digest, path)


def simulate():
    with (ROOT / "reports/WKA-01-PILOT-pairs.csv").open(encoding="utf8") as f:
        rows = [r for r in csv.DictReader(f) if r["complete"] == "True"]
    # Post-hoc IDs from the report, never a decision rule for future runs.
    repeat = [r for r in rows if r["pair"] in {"20", "22", "55"}]
    check(len(rows) == 52 and len(repeat) == 3, "cohort")
    check(all(r["series"] == "F" and r["C_correct"] == "0" for r in repeat), "trigger")

    def total(key, group=rows):
        return sum(int(r[key]) for r in group)

    a, c = total("A_tokens"), total("C_tokens")
    cost = c + total("A_tokens", repeat)
    correct = total("C_correct") + total("A_correct", repeat) - total("C_correct", repeat)
    check((total("n"), total("A_correct"), total("C_correct"), correct) ==
          (241, 214, 221, 234), "requirements")
    check((a, c, cost) == (1537345, 409791, 522740), "tokens")
    print(f"Post-hoc only: {correct}/241, {cost} tokens, {1 - cost/a:.1%} saving")


if __name__ == "__main__":
    verify_history()
    simulate()
