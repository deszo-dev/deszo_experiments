"""Offline consistency checks. Reads local text only. Does not contact a registry or start Docker."""

import argparse
from collections import Counter
import datetime as dt
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
RUN = re.compile("iam01-a(?:[15679]|10)-[0-9a-f]{10}")
STATUSES = {"PASS", "FAIL", "BLOCKED", "NOT RUN", "N/A"}


def secure(value, message):
    if not value:
        raise ValueError(message)


def digest(p):
    return sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def read(p):
    return json.loads(p.read_bytes())


def verify(run_id, strict=True):
    secure(RUN.fullmatch(run_id), "invalid run name")
    folder = ROOT / "runs" / run_id
    manifest = read(folder / "manifest.json")
    records = read(folder / "cases.json")
    arm = manifest["arm"]
    profile = read(ROOT / "iam-01/profile.json")
    images = read(ROOT / "iam-01/images.json")
    if arm == "A10":
        secure(
            manifest.get("kind") == "reserve" and manifest.get("replaces") == "A9",
            "reserve",
        )
        images["A10"] = read(ROOT / "iam-01/reserve/lock.json")
    oracle = read(ROOT / "iam-00/CASES.json")
    keys = {
        c["id"]: c["profiles"][0]
        for c in oracle["cases"]
        if {"P0", "P1"}.intersection(c["profiles"])
    }
    secure(
        manifest["run_id"] == run_id
        and manifest["stage"] == "IAM-01"
        and arm.lower() == run_id.split("-")[1],
        "identity",
    )
    secure(
        manifest["profile"] == profile["revision"]
        and (arm in profile["arms"] or arm == "A10"),
        "revision",
    )
    secure(manifest["cleanup"] == "verified", "cleanup")
    secure(
        manifest["evidence"]
        == {"path": "cases.json", "sha256": digest(folder / "cases.json")},
        "evidence mismatch",
    )
    fixture = read(ROOT / "iam-00/D0.json")
    fixture["objects"].append(profile["add_object"])
    secure(
        manifest["fixture_sha256"]
        == sha256(json.dumps(fixture, sort_keys=True).encode()).hexdigest(),
        "fixture hash",
    )
    expected = {r["id"]: r["profile"] for r in records}
    if manifest.get("kind") == "supplement":
        secure(
            len(records) == len(expected)
            and expected.items() <= keys.items()
            and (records or manifest["status"] == "BLOCKED"),
            "supplement",
        )
    else:
        secure(len(records) == len(keys) and expected == keys, "case matrix")
    secure(dict(Counter(r["verdict"] for r in records)) == manifest["counts"], "totals")
    secure(manifest["status"] in ("EXECUTED", "BLOCKED"), "run status")
    secure(manifest["host"]["platform"] == "linux/amd64", "platform")
    start, end, closed = [
        dt.datetime.fromisoformat(manifest[k])
        for k in ("started_utc", "ended_utc", "finished_utc")
    ]
    secure(start <= end <= closed, "clock")
    for row in records:
        secure(row["verdict"] in STATUSES, "unknown verdict")
        if row["verdict"] in ("PASS", "FAIL"):
            secure(
                len(row) > 4 and start <= dt.datetime.fromisoformat(row["utc"]) <= end,
                "missing observation",
            )
        else:
            secure(row.get("reason") or len(row) > 4, "no rationale")
        if row["id"] in ("O01", "O02") and row["verdict"] == "PASS":
            secure(
                row["rs"] == 200 and row["read"] and row["exchange"] == 200,
                "incomplete flow",
            )
        if row["id"] in ("O13a", "O13b") and row["verdict"] == "PASS":
            secure(
                row["final_probe"][1] == 401
                and 0 < row["remaining_to_exp_s"] <= 300
                and row["prior_probe"][0] <= row["final_probe"][0]
                and row["renew"].split("/")[0] in {"400", "401", "403"}
                and row["renew_after"].split("/")[0] in {"400", "401", "403"},
                "revocation cap",
            )
    for service, ref in manifest["images"].items():
        image_key = {"app": arm, "gateway": "proxy", "up": "A1", "db": "db"}[service]
        secure(ref == images[image_key]["image"], "image differs from lock")
    focused = manifest.get("focus") == "I05"
    if focused:
        secure(
            arm == "A5"
            and manifest.get("kind") == "supplement"
            and set(expected) == {"I05"},
            "focus mismatch",
        )
    expected_services = {"gateway", "app"}
    if arm in {"A1", "A5", "A7"}:
        expected_services.add("db")
    if arm in {"A1", "A9"} or (manifest.get("kind") == "supplement" and not focused):
        expected_services.add("up")
    if manifest["status"] == "EXECUTED":
        secure(set(manifest["images"]) == expected_services, "unexpected stack")
        secure(
            all(s["cpu"] > 0 and s["ram"] > 0 for s in manifest["containers"].values()),
            "unbounded resources",
        )
        secure(
            set(manifest["images"]) == set(manifest["containers"])
            and "app" in manifest["containers"],
            "deployment",
        )
        secure(manifest["observations"]["discovery"]["issuer_match"], "issuer")
        active = [
            v for k, v in manifest["containers"].items() if k != "up" or arm == "A9"
        ]
        secure(
            sum(s["ram"] for s in active) <= 4 * 1024**3
            and sum(s["cpu"] for s in active) <= 4,
            "resource limits",
        )
        secure(
            set(manifest["owned"]["container"])
            == {v["id"] for v in manifest["containers"].values()},
            "ownership",
        )
    sources = [
        ROOT / "PROTOCOL.md",
        ROOT / "reports/IAM-00-review.md",
        *(ROOT / "iam-00").glob("*.*"),
        *(ROOT / "iam-01").glob("*.json"),
        *(ROOT / "harness").glob("*.py"),
        ROOT / "harness/requirements.txt",
    ]
    if manifest.get("kind") == "supplement":
        sources.extend(
            [ROOT / "iam-01/sessions.py"]
            if focused
            else [ROOT / "iam-01/composition.py"]
            if arm == "A9"
            else [ROOT / "iam-01/followup.py", ROOT / "iam-01/federation.py"]
        )
    if arm == "A10":
        sources.extend(
            [
                ROOT / "iam-01/reserve" / f
                for f in ("authorizer.py", "lock.json", "README.md")
            ]
        )
    required = {p.relative_to(ROOT).as_posix() for p in sources}
    if strict:
        secure(required == set(manifest["inputs"]), "incomplete input list")
    mismatch = []
    for name, h in manifest["inputs"].items():
        p = (ROOT / name).resolve()
        secure(p.is_relative_to(ROOT), "non-local path")
        if not p.is_file() or digest(p) != h:
            mismatch.append(name)
    if strict:
        secure(not mismatch, run_id + " input drift " + ",".join(mismatch))
    for f in [folder / "cases.json", folder / "manifest.json"]:
        secure(
            not re.search(
                r'BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{8,}\.|Bearer [a-zA-Z0-9]{8,}|[?&]code=|[\w.-]+@[\w.-]+\.[a-z]{2,}|"(?:access_token|refresh_token|id_token|client_secret|password|cookie|authorization_code)"\s*:',
                f.read_text(encoding="utf-8"),
                re.I,
            ),
            "redaction review " + f.name,
        )
    return manifest, records, mismatch


def matrix(runs, strict=True):
    data = {}
    ranges = []
    for run in runs:
        manifest, rows, drift = verify(run, strict)
        arm = manifest["arm"]
        secure(arm not in data, "duplicate product")
        ranges.append((manifest["started_utc"], manifest["finished_utc"]))
        secure(manifest.get("kind") != "supplement", "not a baseline run")
        data[arm] = {row["id"]: row["verdict"] for row in rows}
        print(run, manifest["status"], manifest["counts"], "drift", drift)
    ranges.sort()
    secure(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping runs")
    return (
        "case,"
        + ",".join(data)
        + "\n"
        + "".join(
            case + "," + ",".join(d[case] for d in data.values()) + "\n"
            for case in next(iter(data.values()))
        )
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("run_ids", nargs="*")
    p.add_argument(
        "--historical",
        action="store_true",
        help="Report input drift in older diagnostics. Evidence and other invariants must still match.",
    )
    p.add_argument("--write-matrix", action="store_true")
    args = p.parse_args()
    selected = args.run_ids or (ROOT / "iam-01/selection.txt").read_text().split()
    csv = matrix(selected, not args.historical)
    target = ROOT / "reports/IAM-01.csv"
    if args.write_matrix:
        secure(
            not args.historical
            and selected == (ROOT / "iam-01/selection.txt").read_text().split()
            and len(selected) == 5,
            "only a complete current selection can replace the table",
        )
        target.write_text(csv, encoding="utf-8", newline="\n")
    elif not args.run_ids:
        secure(target.read_text(encoding="utf-8") == csv, "CSV differs from evidence")
