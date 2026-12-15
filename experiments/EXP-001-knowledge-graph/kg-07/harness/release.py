"""Seal the real B ledger and controlled C measurements. No outbound requests."""

import argparse
from collections import Counter
import re
import subprocess
import sys

import capture
from common import PRIVATE, KG, read, sha, require, digest, now
from record import publish


def collection(name):
    require(re.fullmatch("live-[0-9a-f]{12}", name), "invalid name")
    folder = PRIVATE / name
    actual = capture.verify_capture(folder)
    state = read(folder / "frozen.json")
    refs = read(folder / "sources.json")
    outcomes = Counter(x["disposition"] for x in refs)
    queue = read(folder / "proposals.json")
    signoff = None
    if (folder / "human-review.json").exists():
        from review import DECISIONS

        signoff = capture.fetch.sealed(folder / "human-review.json", False)
        require(
            len(queue) == 1
            and signoff["proposal"] == queue[0]["id"]
            and signoff["disposition"] in DECISIONS
            and not signoff["admitted"],
            "review drift",
        )
    results = dict(
        counter=outcomes,
        labels=Counter(p["decision"] for p in queue),
        technical_modalities=Counter(x["canonical"]["modality"] for x in queue),
        independent_human=int(bool(signoff)),
        human_disposition=signoff["disposition"] if signoff else None,
        human_receipt=signoff["id"] if signoff else None,
        verified_accepted=0,
        precision=None,
        recall=None,
        unresolved=220,
        reason="No live admission. P1 requires explicit evidence of actual use, scope and time.",
    )
    totals = Counter()
    for item in read(folder / "ledger.json"):
        totals.update({k: v for k, v in item["usage"].items() if v is not None})
    costs = dict(
        category="actual",
        currency="RUB",
        provider="web.run",
        usage=dict(totals),
        price_source="owner-approved included tool use, 2026-12-15",
        paid_api_RUB=0,
        total_cost=None,
        internal_provider_price=None,
        review_minutes=None,
        normalization_minutes=None,
    )
    package = {"collection.json": actual, "quality.json": results, "cost.json": costs}
    hashes = {key: actual[key] for key in ("corpus", "receipts", "ledger", "queue")}
    return publish(
        "B",
        name,
        "PARTIAL_LIVE",
        actual["start"],
        dict(
            approval=state["approved"],
            seed=state["seed"],
            prepared_at_commit=state["commit"],
            captured_at_revision=read(folder / "closed.json")["commit"],
            source_summary=hashes,
            domain_review=capture.fetch.REVIEW,
        ),
        package,
        paths=capture.PINS
        + [
            "kg-07/harness/release.py",
            "kg-07/harness/test_capture.py",
            "kg-07/harness/review.py",
        ],
        candidate=state["archive"],
        requirements=state["requirements"],
        receipts=hashes,
        actual=costs,
        decisions=results,
        errors=["INDEX_UNKNOWN"]
        + ([] if signoff else ["HUMAN_REVIEW_UNAVAILABLE"])
        + (["PROVIDER_OR_FINAL_HOST_FAILURE"] if actual["error_count"] else []),
        cleanup="approved private receipts expire " + actual["retention"],
        live=True,
    )


def registry():
    start = now()
    subprocess.run(
        [sys.executable, "-B", "-X", "utf8", KG / "registry/check.py"], check=True
    )
    path = KG / "registry/results"
    metrics = read(path / "metrics.json")
    checks = metrics["registry"]
    require(
        checks["dangerous"] == checks["rejected_dangerous"] == 30
        and not checks["unsafe_approvals"]
        and checks["checked_views"] == 240,
        "registry gate",
    )
    pins = {
        file.name: sha(file.read_bytes())
        for file in sorted(path.iterdir())
        if file.is_file()
    }
    run = "registry-" + digest([start, pins])[:12]
    return publish(
        "C",
        run,
        "PASS_CONTROLLED",
        start,
        dict(seed=metrics["O_seed"], proposal_input=metrics["input_sha256"]),
        {
            "measurements.json": metrics,
            "timing.json": read(path / "timing.json"),
            "registry.json": pins,
        },
        paths=[
            "kg-07/registry",
            "kg-07/seed.json",
            "kg-07/schemas",
            "kg-07/harness/record.py",
            "kg-07/harness/common.py",
            "kg-07/harness/release.py",
        ],
        snapshots=(checks["first"]["A4"]["snapshot"], checks["last"]["A4"]["snapshot"]),
        receipts=dict(chain=checks["journal_head"]),
        actual=dict(currency="RUB", paid_api=0, human_minutes=None),
        decisions=checks,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--collection")
    g.add_argument("--registry", action="store_true")
    args = p.parse_args()
    if args.registry:
        registry()
    else:
        collection(args.collection)
