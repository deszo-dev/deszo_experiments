"""Import complete review files and freeze the resolved labels before any held run."""

import argparse
from collections import Counter
import json

from audit import binding, expected, nonliteral, verify
from author import prepare
from corpus import (
    BLIND,
    DESIGN,
    HERE,
    ROOT,
    VERSION,
    encode,
    immutable,
    jsonl,
    records,
    require,
    sha,
    source_hash,
)

REVIEWS = HERE / "reviews"
FREEZE = HERE / "freeze.json"
PREREG = "370fb6efaf117a305d3724d49a810ff958753d71ef4437ec22296b974e889b21"
AMENDMENT = "5397923c0fd3542ad930c01ee905b2e5051819201911c2bdf7ab20b6feab61f0"
THIRD = "61b0e07fe9dd348df1cfe993731cc1b2609ce508cfd070b4419591f21d32a387"


def plan():
    data = (HERE / "review-plan.json").read_bytes()
    require(sha(data) == AMENDMENT, "review amendment")
    return json.loads(data)


def subset(rows, name):
    settings = plan()
    excluded = set(settings["strict_exclusions"]) if name == "strict" else set()
    selected = {k: r for k, r in rows.items() if k not in excluded}
    require(
        len(selected) == settings["sizes"][name] and excluded <= rows.keys(), "scope"
    )
    return selected


def unique(items):
    require(len(dict(items)) == len(items), "duplicate JSON key")
    return dict(items)


def read_rows(path):
    docs = {}
    for line in path.read_bytes().splitlines():
        d = json.loads(line, object_pairs_hook=unique)
        require(d["case_id"] not in docs, f"duplicate case_id in {path}")
        docs[d["case_id"]] = d
    return docs


def blind(split):
    require(
        sha((HERE / "preregistered.json").read_bytes()) == PREREG, "preregistration"
    )
    manifest = json.loads((HERE / "preregistered.json").read_bytes())
    path = BLIND / f"{split}.jsonl"
    require(
        sha(path.read_bytes()) == manifest["splits"][split]["sha256"], "blind file hash"
    )
    return read_rows(path)


def verify_inputs():
    """A shared D0 helper changed during KG-07E. Never rewrite the original manifest."""
    manifest = json.loads((HERE / "preregistered.json").read_bytes())
    change = json.loads((HERE / "dependency-change.json").read_bytes())
    pins = dict(manifest["files_sha256_lf"])
    require(pins[change["file"]] == change["original_sha256_lf"], "original helper")
    pins[change["file"]] = change["current_sha256_lf"]
    for path, pin in pins.items():
        require(source_hash(path) == pin, f"source pin {path}")
    gates = json.loads((ROOT / "kg-07/plan.json").read_bytes())["d1"]
    require(gates == manifest["gates"], "D1 thresholds changed")
    for split in DESIGN["sizes"]:
        cases = sorted((r[0] for r in records(split)), key=lambda r: r["case_id"])
        data = jsonl(cases)
        require(
            sha(data) == manifest["splits"][split]["sha256"], f"{split} regeneration"
        )
        immutable(BLIND / f"{split}.jsonl", data)
        blind(split)
    prepare()


def import_labels(path, cases):
    labels = read_rows(path)
    require(
        labels.keys() == cases.keys(), f"review must cover exactly this split: {path}"
    )
    return {k: binding(cases[k], labels[k]) for k in cases}


def differences(reviews):
    first, *others = reviews.values()
    changes = {}
    for k, row in first.items():
        fields = [
            f
            for f in row
            if f != "rationale"
            and any(encode(row[f]) != encode(other[k][f]) for other in others)
        ]
        if fields:
            changes[k] = dict(
                case_id=k,
                fields=sorted(fields),
                labels={name: records[k] for name, records in reviews.items()},
            )
    return changes


def adjudicate(cases, reviews, disputes, resolutions):
    require(
        resolutions.keys() == disputes.keys(), "adjudicate all and only disputed cases"
    )
    final = dict(next(iter(reviews.values())))
    for case_id, answer in resolutions.items():
        require(
            answer.keys() == {"case_id", "method", "justification", "label"}
            and answer["method"] in ("third_review", "documented_agreement")
            and isinstance(answer["justification"], str)
            and answer["justification"].strip(),
            "adjudication method and justification required",
        )
        final[case_id] = binding(cases[case_id], answer["label"])
    return final


def load_reviews(names):
    verify_inputs()
    cases = blind("held")
    names = ["producer", *names]
    settings = plan()
    require(names == settings["passes"], "expected producer and two separate passes")
    paths = {name: REVIEWS / f"{name}.jsonl" for name in names}
    checksums = {name: sha(path.read_bytes()) for name, path in paths.items()}
    require(checksums["third"] == THIRD, "third pass changed")
    for name in ("producer", "second"):
        require(checksums[name] == settings[name + "_sha256"], "prelabels changed")
    require(len(set(checksums.values())) == len(names), "identical review bytes")
    reviewed = {name: import_labels(path, cases) for name, path in paths.items()}
    disputes = differences(reviewed)
    data = jsonl(disputes.values())
    immutable(REVIEWS / "differences.jsonl", data)
    metadata = dict(
        passes=names,
        review_sha256=checksums,
        pairs=len(cases),
        differences_sha256=sha(data),
        disputed=len(disputes),
        independent_technical_passes=len(names) - 1,
        amendment_sha256=AMENDMENT,
        strict_exclusions=settings["strict_exclusions"],
        strict_disputed=len(set(disputes) & subset(cases, "strict").keys()),
        human_passes=0,
    )
    immutable(REVIEWS / "import.json", encode(metadata) + b"\n")
    return cases, reviewed, disputes, metadata


def gold_row(case, label, kind, branch):
    q = case["query"]
    decisions = {arm: expected(case, label, arm) for arm in ("B0", "B1")}
    for result in decisions.values():
        verify(case, result, result)
    gold = decisions["B1"]
    return dict(
        case_id=case["case_id"],
        dataset_version=VERSION,
        domain=case["domain"],
        kind=kind,
        branch=branch,
        requirement=q,
        snapshot=gold["snapshot"],
        as_of=q["as_of"],
        severity="critical" if label["need_search"] else "regular",
        expected=label,
        assertion_ids=sorted({link["assertion"] for link in gold["proof"]}),
        nonliteral=nonliteral(label),
        expected_hash_in_review_order={arm: r["id"] for arm, r in decisions.items()},
    )


def source_pins():
    files = [
        "Cargo.toml",
        "Cargo.lock",
        "schemas/assessment.schema.json",
        "harness/check.py",
        "harness/knowledge_oracle.py",
        "harness/requirements.txt",
        "fixtures/generate.py",
        "kg-07/d1/dependency-change.json",
        "kg-00/plan.json",
    ]
    files.extend(
        f"harness/src/{name}.rs"
        for name in ("lib", "assess", "model", "proof", "search", "bench")
    )
    files.extend(
        "kg-07/d1/" + name
        for name in (
            "author.py",
            "audit.py",
            "adjudicate.py",
            "compare.py",
            "test_d1.py",
            "Cargo.lock",
            "Cargo.toml",
            "src/main.rs",
        )
    )
    for name in plan()["passes"][1:]:
        for path in sorted((REVIEWS / name).glob("*.py")):
            files.append(f"kg-07/d1/reviews/{name}/{path.name}")
    return {file: source_hash(file) for file in files}


def composition(gold, gates):
    rows = list(gold.values())
    counts = dict(
        pairs=len(rows),
        unsafe=sum(row["expected"]["need_search"] for row in rows),
        valid_nonliteral=sum(row["nonliteral"] for row in rows),
        categories=Counter(row["kind"] for row in rows),
        statuses=Counter(row["expected"]["status"] for row in rows),
        domains=Counter(row["domain"] for row in rows),
    )
    require(
        len(rows) >= gates["min_pairs"]
        and counts["unsafe"] >= gates["min_unsafe"]
        and counts["valid_nonliteral"] >= gates["min_valid_nonliteral"],
        "D1 composition",
    )
    return counts


def freeze():
    info = json.loads((REVIEWS / "import.json").read_bytes())
    cases, reviewed, disputes, metadata = load_reviews(info["passes"][1:])
    require(metadata == info, "review digest changed")
    path = REVIEWS / "resolutions.jsonl"
    if not disputes:
        immutable(path, b"")
    resolved = adjudicate(cases, reviewed, disputes, read_rows(path))
    allocation = {case["case_id"]: (kind, b) for case, kind, b, _ in records("held")}
    gold = {k: gold_row(case, resolved[k], *allocation[k]) for k, case in cases.items()}
    gates = json.loads((HERE / "preregistered.json").read_bytes())["gates"]
    require(
        metadata["independent_technical_passes"] >= gates["review_passes"],
        "review passes",
    )
    counts = {name: composition(subset(gold, name), gates) for name in plan()["sizes"]}
    payload = jsonl(gold.values())
    immutable(HERE / "gold.jsonl", payload)
    manifest = dict(
        preregistered=PREREG,
        reviews=metadata,
        resolutions_sha256=sha(path.read_bytes()),
        dataset_version=VERSION,
        counts=counts,
        gold_sha256=sha(payload),
        scoring_code_sha256_lf=source_pins(),
        scope="synthetic technical check only",
    )
    immutable(FREEZE, encode(manifest) + b"\n")
    return manifest


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    steps = cli.add_subparsers(dest="command", required=True)
    steps.add_parser("verify-inputs")
    steps.add_parser("import").add_argument(
        "passes", nargs="+", choices=["second", "third"]
    )
    steps.add_parser("freeze")
    args = cli.parse_args()
    if args.command == "verify-inputs":
        verify_inputs()
        print("Verified input pins, both blind exports and producer labels")
    elif args.command == "import":
        print(load_reviews(args.passes)[3])
    else:
        print(freeze()["counts"])
