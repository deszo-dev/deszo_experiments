"""Protocol metrics on the independently reconstructed state of each KG-07D arm."""

from collections import Counter

from common import digest, read, require, sha
from economics import rate


def assess(expected, observed, stage):
    """Measure one assessment per requirement. A HOLD does not close a knowledge gap."""
    pairs = [(r[stage], a[stage]) for r, a in zip(expected, observed, strict=True)]
    require(pairs, "empty assessment")
    matrix = Counter()
    valid = closed = eligible = unsafe = invalid = 0
    for gold, answer in pairs:
        require(gold["requirement"] == answer["requirement"], "quality alignment")
        matrix[gold["status"], answer["status"]] += 1
        positive = not gold["need_search"]
        accepts = not answer["need_search"]
        eligible += positive
        closed += accepts
        unsafe += accepts and not positive
        valid += accepts and positive and gold["status"] == answer["status"]
        # For the closed existential profile every admissible proof must have
        # witnesses. Exact proof selection is part of the KG-07D contract.
        invalid += accepts and (
            not answer["proof"]
            or not positive
            or any(answer[key] != gold[key] for key in ("proof", "edges", "rules"))
        )
    total = len(pairs)
    return dict(
        false_closure=rate(unsafe, total - eligible),
        precision=rate(valid, closed),
        recall=rate(valid, eligible),
        status_accuracy=rate(sum(n for (x, y), n in matrix.items() if x == y), total),
        confusion=[[x, y, n] for (x, y), n in sorted(matrix.items())],
        proof_validity=rate(closed - invalid, closed),
        invalid_proofs=rate(invalid, closed),
    )


def score(expected, observed):
    required = [
        a
        for r, a in zip(expected, observed, strict=True)
        if r["prior"]["dispatch"] == "SEND_A"
    ]
    return dict(
        prior=assess(expected, observed, "prior"),
        after=assess(expected, observed, "after"),
        unsafe_suppression=rate(
            sum(a["prior"]["dispatch"] != "SEND_A" for a in required), len(required)
        ),
        prior_holds=sum(r["prior"]["dispatch"].startswith("HOLD") for r in expected),
        prior_deferred=sum(
            r["prior"]["dispatch"].startswith("DEFER") for r in expected
        ),
    )


def package(profiles):
    return dict(
        scope="independent technical reference for each arm and snapshot",
        unit="requirement",
        trials_counted=1,
        knowledge="need_search=false",
        human_adjudication=False,
        profiles=profiles,
    )


def historical_digest(files):
    """Reproduce the *original* release only. Do not use these two denominators for scoring."""
    original = files.copy()
    original.pop("quality.json")
    counts = {}
    for arm, row in original["checks.json"]["counts"].items():
        old = row.copy()
        # The published fields used the number closed and number of witnesses.
        old["false_final_closures"] = rate(
            old["false_final_closures"]["n"], old["invalid_final_proofs"]["denominator"]
        )
        old["invalid_final_proofs"] = old.pop("invalid_final_witnesses")
        counts[arm] = old
    original["checks.json"] = original["checks.json"] | dict(counts=counts)
    return digest(original)


def verify_supplement(parent_folder, manifest, report):
    parent = read(parent_folder / "run.json")
    metrics = read(parent_folder / "metrics.json")
    require(
        manifest["status"] == "CORRECTED_DENOMINATORS"
        and manifest["inputs"]["parent_manifest"]
        == sha((parent_folder / "run.json").read_bytes())
        and manifest["inputs"]["output"] == parent["output_sha256"]
        and manifest["candidate_set"] == parent["candidate_set"]
        and manifest["requirements"] == parent["requirements"]
        and manifest["receipts"]["quality"] == digest(report)
        and manifest["run"] == "quality-" + digest(report)[:12],
        "quality provenance",
    )
    profiles = report["profiles"]
    require(
        package(profiles) == report and set(profiles) == set(metrics),
        "quality profiles",
    )
    for profile, arms in profiles.items():
        branches = metrics[profile]["branches"]
        require(set(arms) == set(branches), "quality arms")
        for arm, q in arms.items():
            b = branches[arm]
            n = b["requirements"]
            require(
                q["prior_holds"] == b["holds"]
                and q["prior_deferred"] == b["deferred"]
                and q["unsafe_suppression"] == rate(0, b["sent"]),
                "mandatory dispatch",
            )
            for stage, key in (("prior", "initial_state"), ("after", "ending_state")):
                states = b[key]
                closed = states.get("SATISFIED", 0) + states.get("EXPLICIT_NEGATIVE", 0)
                # An unequal reference blocks publication in independent.verify.
                # The public checks below reconcile the denominator with the
                # sealed state table, including the all-missing case.
                expected = dict(
                    false_closure=rate(0, n - closed),
                    invalid_proofs=rate(0, closed),
                    precision=rate(closed, closed),
                    recall=rate(closed, closed),
                    proof_validity=rate(closed, closed),
                    status_accuracy=rate(n, n),
                    confusion=[[key, key, v] for key, v in sorted(states.items())],
                )
                require(
                    n == sum(states.values()) and q[stage] == expected,
                    "quality denominators",
                )
