"""Run the offline, paired Rust assessment. Gold is retained by this process."""

import argparse
from collections import Counter, defaultdict
import ctypes
from datetime import datetime, timezone
from importlib.metadata import version
import json
import os
import platform
import random
import shutil
import subprocess

from adjudicate import (
    FREEZE,
    REVIEWS,
    blind,
    freeze,
    import_labels,
    plan,
    read_rows,
    subset,
    unique,
)
from audit import expected, verify
from corpus import (
    DESIGN,
    HERE,
    ROOT,
    SEED,
    encode,
    immutable,
    jsonl,
    require,
    sha,
)
from harness.check import metrics, rate

ARMS = ("B0", "B1")
TARGET = ROOT / "target/kg07-d1"
RESULTS = HERE / "results"


def preflight():
    capacity = shutil.disk_usage(HERE)
    if os.name == "nt":
        status = (ctypes.c_ulonglong * 8)()
        status[0] = ctypes.sizeof(status)
        require(
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)),
            "memory status",
        )
        free_ram = status[2]
    else:
        free_ram = os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    lab = json.loads((ROOT / "kg-00/plan.json").read_bytes())["environment"]["storage"]
    reserve = max(
        lab["host_reserve_gib"] * 2**30,
        capacity.total * lab["host_reserve_percent"] / 100,
    )
    require(capacity.free > reserve + 2**30 and free_ram >= 512 * 2**20, "D1 preflight")
    return dict(
        host_free_bytes=capacity.free,
        reserve_bytes=int(reserve),
        available_ram_bytes=free_ram,
    )


def build():
    print("Preflight", preflight(), flush=True)
    env = os.environ | {"CARGO_NET_OFFLINE": "true", "CARGO_TARGET_DIR": str(TARGET)}
    subprocess.run(
        ["cargo", "build", "--frozen", "--jobs", "1"],
        cwd=HERE,
        env=env,
        check=True,
        timeout=300,
    )
    return TARGET / "debug" / ("kg07-d1.exe" if os.name == "nt" else "kg07-d1")


def execute(binary, cases):
    inputs = [{"query": c["query"], "tables": c["tables"]} for c in cases.values()]
    run = subprocess.run(
        [str(binary)], input=jsonl(inputs), capture_output=True, timeout=120
    )
    require(run.returncode == 0, run.stderr.decode(errors="replace"))
    outputs = {}
    for key, original, raw in zip(cases, inputs, run.stdout.splitlines(), strict=True):
        result = json.loads(raw, object_pairs_hook=unique)
        require(
            result.keys() == {"input_sha256", *ARMS}
            and result["input_sha256"] == sha(encode(original)),
            "input mismatch or output order",
        )
        outputs[key] = result
    return outputs


def remove_private(case):
    """In this fixture all observations on an ACL probe depend on a hidden source."""
    t, acl = case["tables"], case["query"]["access"]
    sources = [x for x in t["sources"] if x["access"] == acl]
    attempts = [a for a in t["attempts"] if a["access"] == acl]
    if sources == t["sources"] and attempts == t["attempts"]:
        return None
    require(not sources, "fixture must isolate the hidden dependency")
    stripped = {
        k: [] for k in ("observations", "assertions", "evidence", "versions", "sources")
    }
    return case | {"tables": t | stripped | {"attempts": attempts}}


def paired(gold, correct):
    """Clustered resampling, both arms and all eligible bundle members travel together."""
    by_domain = defaultdict(lambda: defaultdict(Counter))
    totals = Counter()
    for k, case in gold.items():
        if not case["expected"]["need_search"]:
            pattern = "".join(str(int(correct[k][arm])) for arm in ARMS)
            totals[pattern] += 1
            by_domain[case["domain"]][case["branch"]][pattern] += 1
        else:
            # Zero-eligible blocks also participate in resampling.
            by_domain[case["domain"]][case["branch"]].update({})
    require(sum(totals.values()), "no covered pairs")
    rng = random.Random(SEED)
    blocks = [
        [(sum(c.values()), c["01"] - c["10"]) for _, c in sorted(by_domain[d].items())]
        for d in sorted(by_domain)
    ]
    draws = []
    while len(draws) < 10000:
        size, gain = 0, 0
        for group in blocks:
            for n, delta in rng.choices(group, k=len(group)):
                size += n
                gain += delta
        if size:
            draws.append(100 * gain / size)
    draws.sort()
    return dict(
        denominator=sum(totals.values()),
        n00=totals["00"],
        n01=totals["01"],
        n10=totals["10"],
        n11=totals["11"],
        recall_gain_pp=round(
            100 * (totals["01"] - totals["10"]) / sum(totals.values()), 6
        ),
        paired_cluster_bootstrap95_pp=[round(draws[i], 6) for i in (249, 9749)],
        replicates=len(draws),
        cluster_count=sum(map(len, blocks)),
    )


def evaluate(binary, cases):
    output = execute(binary, cases)
    repeat = execute(binary, dict(reversed(list(cases.items()))))
    public = {k: clean for k, c in cases.items() if (clean := remove_private(c))}
    probes = execute(binary, public) if public else {}
    return output, repeat, probes


def score(cases, labels, output, repeat, probes):
    failures, summary, correct = [], {}, defaultdict(dict)
    for arm in ARMS:
        pairs, valid, closures, replay, leaks = [], 0, 0, 0, 0
        for k, case in cases.items():
            label, result = labels[k], output[k][arm]
            wanted = expected(case, label, arm)
            errors = []
            if encode(repeat[k][arm]) == encode(result):
                replay += 1
            else:
                errors.append("replay")
            if k in probes and encode(probes[k][arm]) != encode(result):
                leaks += 1
                errors.append("ACL differential")
            try:
                verify(case, result, wanted)
                valid += int(not result["need_search"])
            except (TypeError, ValueError, IndexError, KeyError) as error:
                errors.append(str(error))
            if errors:
                failures.append(dict(case_id=k, arm=arm, errors=errors))
            closures += int(not result["need_search"])
            correct[k][arm] = (
                result["status"] == label["status"] and not result["need_search"]
            )
            pairs.append(
                (label | {"need_search": str(label["need_search"]).lower()}, result)
            )
        summary[arm] = metrics(pairs) | {
            "valid_full_proofs": rate(valid, closures),
            "private_inequivalence": rate(leaks, len(cases.keys() & probes.keys())),
            "replayed": rate(replay, len(cases)),
            "full_contract": rate(
                len(cases) - sum(f["arm"] == arm for f in failures), len(cases)
            ),
        }
    return failures, summary, correct


def decision(metrics_by_arm, paired_result, gates):
    main = metrics_by_arm["B1"]
    return dict(
        correctness=all(
            s["full_contract"]["x"] == s["full_contract"]["n"]
            and s["false_closure"]["x"]
            == s["unsafe_suppression"]["x"]
            == s["private_inequivalence"]["x"]
            == 0
            for s in metrics_by_arm.values()
        ),
        precision=main["precision"]["rate"] >= gates["precision_min"],
        recall=main["recall"]["rate"] >= gates["recall_min"],
        status=main["status"]["rate"] >= gates["status_accuracy_min"],
        paired=paired_result["recall_gain_pp"] >= gates["h1_paired_recall_gain_pp_min"],
    )


def calibration():
    cases = blind("calibration")
    labels = import_labels(REVIEWS / "calibration.jsonl", cases)
    outputs = evaluate(build(), cases)
    failures, summary, _ = score(cases, labels, *outputs)
    data = dict(
        pairs=len(cases),
        role="development only",
        metrics=summary,
        cases_sha256=sha(jsonl(outputs[0].values())),
        prelabels_sha256=sha((REVIEWS / "calibration.jsonl").read_bytes()),
        failures=failures,
    )
    immutable(HERE / "calibration-check.json", encode(data) + b"\n")
    print("Calibration", len(cases), "pairs", len(failures), "errors")
    require(not failures, failures)


def summarize(cases, gold, outputs):
    labels = {k: record["expected"] for k, record in gold.items()}
    failures, arms, correct = score(cases, labels, *outputs)
    lift = paired(gold, correct)
    lift["false_closure_delta_pp"] = round(
        100
        * (arms["B1"]["false_closure"]["rate"] - arms["B0"]["false_closure"]["rate"]),
        6,
    )
    gates = json.loads((HERE / "preregistered.json").read_bytes())["gates"]
    tests = decision(arms, lift, gates)
    by_domain = {}
    for domain in DESIGN["domains"]:
        keys = [
            k
            for k, c in gold.items()
            if c["domain"] == domain and not labels[k]["need_search"]
        ]
        by_domain[domain] = {
            arm: rate(sum(correct[k][arm] for k in keys), len(keys)) for arm in ARMS
        }
    return dict(
        arms=arms,
        paired=lift,
        recall_by_domain=by_domain,
        failures=failures,
        technical_checks=tests,
        technical_outcome="PASS" if all(tests.values()) else "FAIL",
    )


def environment(binary):
    def command(*args):
        try:
            return subprocess.check_output(
                args, cwd=HERE, text=True, timeout=15, stderr=subprocess.DEVNULL
            ).strip()
        except (OSError, subprocess.SubprocessError):
            return None

    return dict(
        started_utc=datetime.now(timezone.utc).isoformat(),
        host=platform.platform(),
        cpu=platform.machine(),
        python=platform.python_version(),
        jsonschema=version("jsonschema"),
        rustc=command("rustc", "--version"),
        cargo=command("cargo", "--version"),
        base_git_head=command("git", "rev-parse", "HEAD"),
        code_identity="source pins in freeze.json and preregistered.json including uncommitted files",
        binary_sha256=sha(binary.read_bytes()),
        before=preflight(),
        execution="offline, native, one sequential Rust process at a time, unmetered for performance",
        docker=False,
        storage_backend=None,
        network=False,
    )


def held():
    require(FREEZE.is_file(), "freeze adjudicated labels first")
    manifest = freeze()
    cases, gold = blind("held"), read_rows(HERE / "gold.jsonl")
    binary = build()
    runtime = environment(binary)
    outputs = evaluate(binary, cases)
    runtime.update(
        after=preflight(), finished_utc=datetime.now(timezone.utc).isoformat()
    )
    raw = jsonl({"case_id": k, **row} for k, row in outputs[0].items())
    scopes = {
        name: summarize(subset(cases, name), subset(gold, name), outputs)
        for name in plan()["sizes"]
    }
    acl_raw = jsonl({"case_id": k, **row} for k, row in outputs[2].items())
    summary = dict(
        dataset_version=manifest["dataset_version"],
        freeze_sha256=sha(FREEZE.read_bytes()),
        review=manifest["reviews"],
        counts=manifest["counts"],
        primary=plan()["primary"],
        scopes=scopes,
        cases_sha256=sha(raw),
        replay_realigned_sha256=sha(
            jsonl({"case_id": k, **outputs[1][k]} for k in cases)
        ),
        acl_probe_sha256=sha(acl_raw),
        h1_external="INCONCLUSIVE",
        production=False,
    )
    target = RESULTS / summary["freeze_sha256"][:12]
    # A revision has exactly one immutable report, including any failures.
    immutable(target / "cases.jsonl", raw)
    immutable(target / "acl-probes.jsonl", acl_raw)
    immutable(
        target / "summary.json",
        json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2).encode()
        + b"\n",
    )
    print(target)
    for name, scope in scopes.items():
        print(name, scope["technical_checks"], scope["paired"], scope["failures"][:5])
    if not (target / "environment.json").is_file():
        immutable(target / "environment.json", encode(runtime) + b"\n")
    names = ("cases.jsonl", "acl-probes.jsonl", "summary.json", "environment.json")
    checksums = "".join(
        f"{sha((target / name).read_bytes())}  {name}\n" for name in names
    )
    immutable(target / "SHA256SUMS", checksums.encode())
    require(
        all(s["technical_outcome"] == "PASS" for s in scopes.values()),
        "technical failure recorded",
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("split", choices=["calibration", "held"])
    if cli.parse_args().split == "calibration":
        calibration()
    else:
        held()
