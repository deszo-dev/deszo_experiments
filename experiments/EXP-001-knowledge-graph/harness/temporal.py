"""Validate the independent history corpus. The former kg-exp may be replayed as a control."""

import argparse
import json
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from jsonschema import Draft202012Validator
from fixtures.generate import ROOT, encode, sha
from fixtures.history import build
from harness import isolated
from harness.check import assessment, digest, require, metrics
from harness.adversarial import expectation


def validate(data, gold, pairs, *, control=False):
    schema = json.loads((ROOT / "schemas/assessment.schema.json").read_bytes())
    validator = Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    )
    index = {name: {r["id"]: r for r in rows} for name, rows in data["tables"].items()}
    results, stats = [], {}
    for q, g, pair in zip(data["queries"], gold, pairs, strict=True):
        require(set(pair) in ({"B0", "B1"}, {"B2"}, {"B3"}, {"B4"}), "arms")
        for arm, a in pair.items():
            row, binding = expectation(g, "B0" if arm == "B0" else "B1")
            row["step"] = binding["step"] = f"K{q['snapshot']}"
            validator.validate(a)
            stats.setdefault(arm, []).append((row, a))
            try:
                assessment(a, row, binding, q, index, arm)
                match = True
            except ValueError as error:
                if not control:
                    raise ValueError(f"{g['name']}/{arm}: {error}") from error
                match = False
            results.append(
                dict(
                    **({"proof": a["proof"]} if not match else {}),
                    case=g["name"],
                    arm=arm,
                    id=a["id"],
                    status=a["status"],
                    reason=a["reason"],
                    dispatch=a["dispatch"],
                    expected=row["status"],
                    match=match,
                    observations=[x["observation"] for x in a["proof"]],
                )
            )
    return results, {arm: metrics(rows) for arm, rows in stats.items()}


def postgres(run, work, data, *, control=False):
    payload = work / "history.json"
    payload.write_bytes(encode(data))
    space = {"before": isolated.resources()}
    isolated.check_space(space["before"], space["before"])
    raw = work / "answers.json"
    isolated.execute(run, raw, space, payload, mode="assess" if control else "history")
    space["after"] = isolated.resources()
    isolated.check_space(space["before"], space["after"])
    return json.loads(raw.read_bytes()), space


def control_report(run, work, out, binary):
    original = json.loads(
        (ROOT / "runs/exp001-kg01-6f457d159011/run.json").read_bytes()
    )
    require(binary == original["binary_sha256"], "control binary differs from KG-01")
    data, gold = build()
    require((work / "history.json").read_bytes() == encode(data), "input mismatch")
    pairs = json.loads((work / "answers.json").read_bytes())
    cases, stats = validate(data, gold, pairs, control=True)
    out.mkdir()
    (out / "cases.jsonl").write_bytes(b"".join(encode(c) + b"\n" for c in cases))
    from harness.run import save

    save(
        out / "run.json",
        dict(
            run=run,
            mode="historical regression control",
            commit=original["commit"],
            binary_sha256=binary,
            input_sha256=digest(data),
            bindings_sha256=digest(gold),
            answers_sha256=digest(pairs),
            metrics=stats,
            first_query=data["queries"][0],
            first_answer=pairs[0]["B1"],
            cases_sha256=sha((out / "cases.jsonl").read_bytes()),
        ),
    )
    print(out.relative_to(ROOT))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control-binary", type=Path, required=True)
    path = parser.parse_args().control_binary.resolve()
    binary = sha(path.read_bytes())
    original = json.loads(
        (ROOT / "runs/exp001-kg01-6f457d159011/run.json").read_bytes()
    )
    require(binary == original["binary_sha256"], "expected the KG-01 control binary")
    isolated.host()
    isolated.BINARY = path
    run = "exp001-kg01-" + uuid.uuid4().hex[:12]
    work = ROOT / "runs/local" / run
    work.mkdir(parents=True)
    postgres(run, work, build()[0], control=True)
    control_report(run, work, work / "report", binary)
