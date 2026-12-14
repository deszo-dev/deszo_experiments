"""Evaluate a public D0 requirement against a fresh isolated PostgreSQL instance."""

import argparse
import json
import uuid

from fixtures.generate import (
    ROOT,
    USE,
    PROD,
    check_schema,
    encode,
    generate,
    request,
    sha,
)
from harness import isolated
from harness.check import require


def ask(args):
    data, _, _ = generate()
    q = request(
        args.company,
        args.target,
        predicate_id=args.predicate,
        predicate_version=args.version,
        scope=args.scope,
        snapshot=args.snapshot,
        minimum=args.minimum,
        parts=args.parts,
    )
    for part in args.unknown:
        require(part in args.parts, "unknown version must refer to a requested part")
        q["versions"][part] = None
    q["id"] = sha(encode(q))
    data["queries"] = [q]
    check_schema("d0", data)
    isolated.host()
    run = "exp001-kg01-" + uuid.uuid4().hex[:12]
    dest = ROOT / "runs/local" / run
    dest.mkdir(parents=True)
    payload = dest / "input.json"
    payload.write_bytes(encode(data))
    space = {"before": isolated.resources()}
    isolated.check_space(space["before"], space["before"])
    isolated.ensure_binary(run)
    isolated.execute(run, dest / "answers.json", space, payload)
    answers = json.loads((dest / "answers.json").read_bytes())[0]
    for arm in ("B0", "B1"):
        check_schema("assessment", answers[arm])
        require(answers[arm]["requirement"] == q["id"], "incorrect requirement")
    print(json.dumps(answers, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("company", type=int, help="D0 company number, e.g. 72")
    cli.add_argument("target", help="software:1c-erp, class:ERP or *")
    cli.add_argument("--predicate", default=USE)
    cli.add_argument("--version", type=int, default=1)
    cli.add_argument("--scope", default=PROD)
    cli.add_argument("--snapshot", type=int, choices=[1, 2], default=1)
    cli.add_argument("--minimum", type=int, default=1)
    cli.add_argument(
        "--parts", nargs="+", choices=["A", "A1", "A2", "B"], default=["A"]
    )
    cli.add_argument(
        "--unknown",
        nargs="+",
        default=[],
        help="unverified versions of requested parts",
    )
    ask(cli.parse_args())
