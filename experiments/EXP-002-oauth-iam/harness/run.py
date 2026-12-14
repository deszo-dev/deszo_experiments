"""Usage from EXP-002: python harness/run.py A1. Never print response bodies or headers."""

import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import traceback
from importlib.metadata import version

from lab import Lab, ROOT, PROFILE, D0, UP, local_resolver, now, sha, write
from providers import configure
from checks import exercise, Incomplete


def digest(path):
    return sha(path.read_bytes().replace(b"\r\n", b"\n"))


def inputs():
    return {
        p.relative_to(ROOT).as_posix(): digest(p)
        for p in sorted(
            [
                ROOT / "PROTOCOL.md",
                ROOT / "reports/IAM-00-review.md",
                *(ROOT / "iam-00").glob("*.*"),
                *(ROOT / "iam-01").glob("*.json"),
                *(ROOT / "harness").glob("*.py"),
                ROOT / "harness/requirements.txt",
            ]
        )
    }


def precheck():
    data = json.loads((ROOT / "iam-00/MANIFEST.json").read_bytes())
    if data["revision"] != PROFILE["base_revision"]:
        raise RuntimeError("wrong_input_revision")
    expected = {
        Path(k).relative_to("experiments/EXP-002-oauth-iam"): v
        for k, v in data["artifact_git_blobs"].items()
    }
    expected[Path("PROTOCOL.md")] = data["protocol_git_blob_sha"]
    for p, oid in expected.items():
        actual = subprocess.check_output(
            ["git", "hash-object", "--", str(p)], cwd=ROOT, text=True
        ).strip()
        if oid != actual:
            raise RuntimeError("input_drift")


def cases():
    return [
        c
        for c in json.loads((ROOT / "iam-00/CASES.json").read_bytes())["cases"]
        if set(c["profiles"]).intersection(PROFILE["profiles"])
    ]


def execute(arm):
    precheck()
    local_resolver()
    lab = Lab(arm)
    lab.results = {}
    evidence = ROOT / "runs" / lab.run_id
    evidence.mkdir(exist_ok=False, parents=True)
    m = dict(
        run_id=lab.run_id,
        started_utc=now(),
        stage="IAM-01",
        arm=arm,
        profile=PROFILE["revision"],
        protocol="0.1.0",
        inputs=inputs(),
        hash="SHA-256, text LF",
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        base_commit=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        host=lab.host,
        command="python harness/run.py " + arm,
        python=platform.python_version(),
        tools={
            k: version(k) for k in ("playwright", "requests", "PyJWT", "cryptography")
        },
        redaction="Allowlisted statuses, durations, counters and logical labels. No HTTP bodies, browser traces, user IDs, credential values or raw server logs.",
        cost="No paid services. TCO not measured.",
        images=lab.images,
        configuration="harness/providers.py + iam-01/profile.json",
        observations=lab.observed,
        budget=PROFILE["bounds"],
        status="BLOCKED",
    )
    step = "configuration"
    print(lab.run_id, flush=True)
    try:
        configure(lab)
        step = "compose"
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        step = "discovery"
        md = lab.ready(lab.discovery, 240)
        lab.observed["discovery"] = {
            "issuer_match": md.get("issuer") == lab.issuer,
            "s256": "S256" in md.get("code_challenge_methods_supported", []),
            "authorization_response_iss": md.get(
                "authorization_response_iss_parameter_supported", False
            ),
            "jwks": bool(md.get("jwks_uri")),
        }
        if lab.has_idp:
            step = "upstream"
            if (
                lab.ready(UP + "/realms/alpha/.well-known/openid-configuration", 150)[
                    "issuer"
                ]
                != UP + "/realms/alpha"
            ):
                raise Incomplete("upstream_discovery")
        step = "client"
        print("ready", now(), flush=True)
        exercise(lab, md)
        m["status"] = "EXECUTED"
    except Exception as exc:
        reason = type(exc).__name__
        if isinstance(exc, (Incomplete, RuntimeError)) and re.fullmatch(
            "[a-zA-Z0-9_/-]{1,72}", str(exc)
        ):
            reason = str(exc)
        m["blocker"] = step + "_" + reason
        print(
            m["blocker"],
            [
                (Path(f.filename).name, f.lineno)
                for f in traceback.extract_tb(exc.__traceback__)[-4:]
            ],
            flush=True,
        )
    finally:
        m["ended_utc"] = now()
        m["cleanup"] = "INCOMPLETE"
        try:
            lab.stop()
            m["cleanup"] = "verified"
        finally:
            rows = []
            for c in cases():
                item = lab.results.get(
                    c["id"],
                    {
                        "verdict": "BLOCKED",
                        "reason": m.get("blocker", "prerequisite_missing"),
                    },
                )
                rows.append(dict(id=c["id"], profile=c["profiles"][0], **item))
            m["counts"] = dict(Counter(c["verdict"] for c in rows))
            write(evidence / "cases.json", rows)
            m["evidence"] = {
                "path": "cases.json",
                "sha256": digest(evidence / "cases.json"),
            }
            m["finished_utc"] = now()
            write(evidence / "manifest.json", m)
            print(m["status"], m["counts"], m["cleanup"], flush=True)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("arm", choices=PROFILE["arms"])
    sys.exit(execute(parser.parse_args().arm))
