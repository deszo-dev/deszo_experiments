"""Focused Logto I05 repeat. Read the sessions response envelope, one actor per action."""

from importlib.metadata import version
import json
from pathlib import Path
import platform
import secrets
import subprocess
import sys
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
from lab import ROOT, D0, RS, PROFILE, Lab, local_resolver, now, sha, write
from checks import Flow, Incomplete, Suite, status, require, token_json
from run import precheck, inputs, digest
from providers import configure
from setup_clients import prepare
from scenarios import Cases, denied


def transition(s, mode, actor, row):
    client = s.lab.clients["web"]
    f = s.login(Flow(s, "web"), actor=actor)
    tokens = token_json(f.exchange())
    sub = s.verify(tokens["id_token"], client, f.nonce)["sub"]
    require(
        s.verify(tokens["access_token"], RS)["sub"] == sub
        and tokens.get("refresh_token"),
        "initial_grant",
    )
    user = "users/" + quote(sub, safe="")

    def sessions():
        response = s.manage("GET", user + "/sessions")
        require(response.status_code == 200, "session_list")
        return [
            v["payload"]
            for v in response.json()["sessions"]
            if v["payload"]["accountId"] == sub
        ]

    before = sessions()
    row["before"] = len(before)
    require(len(before) == 1, "initial_session_count")
    current = before[0]
    row["linked_grant"] = client in current.get("authorizations", {})
    if mode == "logout":
        target = (
            user
            + "/sessions/"
            + quote(current["uid"], safe="")
            + "?revokeGrantsTarget=all"
        )
        r = s.manage("DELETE", target)
    elif mode == "consent":
        grant = current.get("authorizations", {}).get(client, {}).get("grantId")
        require(grant, "grant_reference_missing")
        r = s.manage("DELETE", user + "/grants/" + quote(grant, safe=""))
    elif mode == "reset":
        r = s.manage(
            "PATCH", user + "/password", {"password": "Lab!4" + secrets.token_hex(22)}
        )
    else:
        r = s.manage("PATCH", user + "/is-suspended", {"isSuspended": True})
    row["change"] = r.status_code
    require(r.status_code in (200, 204), "action_unconfirmed")
    after = sessions()
    row["after"] = len(after)
    response = s.token(
        "web",
        grant_type="refresh_token",
        refresh_token=tokens["refresh_token"],
        resource=RS,
    )
    row["refresh"] = status(response)
    row["issued"] = bool(token_json(response).get("access_token"))
    row["refused"] = denied(response)
    if row["issued"]:
        require(
            s.verify(response.json()["access_token"], RS)["sub"] == sub,
            "unexpected_subject",
        )


def check(t, k):
    rows = {}
    for n, mode in enumerate(["logout", "consent", "reset", "disable"], 1):
        row = rows[mode] = {}
        try:
            transition(t.s, mode, "u" + str(n), row)
        except Exception as exc:
            row["reason"] = (
                str(exc) if isinstance(exc, Incomplete) else type(exc).__name__
            )
    mandatory = [rows[m] for m in ("logout", "consent", "disable")]
    failed = any(v.get("issued") for v in mandatory)
    ok = (
        all("reason" not in v for v in rows.values())
        and rows["logout"].get("after") == 0
        and all(v.get("refused") for v in mandatory)
    )
    t.record(
        k,
        False if failed else True if ok else "BLOCKED",
        transitions=rows,
        logout_target="all",
        reset="observation_only_per_product_policy",
    )


def execute():
    precheck()
    local_resolver()
    lab = Lab("A5")
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False, parents=True)
    script = "iam-01/sessions.py"
    m = dict(
        run_id=lab.run_id,
        arm=lab.arm,
        stage="IAM-01",
        kind="supplement",
        focus="I05",
        profile=PROFILE["revision"],
        protocol="0.1.0",
        started_utc=now(),
        status="BLOCKED",
        hash="SHA-256, text LF",
        inputs={**inputs(), script: digest(Path(__file__))},
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        command="python " + script,
        base_commit=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        host=lab.host,
        budget=PROFILE["bounds"],
        images=lab.images,
        observations=lab.observed,
        python=platform.python_version(),
        tools={
            k: version(k) for k in ("playwright", "requests", "PyJWT", "cryptography")
        },
        cost="Local, no paid services. TCO not assessed.",
        configuration="harness/providers.py + iam-01/profile.json + " + script,
        redaction="Only statuses, counts, action names, and flags. No raw replies, user or session identifiers.",
    )
    lab.results = {}
    print(lab.run_id, flush=True)
    try:
        configure(lab)
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        md = lab.ready(lab.discovery, 240)
        lab.observed["discovery"] = {"issuer_match": md.get("issuer") == lab.issuer}
        with Suite(lab, md) as s:
            require(prepare(s) == "configured", "logto_clients")
            t = Cases(s)
            t.check("I05", lambda k: check(t, k))
        m["status"] = "EXECUTED"
    except Exception as exc:
        m["blocker"] = str(exc) if isinstance(exc, Incomplete) else type(exc).__name__
        print(m["blocker"], flush=True)
    finally:
        m["ended_utc"] = now()
        lab.stop()
        m["cleanup"] = "verified"
        row = dict(
            id="I05",
            profile="P1",
            **lab.results.get(
                "I05", dict(verdict="BLOCKED", reason=m.get("blocker", "missing"))
            ),
        )
        write(folder / "cases.json", [row])
        m["counts"] = {row["verdict"]: 1}
        m["evidence"] = {"path": "cases.json", "sha256": digest(folder / "cases.json")}
        m["finished_utc"] = now()
        write(folder / "manifest.json", m)
        print(m["status"], m["counts"], flush=True)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    sys.exit(execute())
