"""A9 retry with the tagged vendor's SQLite encryption settings and real external IdP."""

from collections import Counter
from importlib.metadata import version
import json
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
from lab import AS, ADMIN, UP, ROOT, D0, Lab, PROFILE, now, sha, write, local_resolver
from providers import configure
from checks import exercise, Incomplete
from run import cases, precheck, digest, inputs


class Composition(Lab):
    def call(self, method, url, **kw):
        response = super().call(method, url, **kw)
        if method == "POST" and url in (
            ADMIN + "/admin/resources",
            ADMIN + "/admin/clients",
        ):
            self.observed.setdefault("registration", []).append(response.status_code)
        return response

    def diagnostics(self):
        if not self.started:
            return
        output = self.compose(
            "logs", "--no-color", "--tail", "60", "app", check=False
        ).lower()
        # No lines retained. Only categories from the fixed vocabulary leave the process.
        self.observed["startup_markers"] = [
            term
            for term in (
                "permission denied",
                "operation not permitted",
                "read-only file system",
                "unknown field",
                "invalid configuration",
                "invalid issuer",
                "x509",
                "no such host",
                "no such file",
                "connection refused",
                "deadline exceeded",
                "unreachable",
                "oidc discovery",
                "failed to discover",
                "cannot fetch",
                "unexpected status",
                "type mismatch",
                "tls handshake",
                "issuer mismatch",
                "blocked",
                "private address",
                "not allowed",
                "required",
                "invalid length",
                "error loading",
                "open database",
                "failed to initialize",
                "encryption",
                "sqlite",
                "admin server",
                "http server",
                "fatal",
                "missing",
                "panic",
            )
            if term in output
        ]
        print("startup", self.observed["startup_markers"])


def execute():
    precheck()
    local_resolver()
    lab = Composition("A9")
    lab.results = {}
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False, parents=True)
    spec = "iam-01/composition.py"
    m = dict(
        run_id=lab.run_id,
        arm="A9",
        stage="IAM-01",
        kind="supplement",
        profile=PROFILE["revision"],
        protocol="0.1.0",
        started_utc=now(),
        hash="SHA-256, text LF",
        inputs={**inputs(), spec: digest(Path(__file__))},
        base_commit=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        budget=PROFILE["bounds"],
        host=lab.host,
        command="python " + spec,
        python=platform.python_version(),
        tools={
            k: version(k) for k in ("playwright", "requests", "PyJWT", "cryptography")
        },
        cost="Local only, no paid services. TCO not assessed.",
        configuration="harness/providers.py + iam-01/profile.json + " + spec,
        redaction="Only status, timing, fixture names and allowlisted categories. Temporary environment is discarded.",
        images=lab.images,
        observations=lab.observed,
        status="BLOCKED",
    )
    print(lab.run_id, flush=True)
    step = "configuration"
    try:
        configure(lab)
        # See v0.2.4 deploy/docker-compose.sqlite.yml. The one-use env file is
        # external to the checkout, together with the application configuration.
        env = lab.path / "aes.env"
        write(
            env,
            "AUTHPLANE_DATA_ENCRYPTION_DRIVER=aes_master\n"
            "AUTHPLANE_DATA_ENCRYPTION_KEY_ENV=AUTHPLANE_DATA_ENCRYPTION_KEY\n"
            "AUTHPLANE_DATA_ENCRYPTION_KEY=" + secrets.token_hex(32),
        )
        lab.stack["services"]["app"]["env_file"] = [env.as_posix()]
        lab.observed["data_encryption"] = "aes_master"
        step = "compose"
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        step = "discovery"
        md = lab.ready(lab.discovery, 165)
        lab.observed["discovery"] = {
            "issuer_match": md.get("issuer") == AS,
            "s256": "S256" in md.get("code_challenge_methods_supported", []),
            "authorization_response_iss": md.get(
                "authorization_response_iss_parameter_supported", False
            ),
            "jwks": bool(md.get("jwks_uri")),
        }
        if (
            lab.ready(UP + "/realms/alpha/.well-known/openid-configuration", 90)[
                "issuer"
            ]
            != UP + "/realms/alpha"
        ):
            raise Incomplete("upstream_issuer")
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
            [(f.name, f.lineno) for f in traceback.extract_tb(exc.__traceback__)[-4:]],
        )
        if step in ("compose", "discovery"):
            lab.diagnostics()
    finally:
        m["ended_utc"] = now()
        m["cleanup"] = "INCOMPLETE"
        try:
            lab.stop()
            m["cleanup"] = "verified"
        finally:
            rows = [
                dict(
                    id=c["id"],
                    profile=c["profiles"][0],
                    **lab.results.get(
                        c["id"],
                        dict(
                            verdict="BLOCKED",
                            reason=m.get("blocker", "prerequisite_missing"),
                        ),
                    ),
                )
                for c in cases()
            ]
            m["counts"] = dict(Counter(c["verdict"] for c in rows))
            write(folder / "cases.json", rows)
            m["evidence"] = {
                "path": "cases.json",
                "sha256": digest(folder / "cases.json"),
            }
            m["finished_utc"] = now()
            write(folder / "manifest.json", m)
            print(m["status"], m["counts"], m["cleanup"], flush=True)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    sys.exit(execute())
