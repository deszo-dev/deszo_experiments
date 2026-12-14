"""Reserve A10, used only after the local A9 composition was blocked before discovery."""

from collections import Counter
from importlib.metadata import version
from pathlib import Path
import json
import platform
import re
import subprocess
import sys
import traceback
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "harness"))
from lab import (
    AS,
    D0,
    IMAGES,
    NATIVE,
    PROFILE,
    ROOT,
    WEB,
    Lab,
    local_resolver,
    now,
    sha,
    write,
)
from run import cases, inputs, digest, precheck
from checks import Suite, Incomplete, require, status
from scenarios import Cases

HERE = Path(__file__).resolve().parent


def setup(lab):
    IMAGES["A10"] = json.loads((HERE / "lock.json").read_bytes())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = serialization.Encoding.PEM
    files = {
        "private": key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode(),
        "public": key.public_key()
        .public_bytes(pem, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode(),
        "admin": lab.secrets["admin"],
        "aes": lab.secrets["session"],
        "web": lab.secrets["web"],
    }
    # The default lab passwords exceed this build's signup length limit.
    for actor in lab.users:
        lab.users[actor] = lab.users[actor][:26]
    lab.discovery = AS + "/.well-known/openid-configuration"
    lab.resource = True
    lab.scope = "openid offline_access research:read"
    lab.observed["offline_access_requested"] = True
    for name, value in files.items():
        write(lab.path / name, value)
    # The official binary is CLI-only. Mount fresh input files so no literal values
    # are placed in the Compose command, shell history, reports or version control.
    cmd = [
        "exec /authorizer/authorizer",
        "--url=" + AS,
        "--database-type=sqlite",
        "--database-url=/authorizer/data/data.db",
        "--client-id=" + lab.clients["web"],
        '--client-secret="$(cat /run/web)"',
        '--admin-secret="$(cat /run/admin)"',
        '--encryption-key="$(cat /run/aes)"',
        "--jwt-type=RS256",
        '--jwt-private-key="$(cat /run/private)"',
        '--jwt-public-key="$(cat /run/public)"',
        "--oauth2-1-strict=true",
        "--enable-dynamic-client-registration=true",
        "--redirect-uris=" + WEB,
        "--allowed-origins="
        + AS
        + ","
        + WEB.rsplit("/", 1)[0]
        + ",http://127.0.0.1:8765",
        "--refresh-token-expires-in=86400",
    ]
    write(lab.path / "boot", "set -eu\n" + " ".join(cmd))
    lab.service(
        "app",
        "A10",
        3.74,
        3840,
        entrypoint=["/bin/sh", "/run/boot"],
        volumes=[lab.volume("data", "/authorizer/data")]
        + [lab.mount(k, "/run/" + k) for k in [*files, "boot"]],
    )


class Browser(Suite):
    def signin(self, page, flow, actor):
        obs = self.lab.observed
        address = page.locator(
            "input[type=email],input[name=email],input[autocomplete=username]"
        ).first
        try:
            address.wait_for(timeout=5000)
        except Exception:
            obs["login_form"] = "not_observed"
            txt = page.locator("body").inner_text().lower()
            obs["screen_categories"] = [
                k
                for k in (
                    "scope",
                    "redirect",
                    "unauthorized",
                    "invalid",
                    "sign in",
                    "login",
                    "client",
                    "resource",
                    "unsupported",
                )
                if k in txt
            ]
            raise Incomplete("login_form_unavailable") from None
        obs["login_form"] = "email"
        address.fill(actor + "@example.test")
        pw = page.locator("input[type=password]:visible").first
        if not pw.count():
            address.press("Enter")
        pw.fill(self.lab.users[actor])
        pw.press("Enter")
        # Follow the stock optional enrolment prompt for first-party synthetic accounts.
        # No global MFA flags are changed.
        optional = page.get_by_role("button", name="Skip for now", exact=True)
        if not flow.callback:
            try:
                optional.wait_for(timeout=1400)
                optional.click()
                obs["optional_mfa_setup"] = "deferred_in_ui"
            except Exception:
                pass
        if not flow.callback:
            try:
                page.wait_for_url("**/done", timeout=1800)
            except Exception:
                consent = page.get_by_role(
                    "button", name=re.compile("allow|approve|consent|authorize", re.I)
                )
                if consent.count():
                    consent.first.click()
                else:
                    obs["after_login"] = "no_consent_or_callback"

    def token(self, client, **data):
        if data.get("grant_type") == "password":
            data["username"] = "u1@example.test"
        return super().token(client, **data)


def provision(s):
    lab = s.lab
    meta = lab.observed
    reg = s.md.get("registration_endpoint", AS + "/oauth/register")
    require(reg == AS + "/oauth/register", "unexpected_registration_origin")
    d = lab.call(
        "POST",
        reg,
        json=dict(
            client_name="Lab Native",
            redirect_uris=[NATIVE],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="none",
        ),
    )
    meta["registration"] = status(d)
    if d.status_code in (200, 201) and d.json().get("client_id"):
        require(
            d.json().get("token_endpoint_auth_method", "none") == "none"
            and not d.json().get("client_secret"),
            "public_registration_mismatch",
        )
        lab.clients["native"] = d.json()["client_id"]
        meta["native_ready"] = True
    query = 'mutation { _create_client(params: {name:"LabService",description:"lab",allowed_scopes:["research:read"]}) { client { client_id } client_secret } }'
    m = lab.call(
        "POST",
        AS + "/graphql",
        headers={"x-authorizer-admin-secret": lab.secrets["admin"], "Origin": AS},
        json={"query": query},
    )
    meta["service_create"] = m.status_code
    record = (m.json().get("data") or {}).get("_create_client") if m.ok else None
    if record and record.get("client_secret"):
        lab.clients["svc"] = record["client"]["client_id"]
        lab.secrets["svc"] = record["client_secret"]
        meta["service_ready"] = True
    users = []
    for name in ["u1", "u2", "u3", "u4"]:
        r = lab.call(
            "POST",
            AS + "/v1/signup",
            headers={"Origin": AS},
            json={
                "email": name + "@example.test",
                "password": lab.users[name],
                "confirm_password": lab.users[name],
            },
        )
        users.append(r.status_code)
        if name == "u1" and r.ok:
            lab.initial_user = (r.json().get("user") or {}).get("id")
        lab.http.cookies.clear()
    meta["signup"] = users
    print("setup", meta, flush=True)


class ReserveCases(Cases):
    def positive(self, k, client):
        if client == "native":
            require(
                self.lab.observed.get("native_ready"), "public_registration_incomplete"
            )
        require(
            self.lab.observed["signup"][0] in (200, 201), "synthetic_signup_incomplete"
        )
        try:
            super().positive(k, client)
        except Exception:
            if client in self.good:
                f, d = self.good[client]
                self.lab.observed[client + "_exchange"] = {
                    "access": bool(d.get("access_token")),
                    "id": bool(d.get("id_token")),
                    "refresh": bool(d.get("refresh_token")),
                }
            raise

    def disable(self, k):
        d = self.grant(k)
        claims = self.control(d)
        uid = claims["sub"]
        require(
            not getattr(self.lab, "initial_user", None) or self.lab.initial_user == uid,
            "admin_user_mapping",
        )
        r = self.lab.call(
            "POST",
            AS + "/v1/admin/revoke_access",
            headers={
                "x-authorizer-admin-secret": self.lab.secrets["admin"],
                "Origin": AS,
            },
            json={"user_id": uid},
        )
        self.lab.observed["admin_disable"] = r.status_code
        require(r.status_code in (200, 204), "admin_disable_" + status(r))
        self.residual(k, d, claims)

    def machine(self, k):
        require(self.lab.observed.get("service_ready"), "service_creation_incomplete")
        super().machine(k)

    def no_machine(self, k):
        require(self.lab.observed.get("native_ready"), "public_registration_incomplete")
        super().no_machine(k)


def execute():
    precheck()
    local_resolver()
    lab = Lab("A10")
    lab.results = {}
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False, parents=True)
    sources = [HERE / name for name in ("authorizer.py", "lock.json", "README.md")]
    m = dict(
        run_id=lab.run_id,
        arm=lab.arm,
        stage="IAM-01",
        kind="reserve",
        replaces="A9",
        profile=PROFILE["revision"],
        protocol="0.1.0",
        started_utc=now(),
        status="BLOCKED",
        hash="SHA-256, text LF",
        inputs={
            **inputs(),
            **{p.relative_to(ROOT).as_posix(): digest(p) for p in sources},
        },
        fixture_sha256=sha(json.dumps(D0, sort_keys=True).encode()),
        command="python iam-01/reserve/authorizer.py",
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
        configuration="iam-01/reserve/authorizer.py + iam-01/profile.json",
        redaction="Only status, counts, timestamps, labels and booleans. Raw response values and CLI inputs discarded.",
    )
    print(lab.run_id, flush=True)
    step = "configuration"
    try:
        setup(lab)
        step = "compose"
        lab.start()
        m.update(containers=lab.containers, owned=lab.owned)
        step = "discovery"
        md = lab.ready(lab.discovery, 60)
        lab.observed["discovery"] = {
            "issuer_match": md.get("issuer") == lab.issuer,
            "jwks": bool(md.get("jwks_uri")),
            "s256": "S256" in md.get("code_challenge_methods_supported", []),
            "resource_scope_advertised": "research:read"
            in md.get("scopes_supported", []),
            "registration": bool(md.get("registration_endpoint")),
        }
        print(lab.observed["discovery"], flush=True)
        with Browser(lab, md) as s:
            step = "provision"
            provision(s)
            step = "cases"
            ReserveCases(s).start()
        m["status"] = "EXECUTED"
    except Exception as e:
        why = (
            str(e)
            if isinstance(e, (RuntimeError, Incomplete))
            and re.fullmatch("[a-zA-Z0-9_/-]{1,70}", str(e))
            else type(e).__name__
        )
        m["blocker"] = step + "_" + why
        print(
            m["blocker"],
            [(x.name, x.lineno) for x in traceback.extract_tb(e.__traceback__)[-4:]],
            flush=True,
        )
        if step == "discovery":
            info = lab.compose(
                "logs", "--no-color", "--tail", "50", "app", check=False
            ).lower()
            lab.observed["startup"] = [
                term
                for term in (
                    "invalid",
                    "private key",
                    "public key",
                    "flag",
                    "required",
                    "directory",
                    "denied",
                    "failed",
                    "database",
                    "error",
                    "login page",
                    "unknown",
                    "not found",
                )
                if term in info
            ]
            print(lab.observed["startup"])
    finally:
        m["ended_utc"] = now()
        lab.stop()
        m["cleanup"] = "verified"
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
        write(folder / "cases.json", rows)
        m["counts"] = dict(Counter(r["verdict"] for r in rows))
        m["evidence"] = {"path": "cases.json", "sha256": digest(folder / "cases.json")}
        m["finished_utc"] = now()
        write(folder / "manifest.json", m)
        print(m["status"], m["counts"], flush=True)
    return 0 if m["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    sys.exit(execute())
