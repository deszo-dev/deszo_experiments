"""Additional IAM-01 observations in a fresh project, never overwrite the base runs."""

import argparse
from collections import Counter
import json
import platform
import subprocess
from importlib.metadata import version
from pathlib import Path
import re
import sys
import traceback
from urllib.parse import urlsplit, parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
from lab import ROOT, UP, WEB, local_resolver, now, write, sha, D0, PROFILE
from federation import FederationLab, configure_idp, exercise_extra
from providers import configure, user
from run import digest, inputs, precheck
from checks import Suite, Flow, Incomplete, require, status, token_json
from identity import kc, repeat, collision
from scenarios import Cases, denied, start_rs, Endpoint


def manager_scopes(path):
    realm = json.loads(path.read_bytes())
    admin = next(c for c in realm["clients"] if c["clientId"] == "lab-admin")
    admin["defaultClientScopes"] = ["basic", "roles", "kc-admin-api"]
    admin.pop("protocolMappers", None)
    write(path, realm)


def admin_arm(lab):
    """Keep the built-in scopes. Create test scopes via the documented Admin REST API."""
    target = lab.path / "lab-realm.json"
    realm = json.loads(target.read_bytes())
    lab.test_scopes = [
        v for v in realm.pop("clientScopes") if v["name"].startswith("research:")
    ]
    for c in realm["clients"]:
        c["optionalClientScopes"] = []
    write(target, realm)
    manager_scopes(target)
    for name in ("alpha", "beta"):
        manager_scopes(lab.path / "idp" / (name + "-realm.json"))
    # An additional login method belonging only to synthetic u1. The collision
    # account u3 remains a distinct user throughout, even after the link test.
    path = lab.path / "idp" / "beta-realm.json"
    upstream = json.loads(path.read_bytes())
    upstream["users"].append(
        {**user(lab, "u1", "secondary@example.test"), "username": "ext-secondary"}
    )
    write(path, upstream)


def install_scopes(t):
    r = kc(t, "GET", "clients")
    require(r.status_code == 200, "admin_read_" + status(r))
    ids = {c["clientId"]: c["id"] for c in r.json()}
    for scope in t.lab.test_scopes:
        r = kc(t, "POST", "client-scopes", scope)
        require(r.status_code == 201, "scope_create_" + status(r))
        sid = r.headers["Location"].rsplit("/", 1)[-1]
        for key, cid in t.lab.clients.items():
            if scope["name"] == "research:admin" or (
                key == "svc" and scope["name"] != "research:read"
            ):
                continue
            r = kc(t, "PUT", "clients/" + ids[cid] + "/optional-client-scopes/" + sid)
            require(r.status_code == 204, "scope_assign_" + status(r))
    t.lab.observed["kc_admin_api_authorized"] = True


def grants(t, k):
    f = Flow(t.s, extra={"response_type": "token"})
    r = t.lab.call("GET", f.url)
    location = urlsplit(r.headers.get("Location", ""))
    params = parse_qs(location.fragment or location.query)
    trusted = (
        location.hostname == "127.0.0.1"
        and location.port == 8765
        and location.path == "/cb"
    )
    error = params.get("error", [""])[0]
    implicit = r.status_code in (400, 403) or (
        trusted
        and error
        in (
            "unauthorized_client",
            "invalid_request",
            "unsupported_response_type",
            "access_denied",
        )
        and "access_token" not in params
    )
    g = t.s.token(
        "native", grant_type="password", username="u1", password=t.lab.users["u1"]
    )
    password = denied(g) and token_json(g).get("error") in (
        "unauthorized_client",
        "unsupported_grant_type",
    )
    t.record(
        k,
        True if implicit and password else "BLOCKED",
        implicit_status=r.status_code,
        implicit_refused=implicit,
        returned_in_fragment=bool(location.fragment),
        password_grant=status(g),
    )


def ledger(t, k):
    """For each action use a fresh user session and separate refresh grant."""
    obs = {}
    for mode, actor in [
        ("logout", "u2"),
        ("consent", "u3"),
        ("reset", "u4"),
        ("disable", "u2"),
    ]:
        cname = t.lab.clients["web"]
        if mode == "consent":
            client = kc(t, "GET", "clients?clientId=" + cname).json()[0]
            client["consentRequired"] = True
            target = "clients/" + client["id"]
            require(kc(t, "PUT", target, client).ok, "enable_consent")
        f = Flow(t.s, "web")
        if mode == "consent":
            ctx = t.s.context()
            try:
                page = ctx.new_page()
                page.goto(t.s.endpoint(f), wait_until="domcontentloaded")
                t.s.signin(page, f, actor)
                if not f.callback:
                    page.locator(
                        "#kc-login,button[name=accept],input[name=accept],#kc-accept"
                    ).first.click()
                page.wait_for_url("**/done")
            finally:
                ctx.close()
        else:
            t.s.login(f, actor=actor)
        response = f.exchange()
        require(response.status_code == 200, "session_control")
        uid = t.s.verify(response.json()["id_token"], cname, f.nonce)["sub"]
        path = "users/" + uid
        before = kc(t, "GET", path + "/sessions")
        require(before.ok and len(before.json()) > 0, "missing_initial_session")
        if mode == "logout":
            changed = kc(t, "POST", path + "/logout")
        elif mode == "consent":
            changed = kc(t, "DELETE", path + "/consents/" + cname)
            client["consentRequired"] = False
            require(kc(t, "PUT", target, client).ok, "restore_consent")
        elif mode == "reset":
            import secrets

            changed = kc(
                t,
                "PUT",
                path + "/reset-password",
                {
                    "type": "password",
                    "temporary": False,
                    "value": "T3!" + secrets.token_hex(20),
                },
            )
        else:
            changed = kc(t, "PUT", path, {"enabled": False})
        after = kc(t, "GET", path + "/sessions")
        renewal = t.s.token(
            "web",
            grant_type="refresh_token",
            refresh_token=response.json()["refresh_token"],
        )
        obs[mode] = {
            "admin": changed.status_code,
            "before": len(before.json()),
            "after": len(after.json()) if after.ok else None,
            "refresh": status(renewal),
            "new_token": bool(token_json(renewal).get("access_token")),
        }
        t.lab.observed["lifecycle"] = obs
    confirmed = all(
        row["admin"] in (200, 204) and row["after"] is not None for row in obs.values()
    )
    required = all(
        not obs[action]["new_token"] for action in ("logout", "consent", "disable")
    )
    t.record(
        k,
        required and obs["logout"]["after"] == 0 if confirmed else "BLOCKED",
        transitions=obs,
        reset="observation_only_per_product_policy",
    )


def dual_proof(t, k):
    # Confirm whether an unauthenticated second login requires user action.
    require(hasattr(t, "broker"), "missing_first_account")
    sid = next(iter(t.broker))[1]
    path = "users/" + sid + "/federated-identity"
    r = kc(t, "GET", path)
    require(r.ok, "no_admin_mapping")
    aliases = [item["identityProvider"] for item in r.json()]
    if "beta" in aliases:
        return t.record(k, False, reason="unexpected_link_without_confirmation")
    require(aliases == ["alpha"], "initial_federation")
    evidence = t.lab.observed["linking"] = {"initial_single": True}

    def links():
        r = kc(t, "GET", path)
        require(r.ok, "cannot_read_links")
        return {item["identityProvider"] for item in r.json()}

    ctx = t.s.context()
    try:
        f = Flow(t.s, "web", extra={"kc_idp_hint": "alpha"})
        page = ctx.new_page()
        page.goto(t.s.endpoint(f), wait_until="domcontentloaded")
        page.wait_for_url(UP + "/realms/alpha/**")
        page.locator("#username").fill("ext-u1")
        page.locator("#password").fill(t.lab.users["u1"])
        page.locator("#kc-login").click()
        page.wait_for_url("**/done")
        tokens = token_json(f.exchange())
        require(
            t.s.verify(tokens["id_token"], t.lab.clients["web"], f.nonce)["sub"] == sid,
            "primary_subject",
        )
        evidence["primary_proof"] = True
        page.goto(
            t.lab.issuer + "/account/account-security/linked-accounts",
            wait_until="domcontentloaded",
        )
        page.locator("#beta-idp-link").click()
        if not page.url.startswith(UP + "/"):
            page.locator("#kc-continue").click()
        page.wait_for_url(UP + "/realms/beta/**")
        evidence["still_single_before_proof"] = links() == {"alpha"}
        if not evidence["still_single_before_proof"]:
            return t.record(k, False, reason="link_before_proof")
        page.locator("#username").fill("ext-secondary")
        page.locator("#password").fill(t.lab.users["u1"])
        page.locator("#kc-login").click()
        page.locator("#beta-idp-unlink").wait_for()
        evidence["both"] = links() == {"alpha", "beta"}
        require(evidence["both"], "second_link_not_confirmed")
        page.locator("#beta-idp-unlink").click()
        page.locator("#beta-idp-link").wait_for()
        require(links() == {"alpha"}, "secondary_unlink_unconfirmed")
        evidence["secondary_removed"] = True
        button = page.locator("#alpha-idp-unlink")
        if button.is_enabled():
            with page.expect_response(
                lambda r: (
                    r.request.method == "DELETE"
                    and r.url.startswith(t.lab.issuer + "/account/")
                )
            ) as response:
                button.click()
            evidence["final_request"] = response.value.status
        else:
            evidence["final_disabled"] = True
        last = links() == {"alpha"}
        evidence["last_retained"] = last
        if not last:
            return t.record(k, False, reason="last_method_removed", linking=evidence)
        from identity import external

        again = external(t, "alpha", "u1")
        evidence["login_again"] = again in t.broker
        t.record(k, evidence["login_again"], linking=evidence)
    finally:
        ctx.close()


def crud(t, k):
    rows = {}
    for group, payload, change in [
        (
            "clients",
            dict(clientId="temporary", publicClient=True, redirectUris=[WEB]),
            dict(redirectUris=[WEB + "-new"]),
        ),
        ("users", dict(username="temporary", enabled=True), dict(enabled=False)),
        (
            "client-scopes",
            dict(name="temporary", protocol="openid-connect"),
            dict(description="test"),
        ),
        ("roles", dict(name="temporary"), dict(description="test")),
    ]:
        denied_create = kc(t, "POST", group, payload, ordinary=True)
        if denied_create.ok:
            return t.record(k, False, group=group, reason="ordinary_create")
        require(denied_create.status_code in (401, 403), "ordinary_status")
        created = kc(t, "POST", group, payload)
        require(created.status_code == 201, "create_" + group + "_" + status(created))
        item = (
            group
            + "/"
            + (
                "temporary"
                if group == "roles"
                else created.headers["Location"].split("/")[-1]
            )
        )
        read = kc(t, "GET", item)
        require(read.ok, "admin_read_" + group)
        edited = {**read.json(), **change}
        unprivileged = [denied_create.status_code] + [
            kc(
                t, method, item, edited if method == "PUT" else None, ordinary=True
            ).status_code
            for method in ["GET", "PUT", "DELETE"]
        ]
        if any(200 <= n < 300 for n in unprivileged):
            return t.record(k, False, group=group, ordinary=unprivileged)
        require(set(unprivileged) <= {401, 403}, "ordinary_access_" + group)
        changed = kc(t, "PUT", item, edited)
        check = kc(t, "GET", item)
        require(
            changed.ok
            and check.ok
            and all(check.json().get(key) == v for key, v in change.items()),
            "edit_" + group,
        )
        deleted = kc(t, "DELETE", item)
        require(deleted.ok and kc(t, "GET", item).status_code == 404, "delete_" + group)
        rows[group] = dict(
            ordinary=unprivileged,
            admin=[201, read.status_code, changed.status_code, deleted.status_code],
        )
        t.lab.observed["catalog"] = rows
    audit = kc(t, "GET", "admin-events?max=100")
    events = audit.json() if audit.ok else []
    coverage = {
        group: all(
            any(
                e.get("operationType") == op
                and e.get("resourcePath", "").split("/")[0] == group
                for e in events
            )
            for op in ["CREATE", "UPDATE", "DELETE"]
        )
        for group in rows
    }
    t.record(
        k, True if all(coverage.values()) else "BLOCKED", crud=rows, audit=coverage
    )


def keycloak_tests(t):
    install_scopes(t)
    t.check("O01", t.positive, "native")
    t.check("O02", t.positive, "web")
    t.check("O08", lambda k: grants(t, k))
    t.check("O13b", t.disable)
    for key, fn in [
        ("I01", repeat),
        ("I02", collision),
        ("I03", dual_proof),
        ("I05", ledger),
        ("I07", crud),
    ]:
        t.check(key, lambda k: fn(t, k))
    t.finish_expiry()


def execute(arm):
    local_resolver()
    precheck()
    lab = FederationLab(arm)
    lab.results = {}
    folder = ROOT / "runs" / lab.run_id
    folder.mkdir(exist_ok=False, parents=True)
    data = {
        "run_id": lab.run_id,
        "arm": arm,
        "stage": "IAM-01",
        "kind": "supplement",
        "profile": PROFILE["revision"],
        "protocol": "0.1.0",
        "hash": "SHA-256, text LF",
        "base_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "fixture_sha256": sha(json.dumps(D0, sort_keys=True).encode()),
        "budget": PROFILE["bounds"],
        "python": platform.python_version(),
        "tools": {
            name: version(name)
            for name in ("playwright", "requests", "PyJWT", "cryptography")
        },
        "configuration": "harness/providers.py + iam-01/{profile.json,followup.py,federation.py}",
        "cost": "Local only, no paid services. TCO not assessed.",
        "command": "python iam-01/followup.py " + arm,
        "inputs": inputs(),
        "host": lab.host,
        "redaction": "status, counts and logical fixture labels only",
        "images": lab.images,
        "started_utc": now(),
        "observations": lab.observed,
        "status": "BLOCKED",
    }
    data["inputs"]["iam-01/followup.py"] = digest(Path(__file__))
    data["inputs"]["iam-01/federation.py"] = digest(
        Path(__file__).with_name("federation.py")
    )
    print(lab.run_id, flush=True)
    try:
        configure(lab)
        if arm == "A1":
            admin_arm(lab)
        else:
            configure_idp(lab)
            for alias in ["alpha", "beta"]:
                manager_scopes(lab.path / "idp" / (alias + "-realm.json"))
        lab.start()
        data.update(containers=lab.containers, owned=lab.owned)
        md = lab.ready(lab.discovery, 260)
        lab.observed["discovery"] = {
            "issuer_match": md.get("issuer") == lab.issuer,
            "s256": "S256" in md.get("code_challenge_methods_supported", []),
            "jwks": bool(md.get("jwks_uri")),
        }
        require(lab.observed["discovery"]["issuer_match"], "issuer_mismatch")
        for realm in ("alpha", "beta"):
            issuer = UP + "/realms/" + realm
            require(
                lab.ready(issuer + "/.well-known/openid-configuration", 170).get(
                    "issuer"
                )
                == issuer,
                "upstream_discovery",
            )
        print("ready", now(), flush=True)
        with Suite(lab, md) as s:
            t = Cases(s)
            start_rs(s, Endpoint)
            if arm == "A1":
                keycloak_tests(t)
            else:
                exercise_extra(t, grants)
        data["status"] = "EXECUTED"
    except Exception as e:
        reason = (
            str(e)
            if isinstance(e, (RuntimeError, Incomplete))
            and re.fullmatch("[a-zA-Z0-9_/-]{1,70}", str(e))
            else type(e).__name__
        )
        data["reason"] = reason
        print(
            reason,
            [(x.name, x.lineno) for x in traceback.extract_tb(e.__traceback__)[-5:]],
        )
    finally:
        data["ended_utc"] = now()
        lab.stop()
        data["cleanup"] = "verified"
        rows = [
            dict(id=k, profile="P0" if k.startswith("O") else "P1", **v)
            for k, v in lab.results.items()
        ]
        write(folder / "cases.json", rows)
        data["evidence"] = {
            "path": "cases.json",
            "sha256": digest(folder / "cases.json"),
        }
        data["counts"] = dict(Counter(r["verdict"] for r in rows))
        data["finished_utc"] = now()
        write(folder / "manifest.json", data)
        print(data["status"], data["counts"], flush=True)
    return 0 if data["status"] == "EXECUTED" else 2


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("arm", choices=["A1", "A5", "A6", "A7"])
    sys.exit(execute(p.parse_args().arm))
