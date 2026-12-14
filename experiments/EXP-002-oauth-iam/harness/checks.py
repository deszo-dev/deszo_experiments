"""Local OIDC client, BFF callback and resource fixture, restricted to the IAM-01 lab."""

import base64
import hashlib
import re
import secrets
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from playwright.sync_api import sync_playwright
from lab import AS, RS, HOSTS


class Incomplete(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Incomplete(reason)


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def fields(url):
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items() if len(v) == 1}


def token_json(r):
    try:
        d = r.json()
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def status(r):
    d = token_json(r)
    e = d.get("error")
    return str(r.status_code) + (
        "/" + e
        if e
        in (
            "invalid_client",
            "invalid_request",
            "invalid_grant",
            "invalid_scope",
            "unauthorized_client",
            "unsupported_grant_type",
            "invalid_target",
            "access_denied",
            "invalid_token",
            "unsupported_response_type",
        )
        else ""
    )


class Endpoint(ThreadingHTTPServer):
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        self.failed = True


class Callback(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        flow = self.server.target
        url = urlsplit(self.path)
        cookie = self.headers.get("Cookie", "")
        if url.path == "/start":
            self.send_response(302)
            self.send_header("Location", flow.url)
            if flow.client == "web":
                self.send_header(
                    "Set-Cookie",
                    "__Host-tx="
                    + flow.binding
                    + "; Path=/; Secure; HttpOnly; SameSite=Lax",
                )
        elif url.path == "/session" and flow.client == "web":
            if flow.session and "__Host-tx=" + flow.binding in cookie.split("; "):
                self.send_response(303)
                self.send_header(
                    "Set-Cookie",
                    "__Host-sid="
                    + flow.session
                    + "; Secure; HttpOnly; Path=/; SameSite=Lax",
                )
                self.send_header("Location", "/self")
                flow.binding = secrets.token_urlsafe(24)
            else:
                self.send_response(403)
        elif url.path == "/self":
            allowed = flow.session and "__Host-sid=" + flow.session in cookie.split(
                "; "
            )
            self.send_response(200 if allowed else 403)
        elif url.path == "/cb":
            values = fields(self.path)
            if not flow.accept(values, cookie):
                self.send_response(403)
            else:
                flow.callback = values
                self.send_response(303)
                self.send_header("Location", "/done")
        else:
            self.send_response(200 if url.path == "/done" else 404)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()


class Flow:
    def __init__(
        self, suite, client="native", *, scope=None, extra=None, redirect=None
    ):
        self.suite = suite
        self.client = client
        self.redirect = redirect or suite.lab.redirect[client]
        self.binding = secrets.token_urlsafe(24)
        self.secret = secrets.token_urlsafe(48)
        self.state = secrets.token_urlsafe(24)
        self.nonce = secrets.token_urlsafe(24)
        self.callback = {}
        self.session = None
        self.checked_session = False
        self.scope = scope or suite.lab.scope
        params = dict(
            client_id=suite.lab.clients[client],
            response_type="code",
            redirect_uri=self.redirect,
            scope=self.scope,
            state=self.state,
            nonce=self.nonce,
            code_challenge_method="S256",
            code_challenge=b64(hashlib.sha256(self.secret.encode()).digest()),
        )
        if suite.lab.resource:
            params["resource"] = RS
        if suite.lab.arm == "A5":
            params["prompt"] = "consent"
        params.update(extra or {})
        self.params = {k: v for k, v in params.items() if v is not None}
        self.url = suite.md["authorization_endpoint"] + "?" + urlencode(self.params)

    def accept(self, values, cookie):
        if self.callback or not secrets.compare_digest(
            values.get("state", ""), self.state
        ):
            return False
        if self.client == "web" and ("__Host-tx=" + self.binding) not in cookie.split(
            "; "
        ):
            return False
        if (
            "iss" in values
            or self.suite.md.get("authorization_response_iss_parameter_supported")
        ) and values.get("iss") != self.suite.lab.issuer:
            return False
        return ("code" in values) != ("error" in values)

    def exchange(self, legacy=True, **kw):
        require("code" in self.callback, "no_code")
        data = dict(
            grant_type="authorization_code",
            code=self.callback["code"],
            code_verifier=self.secret,
        )
        if legacy:
            data["redirect_uri"] = self.redirect
        if self.suite.lab.resource:
            data["resource"] = RS
        data.update(kw)
        return self.suite.token(self.client, **data)


class Suite:
    def __init__(self, lab, md):
        self.lab = lab
        self.md = md
        self.servers = {}
        self.keys = []

    def __enter__(self):
        require(self.md["issuer"] == self.lab.issuer, "issuer_mismatch")
        for k in ["token_endpoint", "authorization_endpoint", "jwks_uri"]:
            require(self.md[k].startswith(AS + "/"), "metadata_origin")
        self.keys = self.lab.call("GET", self.md["jwks_uri"]).json()["keys"]
        self.pw = sync_playwright().start()
        self.browser = self.pw.chromium.launch(
            headless=True,
            args=[
                "--ignore-certificate-errors-spki-list=" + self.lab.pin,
                "--host-resolver-rules=MAP *.iam.test 127.0.0.1, EXCLUDE 127.0.0.1, MAP * ~NOTFOUND",
                "--disable-background-networking",
                "--no-proxy-server",
            ],
        )
        self.lab.observed["browser"] = self.browser.version
        return self

    def __exit__(self, *args):
        for srv in self.servers.values():
            srv.shutdown()
            srv.server_close()
        self.browser.close()
        self.pw.stop()

    def context(self):
        ctx = self.browser.new_context(locale="en-US", service_workers="block")

        def guard(route):
            u = urlsplit(route.request.url)
            if (
                u.scheme == "https"
                and u.hostname in HOSTS
                and u.port in (19443, 19444, 19445)
            ) or (
                u.scheme == "http"
                and u.hostname == "127.0.0.1"
                and u.port in (8765, 8766)
            ):
                route.continue_()
            else:
                route.abort()

        ctx.route("**/*", guard)
        ctx.set_default_timeout(8500)
        return ctx

    def endpoint(self, flow):
        url = urlsplit(flow.redirect)
        port = url.port
        if port not in self.servers:
            require(port in [8765, 8766, 19444], "callback_port")
            srv = Endpoint(("127.0.0.1", port), Callback)
            if url.scheme == "https":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(
                    self.lab.path / "leaf.pem", self.lab.path / "leaf.key"
                )
                srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            self.servers[port] = srv
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.servers[port].target = flow
        return flow.redirect.rsplit("/", 1)[0] + "/start"

    def login(self, flow, actor="u1", ctx=None, allow_error=False):
        own = ctx is None
        ctx = ctx or self.context()
        page = ctx.new_page()
        try:
            page.goto(self.endpoint(flow), wait_until="domcontentloaded", timeout=12000)
            if not flow.callback:
                self.signin(page, flow, actor)
            if not flow.callback and not allow_error:
                page.wait_for_url("**/done", timeout=6500)
            if not allow_error:
                require("code" in flow.callback, "no_authorization_code")
            flow.secure_cookie = any(
                c["name"] == "__Host-tx"
                and c["httpOnly"]
                and c["secure"]
                and c["sameSite"] == "Lax"
                for c in ctx.cookies()
            )
            flow.clean_storage = False
            if flow.callback:
                page.wait_for_url("**/done")
                flow.clean_storage = page.evaluate(
                    "localStorage.length===0 && sessionStorage.length===0"
                )
            return flow
        finally:
            page.close()
            if own:
                ctx.close()

    def signin(self, page, flow, actor):
        if self.lab.arm == "A1":
            page.locator("#username").fill(actor)
            page.locator("#password").fill(self.lab.users[actor])
            page.locator("#kc-login").click()
        elif self.lab.arm == "A5":
            page.locator("input[name=identifier]").first.fill("lab" + actor)
            page.locator("input[name=password]").first.fill(self.lab.users[actor])
            page.locator("button[type=submit]").first.click()
        elif self.lab.arm == "A7":
            page.locator("#username").fill(actor)
            page.locator("#password").fill(self.lab.users[actor])
            page.locator("button[type=submit]").first.click()
        elif self.lab.arm == "A6":
            page.locator("input[type=email]").fill(actor + "@example.test")
            pw = page.locator("input[type=password]:visible")
            if not pw.count():
                page.locator("button[type=submit]").first.click()
            pw.first.fill(self.lab.users[actor])
            page.locator("button[type=submit]").first.click()
        elif self.lab.arm == "A9":
            if (
                urlsplit(page.url).hostname == "as.iam.test"
                and page.get_by_text("Laboratory", exact=False).count()
            ):
                page.get_by_text("Laboratory", exact=False).first.click()
            page.locator("#username").fill("ext-" + actor)
            page.locator("#password").fill(self.lab.users[actor])
            page.locator("#kc-login").click()
            if not flow.callback:
                consent = page.get_by_role(
                    "button", name=re.compile("allow|approve|consent|authorize", re.I)
                )
                consent.first.click(timeout=5000)
        else:
            raise Incomplete("login_adapter")

    def token(self, client, **data):
        data.setdefault("client_id", self.lab.clients.get(client, "lab-admin"))
        if client != "native" and "client_secret" not in data:
            data["client_secret"] = self.lab.secrets[client]
        return self.lab.call("POST", self.md["token_endpoint"], data=data)

    def fresh(self, client="native", **options):
        ctx = self.context() if client == "web" else None
        try:
            f = self.login(Flow(self, client, **options), ctx=ctx)
            r = f.exchange()
            require(
                r.status_code == 200 and "access_token" in token_json(r),
                "token_" + status(r),
            )
            d = token_json(r)
            if ctx and d.get("id_token"):
                self.verify(d["id_token"], self.lab.clients["web"], f.nonce)
                f.session = secrets.token_urlsafe(32)
                page = ctx.new_page()
                web = f.redirect.rsplit("/", 1)[0]
                response = page.goto(web + "/session")
                unauthorized = self.lab.call("GET", web + "/self")
                f.checked_session = (
                    response.status == 200
                    and unauthorized.status_code == 403
                    and any(
                        c["name"] == "__Host-sid"
                        and c["secure"]
                        and c["httpOnly"]
                        and c["sameSite"] == "Lax"
                        for c in ctx.cookies()
                    )
                )
                f.clean_storage &= page.evaluate(
                    "localStorage.length===0 && sessionStorage.length===0"
                )
            return f, d
        finally:
            if ctx:
                ctx.close()

    def verify(self, signed, aud, nonce=None, issuer=None, clock=None, machine=False):
        header = jwt.get_unverified_header(signed)
        alg = header["alg"]
        if alg not in ("RS256", "ES256", "ES384", "EdDSA", "RS384", "RS512"):
            raise jwt.InvalidTokenError("algorithm")
        keys = [
            k
            for k in self.keys
            if k.get("kid") == header.get("kid")
            and k.get("use", "sig") == "sig"
            and k.get("alg", alg) == alg
        ]
        if len(keys) != 1:
            raise jwt.InvalidTokenError("kid")
        key = jwt.PyJWK.from_dict(keys[0], algorithm=alg).key
        machine_only = machine and aud == RS and nonce is None
        required = ["iss", "aud", "exp", "iat"] + ([] if machine_only else ["sub"])
        d = jwt.decode(
            signed,
            key,
            algorithms=[alg],
            audience=aud,
            issuer=issuer or self.lab.issuer,
            options={"require": required},
        )
        if machine_only and not d.get("sub"):
            # Some providers use an authenticated client identifier without a user sub.
            client = d.get("client_id") or d.get("azp")
            if client != self.lab.clients["svc"] or d.get("azp", client) != client:
                raise jwt.InvalidTokenError("unbound_machine")
        if clock is not None and d["exp"] <= clock:
            raise jwt.ExpiredSignatureError()
        if nonce is not None and (
            nonce != d.get("nonce") or ("azp" in d and d["azp"] != aud)
        ):
            raise jwt.InvalidTokenError("nonce_or_azp")
        return d


def exercise(lab, md):
    from scenarios import Cases

    with Suite(lab, md) as suite:
        Cases(suite).start()
