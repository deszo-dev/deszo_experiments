"""Stock MCP SDK static registration. Only an issuer-bound, in-memory D0 client."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import secrets
import ssl
from urllib.parse import urlsplit, parse_qs

import httpx2
from mcp import Client
from mcp.client.auth.oauth2 import (
    OAuthClientProvider,
    OAuthClientMetadata,
    OAuthClientInformationFull,
    AuthorizationCodeResult,
)
from mcp.client.streamable_http import streamable_http_client
from playwright.async_api import async_playwright

from transport import A, CB, PRM, VERSION, READ


class Memory:
    def __init__(self, metadata, cid, issuer):
        self.info = OAuthClientInformationFull(
            **metadata.model_dump(), client_id=cid, issuer=issuer
        )
        self.tokens = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, value):
        self.tokens = value

    async def get_client_info(self):
        return self.info

    async def set_client_info(self, value):
        raise ValueError("static only")


class Callback:
    client = "chat"
    redirect = CB

    def __init__(self, s, obs):
        self.s = s
        self.obs = obs
        self.callback = {}
        self.state = ""

    def accept(self, values, cookie):
        self.obs["callback_error"] = (
            values.get("error")
            if values.get("error")
            in (
                "invalid_scope",
                "invalid_request",
                "access_denied",
                "unauthorized_client",
            )
            else ("other" if "error" in values else "none")
        )
        verified = bool(
            self.state
            and not self.callback
            and "code" in values
            and "error" not in values
            and secrets.compare_digest(self.state, values.get("state", ""))
            and values.get("iss") == self.s.lab.issuer
        )
        self.obs["verified_code_callback"] = verified
        return verified

    async def redirect_to_iam(self, url):
        base = urlsplit(url)
        params = parse_qs(base.query)
        if base._replace(query="").geturl() != self.s.md["authorization_endpoint"]:
            raise ValueError("unexpected issuer")
        for name, expected in {
            "client_id": self.s.lab.clients["chat"],
            "redirect_uri": CB,
            "code_challenge_method": "S256",
            "resource": A,
        }.items():
            if params.get(name) != [expected]:
                raise ValueError("unexpected authorization parameter")
        self.obs["authorization_target"] = True
        self.obs["read_scope_only"] = params.get("scope") == [READ]
        self.obs["offline_requested"] = (
            "offline_access" in params.get("scope", [""])[0].split()
        )
        self.state = params["state"][0]
        self.s.servers[443].target = self
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=[
                    "--ignore-certificate-errors-spki-list=" + self.s.lab.pin,
                    "--host-resolver-rules=MAP *.iam.test 127.0.0.1, MAP * ~NOTFOUND",
                    "--disable-background-networking",
                    "--no-proxy-server",
                ],
            )
            try:
                ctx = await browser.new_context(locale="en-US", service_workers="block")

                async def guard(route):
                    u = urlsplit(route.request.url)
                    if u.scheme == "https" and (u.hostname, u.port) in (
                        ("as.iam.test", 19443),
                        ("client.iam.test", None),
                    ):
                        return await route.continue_()
                    await route.abort()

                await ctx.route("**/*", guard)
                pg = await ctx.new_page()
                pg.set_default_timeout(13000)
                await pg.goto(url, wait_until="domcontentloaded")
                if urlsplit(pg.url).hostname != "as.iam.test":
                    raise ValueError("login origin")
                await pg.locator("#username").fill("u1")
                await pg.locator("#password").fill(self.s.lab.users["u1"])
                await pg.locator("#kc-login").click()
                await pg.wait_for_load_state("domcontentloaded")
                consent = pg.locator(
                    'input[name="accept"],button[name="accept"],#kc-accept,button#accept'
                ).first
                # This registered client has already obtained read consent in the same run.
                self.obs["consent_form"] = bool(
                    not self.callback and await consent.count()
                )
                if self.obs["consent_form"]:
                    await consent.click()
                await pg.wait_for_url("**/done")
                self.obs["completed_redirect"] = bool(self.callback)
            finally:
                await browser.close()

    async def result(self):
        data, self.callback = self.callback, {}
        return AuthorizationCodeResult(
            code=data["code"], state=data["state"], iss=data["iss"]
        )


async def authorize(s, obs):
    loop = asyncio.get_running_loop()
    orig = loop.getaddrinfo

    async def local(host, port, *args, **kwargs):
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if (host, port) not in (("a.iam.test", 443), ("as.iam.test", 19443)):
            raise OSError("D0 only")
        return await orig("127.0.0.1", port, *args, **kwargs)

    loop.getaddrinfo = local
    resource_metadata = A[:-4] + PRM
    as_origin = s.lab.issuer.split("/realms/")[0]

    async def guard(req):
        addr = str(req.url)
        if addr == A and req.method in ("GET", "POST", "DELETE"):
            return
        if addr == resource_metadata and req.method == "GET":
            return
        if addr == s.md["token_endpoint"] and req.method == "POST":
            form = parse_qs((await req.aread()).decode("ascii"))
            obs["exchange_target"] = form.get("resource") == [A]
            obs["public_exchange"] = (
                "client_secret" not in form
                and "authorization" not in req.headers
                and form.get("client_id") == [s.lab.clients["chat"]]
                and form.get("redirect_uri") == [CB]
            )
            return
        u = urlsplit(addr)
        if (
            req.method == "GET"
            and addr.startswith(as_origin + "/")
            and "/.well-known/" in u.path
        ):
            return
        raise ValueError("not an approved D0 discovery or token request")

    async def trace(resp):
        addr = str(resp.request.url)
        kind = (
            "mcp"
            if addr == A
            else "prm"
            if addr == resource_metadata
            else "token"
            if addr == s.md["token_endpoint"]
            else "discovery"
        )
        obs["wire"].append([kind, resp.status_code])

    meta = OAuthClientMetadata(
        redirect_uris=[CB],
        token_endpoint_auth_method="none",
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        scope=READ,
    )
    store = Memory(meta, s.lab.clients["chat"], s.lab.issuer)
    cb = Callback(s, obs)
    auth = OAuthClientProvider(
        A, meta, store, redirect_handler=cb.redirect_to_iam, callback_handler=cb.result
    )
    tls = ssl.create_default_context(cafile=s.lab.ca)
    async with httpx2.AsyncClient(
        verify=tls,
        auth=auth,
        trust_env=False,
        follow_redirects=False,
        timeout=16,
        event_hooks={"request": [guard], "response": [trace]},
    ) as http:
        async with Client(
            streamable_http_client(A, http_client=http, terminate_on_close=False),
            read_timeout_seconds=60,
        ) as client:
            obs["protocol"] = client.protocol_version == VERSION
            cat = await client.list_tools()
            obs["catalog"] = [t.name for t in cat.tools] == ["research_list"]
            from read_gateway import TOOL

            obs["schema_match"] = cat.tools[0].input_schema == TOOL["inputSchema"]
            obs["read_hint"] = cat.tools[0].annotations.read_only_hint
            result = await client.call_tool("research_list", {"object": "a1"})
            obs["read"] = not result.is_error and result.content[0].text == "a1"
            try:
                missing = await client.call_tool(
                    "research_list", {"object": "absent-d0-item"}
                )
                obs["missing_denied"] = missing.is_error
            except Exception as exc:
                obs["missing_error_class"] = type(exc).__name__
                obs["missing_denied"] = obs["wire"][-1] == ["mcp", 403]


def run(s, obs):
    obs.update(mode="pre_registered_sdk_oauth", wire=[])
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(asyncio.run, authorize(s, obs)).result(timeout=100)
